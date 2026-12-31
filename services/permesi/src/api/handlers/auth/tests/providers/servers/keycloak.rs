//! A real server: Keycloak over HTTPS, on a listed host with a port and an authority of its own. It
//! publishes its document, shows its sign-in page and signs its tokens itself.

use super::*;
use reqwest::Method;
use test_support::keycloak::KeycloakContainer;

const NAME: &str = "login.corp.test";
const STAFF: &str = "/v1/admin/providers/oidc_staff";
const LOGIN: &str = "/v1/auth/provider/oidc_staff/login";
const RETURN: &str = "/v1/auth/provider/oidc_staff/callback";
const DONE: &str = "https://permesi.dev/login?provider=done";
const PASSWORD: &str = "a password & more";

/// A realm with one client for this server, and people with and without a verified address.
fn realm() -> Value {
    let person = |name: &str, address: &str, verified: bool| {
        json!({"username":name,"enabled":true,"email":address,"emailVerified":verified,
            "firstName":name,"lastName":"Staff",
            "credentials":[{"type":"password","value":PASSWORD,"temporary":false}]})
    };
    json!({"realm":"staff","enabled":true,
        "clients":[{"clientId":CLIENT_ID,"secret":SECRET,"publicClient":false,"standardFlowEnabled":true,
            "directAccessGrantsEnabled":false,"redirectUris":[format!("https://issuer.test{RETURN}")],
            "attributes":{"pkce.code.challenge.method":"S256"}}],
        "users":[person("ann","ann@acme.example",true),person("bob","bob@acme.example",false),
            person("cleo","cleo@elsewhere.example",true)]})
}

impl Lab {
    /// Leaves for the server, signs in there as this person and comes back.
    async fn through(&self, server: &KeycloakContainer, person: &str) -> Result<Option<Landing>> {
        let trip = self.leave(LOGIN).await?;
        let page = url::Url::parse_with_params(&trip.address, &trip.sent)?;
        let Some(back) = server.sign_in(page.as_str(), person, PASSWORD).await? else {
            return Ok(None);
        };
        assert_eq!(back.path(), RETURN);
        let query = back.query().context("an answer")?;
        assert!(query.contains("iss="), "Keycloak names itself (RFC 9207)");
        self.land_at(RETURN, "none", Some(&trip.cookie), query)
            .await
            .map(Some)
    }
}

/// The identifier of the key that signs now.
async fn signing_key(server: &KeycloakContainer) -> Result<Value> {
    let keys = server.admin(Method::GET, "/staff/keys", None).await?;
    keys.pointer("/active/RS256").cloned().context("RS256")
}

#[tokio::test]
#[ignore = "requires the Keycloak image; run just test-keycloak"]
async fn keycloak_signs_people_in_until_it_does_not() -> Result<()> {
    let server = KeycloakContainer::start(NAME).await?;
    server.admin(Method::POST, "", Some(&realm())).await?;
    let host = server
        .origin()
        .strip_prefix("https://")
        .context("origin")?
        .to_owned();
    let lab = Lab::with(|globals, _| {
        Providers::for_tests_at(globals, &host, server.address(), server.authority())
    })
    .await?;
    lab.f.confirm().await?;

    // An operator adds it.
    let issuer = format!("{}/realms/staff", server.origin());
    let (status, checked) = lab
        .send("POST", CHECK, Some(json!({ "address": issuer })))
        .await?;
    assert_eq!(status, StatusCode::OK, "{checked}");
    assert_eq!(checked.get("subjects"), Some(&json!("both")));
    let new = json!({"provider":"oidc_staff","name":"Staff","address":issuer,"digest":checked.get("digest"),
        "client_id":CLIENT_ID,"client_secret":SECRET,"enabled":true,"domains":["acme.example"],
        "entry":{"new_people":"listed","company_hours":8},"initial_rules":["@acme.example"]});
    let (status, body) = lab.send("POST", LIST, Some(new)).await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Who has a verified address in the domain comes in, and nobody else.
    let landing = lab.through(&server, "ann").await?.context("ann")?;
    assert_eq!(landing.location, DONE);
    assert!(landing.session.is_some());
    for person in ["bob", "cleo"] {
        let landing = lab.through(&server, person).await?.context(person)?;
        landing.refused("/login", "unverified_address");
    }
    let people = "SELECT string_agg(address,' ') FROM user_origins WHERE company";
    assert_eq!(lab.text(people).await?, "ann@acme.example");

    // The server gets a new signing key and keeps the old one for a while, as in a rotation. The first
    // sign-ins with it may have to wait: unknown keys are asked for once a minute.
    let realm = server.admin(Method::GET, "/staff", None).await?;
    let key = json!({"name":"new","providerId":"rsa-generated","providerType":"org.keycloak.keys.KeyProvider",
        "parentId":realm.get("id"),"config":{"priority":["1000"],"algorithm":["RS256"],"keySize":["2048"]}});
    let old = signing_key(&server).await?;
    server
        .admin(Method::POST, "/staff/components", Some(&key))
        .await?;
    assert_ne!(signing_key(&server).await?, old);
    tokio::time::sleep(std::time::Duration::from_secs(61)).await;
    let landing = lab.through(&server, "ann").await?.context("ann")?;
    assert_eq!(landing.location, DONE, "after a rotation");

    // Somebody who left there gets no further than its own page.
    let found = server
        .admin(Method::GET, "/staff/users?username=ann&exact=true", None)
        .await?;
    let id = found
        .pointer("/0/id")
        .and_then(Value::as_str)
        .context("ann")?;
    let left = json!({"enabled":false});
    server
        .admin(Method::PUT, &format!("/staff/users/{id}"), Some(&left))
        .await?;
    assert!(lab.through(&server, "ann").await?.is_none());

    // A wrong secret is an answer of the server, not a person.
    let (_, list) = lab.send("GET", LIST, None).await?;
    let revision = list
        .as_array()
        .and_then(|list| list.last()?.pointer("/custom/revision"));
    let wrong =
        json!({"enabled":true,"client_id":CLIENT_ID,"client_secret":"wrong","revision":revision});
    assert_eq!(lab.send("PUT", STAFF, Some(wrong)).await?.0, StatusCode::OK);
    let landing = lab.through(&server, "bob").await?.context("bob")?;
    assert!(landing.session.is_none() && landing.location.contains("provider_error="));
    Ok(())
}
