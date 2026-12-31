use super::{
    super::fake::{Fake, HOST, ISSUER, Signer},
    *,
};
use anyhow::{Context as _, Result};
use serde_json::{Value, json};
use std::time::Duration;
use wiremock::ResponseTemplate;

const OWN: &str = "https://issuer.test";
const DOCUMENT: &str = "sign-in.example.test/realms/staff/.well-known/openid-configuration";
const KEYS: &str = "keys.example.test/jwks";

fn document() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/auth?theme=dark"),
        "token_endpoint": "https://token.example.test/token",
        "jwks_uri": format!("https://{KEYS}"),
        "userinfo_endpoint": format!("{ISSUER}/userinfo"),
        "response_types_supported": ["code", "code id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["HS256", "RS256"],
        "token_endpoint_auth_methods_supported": ["private_key_jwt", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["plain", "S256"],
        "authorization_response_iss_parameter_supported": true,
        "claims_supported": ["sub"],
    })
}

/// The document with one value changed, or removed with `null`.
fn with(name: &str, value: Value) -> Result<Value> {
    let mut document = document();
    let fields = document.as_object_mut().context("a document")?;
    if value.is_null() {
        fields.remove(name);
    } else {
        fields.insert(name.to_owned(), value);
    }
    Ok(document)
}

fn ok(body: &Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

async fn checked(fake: &Fake, document: ResponseTemplate) -> Result<Result<Found, Refused>> {
    let keys = json!({"keys":[Signer::p256()?.jwk("one")?]});
    fake.says(vec![(DOCUMENT, document), (KEYS, ok(&keys))])
        .await;
    Ok(check(&fake.wire, OWN, ISSUER).await)
}

#[tokio::test]
async fn check_finds_everything_a_sign_in_needs() -> Result<()> {
    let fake = Fake::new().await?;
    let found = checked(&fake, ok(&document())).await??;
    let expected = Found {
        issuer: ISSUER.into(),
        authorization_endpoint: format!("{ISSUER}/auth?theme=dark"),
        token_endpoint: "https://token.example.test/token".into(),
        jwks_uri: format!("https://{KEYS}"),
        userinfo_endpoint: Some(format!("{ISSUER}/userinfo")),
        client_auth: ClientAuthentication::Basic,
        names_issuer: true,
        subjects: Subjects::Public,
    };
    assert_eq!(found, expected);
    assert_eq!(fake.asked().await, [DOCUMENT, KEYS]);

    // Every value that is used counts for the digest, and no other.
    let same = checked(&fake, ok(&with("claims_supported", json!([]))?)).await??;
    assert_eq!(same.digest()?, found.digest()?);
    for (name, value) in [
        ("token_endpoint", json!("https://token.example.test/other")),
        ("jwks_uri", json!("https://keys.example.test/jwks?")),
        ("userinfo_endpoint", json!(null)),
        ("subject_types_supported", json!(["public", "pairwise"])),
        (
            "authorization_response_iss_parameter_supported",
            json!(null),
        ),
        (
            "token_endpoint_auth_methods_supported",
            json!(["client_secret_post"]),
        ),
    ] {
        if let Ok(other) = checked(&fake, ok(&with(name, value)?)).await? {
            assert_ne!(other.digest()?, found.digest()?, "{name}");
        } else {
            assert_eq!(name, "jwks_uri", "a query is refused there");
        }
    }

    // What a server may leave out.
    for name in [
        "token_endpoint_auth_methods_supported",
        "code_challenge_methods_supported",
        "subject_types_supported",
    ] {
        let found = checked(&fake, ok(&with(name, json!(null))?)).await??;
        assert_eq!(found.client_auth, ClientAuthentication::Basic, "{name}");
    }
    let pairwise = with("subject_types_supported", json!(["pairwise"]))?;
    let found = checked(&fake, ok(&pairwise)).await??;
    assert_eq!(found.subjects, Subjects::Pairwise);
    Ok(())
}

#[tokio::test]
async fn check_names_what_a_document_lacks() -> Result<()> {
    let fake = Fake::new().await?;
    for (name, value, expected) in [
        (
            "issuer",
            json!("https://evil.example"),
            Refused::IssuerDiffers,
        ),
        (
            "issuer",
            json!(format!("{ISSUER}//")),
            Refused::IssuerDiffers,
        ),
        (
            "issuer",
            json!("https://SIGN-IN.example.test/realms/staff"),
            Refused::IssuerDiffers,
        ),
        (
            "issuer",
            json!("https://sign-in.example.test/{tenantid}/v2.0"),
            Refused::PlaceholderIssuer,
        ),
        ("issuer", json!(null), Refused::NotADocument),
        ("issuer", json!(7), Refused::NotADocument),
        (
            "response_types_supported",
            json!(["id_token", "code id_token"]),
            Refused::NoCodeFlow,
        ),
        ("response_types_supported", json!(null), Refused::NoCodeFlow),
        (
            "id_token_signing_alg_values_supported",
            json!(["none", "HS256", "RS512", "rs256"]),
            Refused::NoAlgorithm,
        ),
        (
            "id_token_signing_alg_values_supported",
            json!(null),
            Refused::NoAlgorithm,
        ),
        (
            "token_endpoint_auth_methods_supported",
            json!(["private_key_jwt", "none"]),
            Refused::NoClientMethod,
        ),
        (
            "code_challenge_methods_supported",
            json!(["plain"]),
            Refused::NoS256,
        ),
        (
            "code_challenge_methods_supported",
            json!([]),
            Refused::NoS256,
        ),
        ("authorization_endpoint", json!(null), Refused::NotADocument),
        ("token_endpoint", json!(null), Refused::NotADocument),
        ("jwks_uri", json!(null), Refused::NotADocument),
    ] {
        let label = format!("{name}={value}");
        let result = checked(&fake, ok(&with(name, value)?)).await?;
        assert_eq!(result, Err(expected), "{label}");
        assert_eq!(fake.asked().await, [DOCUMENT], "{label}: nothing else");
    }
    Ok(())
}

/// Every address in the document passes the rules of the entered one.
#[tokio::test]
async fn check_refuses_addresses_that_lead_elsewhere() -> Result<()> {
    let fake = Fake::new().await?;
    let names = [
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "userinfo_endpoint",
    ];
    for name in names {
        for (address, expected) in [
            ("http://token.example.test/", Refused::NotADocument),
            ("https://user@token.example.test/", Refused::NotADocument),
            ("https://token.example.test/#x", Refused::NotADocument),
            ("https://token.example.test/a%2Fb", Refused::NotADocument),
            ("https://token.example.test/\\b", Refused::NotADocument),
            ("https://token.example.test/ä", Refused::NotADocument),
            ("/token", Refused::NotADocument),
            ("file:///etc/passwd", Refused::NotADocument),
            ("https://10.0.0.1/", Refused::PrivateAddress),
            ("https://127.0.0.1/", Refused::PrivateAddress),
            ("https://2130706433/", Refused::PrivateAddress),
            ("https://[::1]/", Refused::PrivateAddress),
            ("https://169.254.169.254/latest", Refused::PrivateAddress),
            ("https://token.example.test:8443/", Refused::PrivateAddress),
        ] {
            let result = checked(&fake, ok(&with(name, json!(address))?)).await?;
            assert_eq!(result, Err(expected), "{name}={address}");
            assert_eq!(fake.asked().await, [DOCUMENT], "{name}={address}");
        }
        let long = format!("https://token.example.test/{}", "a".repeat(1024));
        let result = checked(&fake, ok(&with(name, json!(long))?)).await?;
        assert_eq!(result, Err(Refused::NotADocument), "{name}");
        let query = checked(
            &fake,
            ok(&with(name, json!("https://token.example.test/?a=b"))?),
        );
        let query = query.await?.is_ok();
        assert_eq!(query, name == "authorization_endpoint", "{name}");
    }
    // It could send the answer to another place or take away a protection.
    for parameter in RESERVED {
        let address = format!("https://token.example.test/?a=b&{parameter}=x");
        let result = checked(&fake, ok(&with("authorization_endpoint", json!(address))?));
        assert_eq!(result.await?, Err(Refused::NotADocument), "{parameter}");
    }
    Ok(())
}

#[tokio::test]
async fn check_turns_every_bad_answer_into_a_fixed_reason() -> Result<()> {
    let fake = Fake::new().await?;
    let redirect = ResponseTemplate::new(302)
        .insert_header("location", format!("https://{HOST}/").as_str())
        .set_body_json(document());
    let duplicate = document()
        .to_string()
        .replacen('{', r#"{"issuer":"https://evil.example","#, 1);
    let endless = ok(&document()).set_delay(Duration::from_secs(2));
    let text = |body: String| ResponseTemplate::new(200).set_body_string(body);
    for (answer, expected) in [
        (redirect, Refused::NotADocument),
        (ResponseTemplate::new(404), Refused::NotFound),
        (ResponseTemplate::new(401), Refused::NotADocument),
        (ResponseTemplate::new(503), Refused::Unreachable),
        (endless, Refused::Unreachable),
        (text("<html>".into()), Refused::NotADocument),
        (text(duplicate), Refused::NotADocument),
        (
            text(format!("{}{}", document(), " ".repeat(70_000))),
            Refused::NotADocument,
        ),
    ] {
        assert_eq!(checked(&fake, answer).await?, Err(expected));
        assert_eq!(fake.asked().await, [DOCUMENT]);
    }

    let weak = json!({"keys":[{"kty":"oct","k":"c2VjcmV0"}]});
    for keys in [
        ResponseTemplate::new(404),
        ResponseTemplate::new(302).insert_header("location", "https://10.0.0.1/"),
        ok(&json!({"keys":[]})),
        ok(&weak),
        text(" ".repeat(MAX_KEYS_BYTES + 1)),
    ] {
        fake.says(vec![(DOCUMENT, ok(&document())), (KEYS, keys)])
            .await;
        let result = check(&fake.wire, OWN, ISSUER).await;
        assert_eq!(result, Err(Refused::NoKeys));
        assert_eq!(fake.asked().await.len(), 2);
    }
    Ok(())
}

/// The tenant that everybody's personal account is in, by its own address and by its short name.
#[tokio::test]
async fn check_refuses_the_tenant_of_everybody() -> Result<()> {
    let fake = Fake::new().await?;
    let host = "login.microsoftonline.com";
    let issuer = format!("https://{host}/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0");
    let short = format!("{host}/consumers/v2.0/.well-known/openid-configuration");
    fake.says(vec![(&short, ok(&with("issuer", json!(issuer))?))])
        .await;
    for (entered, asked) in [
        (issuer.clone(), 0),
        (
            issuer.replace("9188040d-6c67-4c5b", "9188040D-6C67-4C5B"),
            0,
        ),
        (format!("https://{host}/consumers/v2.0"), 1),
    ] {
        let refused = check(&fake.wire, OWN, &entered).await.err();
        assert_eq!(refused, Some(Refused::PlaceholderIssuer), "{entered}");
        assert_eq!(fake.asked().await.len(), asked, "{entered}");
    }
    Ok(())
}

/// Both forms lead to the same document, so its own form is the exact one.
#[tokio::test]
async fn check_takes_the_slash_of_the_server() -> Result<()> {
    let fake = Fake::new().await?;
    let slash = format!("{ISSUER}/");
    for (entered, named) in [(ISSUER, slash.as_str()), (slash.as_str(), ISSUER)] {
        let keys = json!({"keys":[Signer::p256()?.jwk("one")?]});
        let body = with("issuer", json!(named))?;
        fake.says(vec![(DOCUMENT, ok(&body)), (KEYS, ok(&keys))])
            .await;
        assert_eq!(check(&fake.wire, OWN, entered).await?.issuer, named);
    }
    Ok(())
}

/// Nothing is sent for an address that this server knows or that nobody can use.
#[tokio::test]
async fn check_refuses_an_address_before_asking() -> Result<()> {
    let fake = Fake::new().await?;
    for (entered, expected) in [
        (OWN, Refused::OwnIssuer),
        ("https://issuer.test/", Refused::OwnIssuer),
        ("https://accounts.google.com", Refused::CatalogIssuer),
        ("https://accounts.google.com/", Refused::CatalogIssuer),
        ("https://gitlab.com", Refused::CatalogIssuer),
        ("https://sign-in.example.test:8443", Refused::PrivateAddress),
        ("https://10.0.0.1", Refused::PrivateAddress),
        ("http://sign-in.example.test", Refused::InvalidAddress),
        ("https://sign-in.example.test:443", Refused::InvalidAddress),
        (
            "https://sign-in.example.test/a/../b",
            Refused::InvalidAddress,
        ),
        (
            "https://sign-in.example.test/a/%2e%2E/b",
            Refused::InvalidAddress,
        ),
        (
            "https://sign-in.example.test/a%2fb",
            Refused::InvalidAddress,
        ),
        (
            "https://sign-in.example.test/a%5cb",
            Refused::InvalidAddress,
        ),
        ("https://sign-in.example.test?x", Refused::InvalidAddress),
        ("https://sign-in.example.test?", Refused::InvalidAddress),
        ("https://sign-in.example.test#", Refused::InvalidAddress),
        ("https://user@sign-in.example.test", Refused::InvalidAddress),
        ("https://@sign-in.example.test", Refused::InvalidAddress),
        (
            "https://sign-in.example.test/{tenantid}",
            Refused::InvalidAddress,
        ),
        ("https:sign-in.example.test", Refused::InvalidAddress),
        (" https://sign-in.example.test", Refused::InvalidAddress),
        ("", Refused::InvalidAddress),
    ] {
        let result = check(&fake.wire, OWN, entered).await;
        assert_eq!(result, Err(expected), "{entered}");
    }
    let long = format!("https://{HOST}/{}", "a".repeat(255));
    let result = check(&fake.wire, OWN, &long).await;
    assert_eq!(result, Err(Refused::InvalidAddress));
    assert_eq!(fake.asked().await.len(), 0);

    // One tenant is another server than the built-in entry for all of them.
    let tenant = "https://login.microsoftonline.com/11111111-2222-4333-8444-555555555555/v2.0";
    assert_eq!(known_already(OWN, tenant), Ok(()));
    Ok(())
}
