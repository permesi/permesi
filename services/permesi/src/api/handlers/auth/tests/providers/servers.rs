//! Operators add, change and remove servers of their own. The stand-in for the providers plays the
//! server; what it publishes is hostile where a test says so.

use super::*;

mod keycloak;
mod people;

const LIST: &str = "/v1/admin/providers";
const CHECK: &str = "/v1/admin/providers/check";
const ACME: &str = "/v1/admin/providers/oidc_acme";
const ISSUER: &str = "https://sso.example.test/realms/Staff";
const SECRET: &str = "a-secret-of-the-server";
const MARK: &str = "text-of-the-server";

/// A public key from RFC 7515, appendix A.3.
fn keys() -> Value {
    json!({"keys":[{"kty":"EC","crv":"P-256","kid":"a","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]})
}

fn document(changes: Value) -> Value {
    let mut document = json!({"issuer":ISSUER,"authorization_endpoint":format!("{ISSUER}/auth"),
        "token_endpoint":"https://token.example.net/token","jwks_uri":format!("{ISSUER}/keys"),
        "response_types_supported":["code"],"id_token_signing_alg_values_supported":["RS256"],
        "subject_types_supported":["public"]});
    merge(&mut document, changes);
    document
}

/// Replaces fields, and removes those that are null.
fn merge(target: &mut Value, changes: Value) {
    let (Some(target), Value::Object(changes)) = (target.as_object_mut(), changes) else {
        return;
    };
    for (name, value) in changes {
        if value.is_null() {
            target.remove(&name);
        } else {
            target.insert(name, value);
        }
    }
}

fn code(answer: &(StatusCode, Value)) -> (u16, &str) {
    let code = answer.1.pointer("/error/code").and_then(Value::as_str);
    (answer.0.as_u16(), code.unwrap_or_default())
}

impl Lab {
    /// An operator with a recent password.
    async fn recent() -> Result<Self> {
        let lab = Self::without_provider().await?;
        lab.f.confirm().await?;
        Ok(lab)
    }

    /// The server publishes this below `issuer`, and its keys.
    async fn publishes(&self, issuer: &str, document: &Value) {
        self.google.reset().await;
        let path = |address: &str| address.replacen("https://", "/", 1);
        let document_path = format!("{issuer}/.well-known/openid-configuration");
        for (address, body) in [
            (document_path, document.clone()),
            (format!("{issuer}/keys"), keys()),
        ] {
            Mock::given(method("GET"))
                .and(wiremock::matchers::path(path(&address)))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&self.google)
                .await;
        }
    }

    async fn check(&self) -> Result<Value> {
        let answer = self
            .send("POST", CHECK, Some(json!({ "address": ISSUER })))
            .await?;
        assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
        Ok(answer.1)
    }

    /// A complete request to add the server as it is published now.
    async fn wanted(&self, changes: Value) -> Result<Value> {
        self.publishes(ISSUER, &document(json!({}))).await;
        let digest = self.check().await?.get("digest").cloned();
        let mut wanted = json!({"provider":"oidc_acme","name":"Acme Staff","address":ISSUER,"digest":digest,
            "client_id":CLIENT_ID,"client_secret":SECRET,"enabled":true,"domains":["acme.example"],
            "entry":{"new_people":"listed","company_hours":8}});
        merge(&mut wanted, changes);
        Ok(wanted)
    }

    async fn add(&self, changes: Value) -> Result<(StatusCode, Value)> {
        let wanted = self.wanted(changes).await?;
        self.send("POST", LIST, Some(wanted)).await
    }

    /// Changes the server; what is not named stays as [`Self::wanted`] had it.
    async fn change(&self, changes: Value) -> Result<(StatusCode, Value)> {
        let mut settings =
            json!({"enabled":true,"client_id":CLIENT_ID,"revision":self.shown_revision().await?});
        merge(&mut settings, changes);
        self.send("PUT", ACME, Some(settings)).await
    }

    /// The one that the page of this server has now.
    async fn shown_revision(&self) -> Result<Value> {
        let (_, list) = self.send("GET", LIST, None).await?;
        let own = list.as_array().and_then(|list| list.last());
        let revision = own.and_then(|own| own.pointer("/custom/revision"));
        Ok(revision.cloned().unwrap_or_default())
    }

    async fn text(&self, query: &'static str) -> Result<String> {
        Ok(sqlx::query_scalar(query).fetch_one(self.pool()).await?)
    }

    async fn revision(&self) -> Result<String> {
        self.text("SELECT revision::text FROM identity_providers")
            .await
    }
}

/// Every route that makes this server send a request or changes something asks for the same proof.
#[tokio::test]
async fn added_server_needs_a_recent_operator() -> Result<()> {
    let lab = Lab::without_provider().await?;
    lab.publishes(ISSUER, &document(json!({}))).await;
    let new = json!({"provider":"oidc_acme","name":"Acme","address":ISSUER,"digest":"","client_id":"x",
        "client_secret":"x","enabled":true});
    let routes = [
        ("POST", CHECK, Some(json!({ "address": ISSUER }))),
        ("POST", LIST, Some(new)),
        (
            "PUT",
            ACME,
            Some(json!({"enabled":true,"client_id":"x","digest":""})),
        ),
        ("DELETE", ACME, None),
    ];
    for (method, path, body) in &routes {
        let answer = lab.send(method, path, body.clone()).await?;
        let expected = (401, "reauthentication_required");
        assert_eq!(code(&answer), expected, "{method} {path}");
        let admission = fitting_token(path)?;
        let anonymous = call(
            &lab.f.router,
            "nobody",
            &admission,
            method,
            path,
            body.clone(),
        );
        assert_eq!(anonymous.await?.0, StatusCode::UNAUTHORIZED);
    }
    lab.f.confirm().await?;
    lab.run("UPDATE platform_operators SET enabled=FALSE")
        .await?;
    for (method, path, body) in routes {
        let answer = lab.send(method, path, body).await?;
        assert_eq!(answer.0, StatusCode::FORBIDDEN, "{method} {path}");
    }
    assert_eq!(lab.calls_to_google().await, 0, "no request without them");
    assert_eq!(
        lab.count("SELECT count(*) FROM identity_providers").await?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn added_server_check_shows_what_would_be_used() -> Result<()> {
    let lab = Lab::recent().await?;
    let published = document(json!({"subject_types_supported":["public","pairwise"],
        "userinfo_endpoint":"https://sso.example.test/me","token_endpoint_auth_methods_supported":["client_secret_post"]}));
    lab.publishes(ISSUER, &published).await;
    let checked = lab.check().await?;
    for (name, value) in [
        ("issuer", json!(ISSUER)),
        ("authorization_endpoint", json!(format!("{ISSUER}/auth"))),
        ("token_endpoint", json!("https://token.example.net/token")),
        ("userinfo_endpoint", json!("https://sso.example.test/me")),
        ("other_hosts", json!(["token.example.net"])),
        ("client_auth", json!("post")),
        ("names_issuer", json!(false)),
        ("address_proof", json!("email_verified")),
        ("subjects", json!("both")),
    ] {
        assert_eq!(checked.get(name), Some(&value), "{name}");
    }
    // Capital letters in the host are the same server; in the path they are not.
    let shouted = json!({"address":ISSUER.replace("sso.example.test","SSO.Example.TEST")});
    let answer = lab.send("POST", CHECK, Some(shouted)).await?;
    assert_eq!(answer, (StatusCode::OK, checked));
    let other_path = json!({"address":ISSUER.to_lowercase()});
    let answer = lab.send("POST", CHECK, Some(other_path)).await?;
    assert_eq!(code(&answer), (422, "document_not_found"));

    Ok(())
}

#[tokio::test]
async fn added_server_check_gives_fixed_reasons() -> Result<()> {
    let lab = Lab::recent().await?;
    for address in [
        "",
        "sso.example.test",
        "http://sso.example.test",
        "https://user@sso.example.test",
        "https://sso.example.test/?a=b",
        "https://sso.example.test/#a",
        "https://sso.example.test/a/../b",
        "https://sso.example.test/%2e%2e/b",
        "javascript:alert(1)",
    ] {
        let answer = lab
            .send("POST", CHECK, Some(json!({ "address": address })))
            .await?;
        assert_eq!(
            code(&answer),
            (400, "invalid_provider_address"),
            "{address}"
        );
    }
    for (address, expected) in [
        ("https://10.0.0.1", "private_address"),
        ("https://[::1]", "private_address"),
        ("https://sso.example.test:8443", "private_address"),
        ("https://issuer.test", "own_issuer"),
        ("https://accounts.google.com", "catalog_issuer"),
    ] {
        let answer = lab
            .send("POST", CHECK, Some(json!({ "address": address })))
            .await?;
        assert_eq!(code(&answer), (422, expected), "{address}");
    }
    // Nothing of what the server sent is repeated.
    for (changes, expected) in [
        (
            json!({"issuer":"https://text-of-the-server.example"}),
            "issuer_differs",
        ),
        (
            json!({"issuer":"https://sso.example.test/{tenantid}"}),
            "placeholder_issuer",
        ),
        (json!({"response_types_supported":[MARK]}), "no_code_flow"),
        (
            json!({"id_token_signing_alg_values_supported":["none","HS256",MARK]}),
            "no_algorithm",
        ),
        (
            json!({"token_endpoint_auth_methods_supported":[MARK]}),
            "no_client_method",
        ),
        (
            json!({"code_challenge_methods_supported":["plain"]}),
            "no_s256",
        ),
        (
            json!({"jwks_uri":"https://sso.example.test/text-of-the-server"}),
            "no_keys",
        ),
        (json!({"token_endpoint":null}), "not_a_document"),
        (
            json!({"token_endpoint":"http://text-of-the-server.example"}),
            "not_a_document",
        ),
        (
            json!({"token_endpoint":"https://192.168.0.1/text-of-the-server"}),
            "private_address",
        ),
    ] {
        lab.publishes(ISSUER, &document(changes)).await;
        let answer = lab
            .send("POST", CHECK, Some(json!({ "address": ISSUER })))
            .await?;
        assert_eq!(code(&answer), (422, expected));
        assert!(!answer.1.to_string().contains(MARK), "{answer:?}");
    }
    assert_eq!(
        lab.count("SELECT count(*) FROM identity_providers").await?,
        0
    );
    Ok(())
}

/// Nobody can use this server to look at many others at once.
#[tokio::test]
async fn added_server_checks_take_turns() -> Result<()> {
    let lab = Lab::recent().await?;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_delay(Duration::from_millis(300)))
        .mount(&lab.google)
        .await;
    let check = || lab.send("POST", CHECK, Some(json!({ "address": ISSUER })));
    let (one, two, three, four) = tokio::join!(check(), check(), check(), check());
    let answers = [one?, two?, three?, four?];
    let with = |expected| answers.iter().filter(|one| code(one) == expected).count();
    assert_eq!(with((422, "document_not_found")), 2, "{answers:?}");
    assert_eq!(with((429, "provider_check_busy")), 2, "{answers:?}");
    assert_eq!(lab.calls_to_google().await, 2);
    Ok(())
}

#[tokio::test]
async fn added_server_is_stored_with_its_first_rules() -> Result<()> {
    let lab = Lab::recent().await?;
    let rules = json!({"initial_rules":["@acme.example","Guest@acme.example"]});
    let (status, added) = lab.add(rules).await?;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    for (pointer, value) in [
        ("/provider", json!("oidc_acme")),
        ("/name", json!("Acme Staff")),
        ("/address", json!(ISSUER)),
        ("/asks_address", json!(false)),
        ("/enabled", json!(true)),
        ("/has_secret", json!(true)),
        (
            "/redirect_uri",
            json!("https://issuer.test/v1/auth/provider/oidc_acme/callback"),
        ),
        ("/entry", json!({"new_people":"listed","company_hours":8})),
        ("/entry_modes", json!(["nobody", "listed", "anyone"])),
        (
            "/custom/domains",
            json!([{"domain":"acme.example","accounts":0,"rules":2}]),
        ),
        ("/custom/server/other_hosts", json!(["token.example.net"])),
        ("/custom/server/names_issuer", json!(false)),
        ("/custom/pairwise", json!(false)),
        ("/custom/rules", json!(2)),
    ] {
        assert_eq!(added.pointer(pointer), Some(&value), "{pointer}");
    }
    let (_, list) = lab.send("GET", LIST, None).await?;
    assert_eq!(list.as_array().and_then(|list| list.last()), Some(&added));
    assert!(!list.to_string().contains(SECRET));
    let stored = lab
        .text("SELECT to_jsonb(p)::text FROM identity_providers p")
        .await?;
    assert!(stored.contains("vault:v1:") && !stored.contains(SECRET));
    let history = lab
        .text(
            "SELECT concat_ws(' ',action,name,domains::text,endpoint_hosts::text,secret_replaced,new_people)
             FROM identity_provider_audit_log",
        )
        .await?;
    assert_eq!(
        history,
        "add Acme Staff {acme.example} {authorization=sso.example.test,token=token.example.net,jwks=sso.example.test} t listed"
    );

    // One issuer, one ID and one name each.
    let other = json!({"provider":"oidc_other","name":"Other"});
    assert_eq!(
        code(
            &lab.send("POST", CHECK, Some(json!({ "address": ISSUER })))
                .await?
        ),
        (409, "issuer_taken")
    );
    let mut wanted = json!({"provider":"oidc_acme","name":"Other","address":ISSUER,"digest":null,
        "client_id":CLIENT_ID,"client_secret":SECRET,"enabled":true});
    let again = json!({"address":ISSUER,"provider":"oidc_acme"});
    let (_, checked) = lab.send("POST", CHECK, Some(again)).await?;
    merge(&mut wanted, json!({"digest":checked.get("digest")}));
    let answer = lab.send("POST", LIST, Some(wanted.clone())).await?;
    assert_eq!(code(&answer), (409, "provider_id_taken"));
    merge(&mut wanted, other);
    let answer = lab.send("POST", LIST, Some(wanted)).await?;
    assert_eq!(code(&answer), (409, "issuer_taken"));
    Ok(())
}

/// A page that was open since before must not undo what another operator did, also when only who may
/// come in changed.
#[tokio::test]
async fn added_server_change_needs_the_settings_it_was_made_for() -> Result<()> {
    let lab = Lab::recent().await?;
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    for change in [
        json!({"entry":{"new_people":"nobody","company_hours":8}}),
        json!({"entry":{"new_people":"nobody","company_hours":9}}),
        json!({"enabled":false,"domains":[]}),
    ] {
        let seen = lab.shown_revision().await?;
        assert_eq!(lab.change(change).await?.0, StatusCode::OK);
        let stale = json!({"enabled":true,"domains":["acme.example"],"revision":seen,
            "entry":{"new_people":"anyone","company_hours":24}});
        let answer = lab.change(stale).await?;
        assert_eq!(code(&answer), (409, "provider_changed"));
    }
    let answer = lab.change(json!({"revision":null})).await?;
    assert_eq!(code(&answer), (400, "provider_revision_required"));
    let left = "SELECT concat_ws(' ',enabled,domains::text,new_people,company_hours) FROM identity_providers";
    assert_eq!(lab.text(left).await?, "f {} nobody 9");
    Ok(())
}

/// The history shows that people would type their password somewhere else, also when that is a host
/// the server used before.
#[tokio::test]
async fn history_shows_where_the_sign_in_page_moved() -> Result<()> {
    let lab = Lab::recent().await?;
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    let moved = json!({"authorization_endpoint":"https://token.example.net/auth"});
    lab.publishes(ISSUER, &document(moved)).await;
    let again = json!({"address":ISSUER,"provider":"oidc_acme"});
    let (_, checked) = lab.send("POST", CHECK, Some(again)).await?;
    let answer = lab.change(json!({"digest":checked.get("digest")})).await?;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let hosts = "SELECT endpoint_hosts[1] FROM identity_provider_audit_log ORDER BY created_at DESC LIMIT 1";
    assert_eq!(lab.text(hosts).await?, "authorization=token.example.net");
    Ok(())
}

/// The built-in provider for this server exists already, with the same people.
#[tokio::test]
async fn added_server_is_no_second_entry_for_a_built_in_one() -> Result<()> {
    let lab = Lab::recent().await?;
    let wanted = lab.wanted(json!({})).await?;
    lab.run(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address)
             VALUES ('gitlab','x','vault:v1:x',FALSE,'https://sso.example.test/realms/Staff/')",
    )
    .await?;
    let check = json!({ "address": ISSUER });
    for (path, body) in [(CHECK, check), (LIST, wanted)] {
        let answer = lab.send("POST", path, Some(body)).await?;
        assert_eq!(code(&answer), (409, "issuer_taken"), "{path}");
    }
    Ok(())
}

/// One server has one entry, whichever is entered first, also with or without the slash. An entry that
/// shared its server before this rule still works and can be turned off.
#[tokio::test]
async fn built_in_provider_is_no_second_entry_for_a_server() -> Result<()> {
    const SERVER: &str = "https://sso.example.test";
    let lab = Lab::recent().await?;
    let save = |provider: &str, address: &str, enabled: bool| {
        let path = format!("{LIST}/{provider}");
        let body = json!({"enabled":enabled,"client_id":CLIENT_ID,"client_secret":SECRET,"address":address});
        let lab = &lab;
        async move { lab.send("PUT", &path, Some(body)).await }
    };
    let entries = "SELECT COALESCE(string_agg(concat_ws(' ',provider,address,enabled),', ' ORDER BY provider),'')
         FROM identity_providers";

    assert_eq!(save("gitlab", SERVER, false).await?.0, StatusCode::OK);
    let answer = save("permesi", SERVER, true).await?;
    assert_eq!(
        code(&answer),
        (409, "issuer_taken"),
        "turned off counts, too"
    );
    let other = "https://other.example.test";
    assert_eq!(save("permesi", other, true).await?.0, StatusCode::OK);
    let answer = save("permesi", SERVER, true).await?;
    assert_eq!(code(&answer), (409, "issuer_taken"), "nor by a change");
    assert_eq!(
        lab.text(entries).await?,
        format!("gitlab {SERVER} f, permesi {other} t")
    );

    // A server that somebody added, with the slash that GitLab's address can't have.
    lab.run("TRUNCATE identity_providers CASCADE").await?;
    let slash = format!("{SERVER}/");
    let published = document(json!({"issuer":slash,"jwks_uri":format!("{SERVER}/keys")}));
    lab.publishes(SERVER, &published).await;
    let check = json!({ "address": SERVER });
    let (status, checked) = lab.send("POST", CHECK, Some(check)).await?;
    assert_eq!(status, StatusCode::OK, "{checked}");
    let new = json!({"provider":"oidc_acme","name":"Acme","address":slash,"digest":checked.get("digest"),
        "client_id":CLIENT_ID,"client_secret":SECRET,"enabled":true});
    let answer = lab.send("POST", LIST, Some(new)).await?;
    assert_eq!(answer.0, StatusCode::CREATED, "{answer:?}");
    for provider in ["gitlab", "permesi"] {
        let answer = save(provider, SERVER, true).await?;
        assert_eq!(code(&answer), (409, "issuer_taken"), "{provider}");
    }
    assert_eq!(lab.text(entries).await?, format!("oidc_acme {slash} t"));

    lab.run(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address)
             VALUES ('gitlab','x','vault:v1:x',TRUE,'https://sso.example.test')",
    )
    .await?;
    let (status, list) = lab.send("GET", LIST, None).await?;
    assert_eq!(status, StatusCode::OK, "{list}");
    for enabled in [true, false] {
        assert_eq!(save("gitlab", SERVER, enabled).await?.0, StatusCode::OK);
    }
    Ok(())
}

/// Two operators who enter the same server at the same moment for two providers.
#[tokio::test]
async fn built_in_providers_take_turns_with_the_same_server() -> Result<()> {
    let lab = Lab::recent().await?;
    let body = json!({"enabled":true,"client_id":CLIENT_ID,"client_secret":SECRET,
        "address":"https://sso.example.test"});
    // One operator alone would wait for their own session.
    let save = async |token, path| {
        let admission = fitting_token(path)?;
        let body = Some(body.clone());
        call(&lab.f.router, token, &admission, "PUT", path, body).await
    };
    // Both have passed every check and wait to store when the lock goes.
    let mut holder = lab.pool().begin().await?;
    sqlx::query("LOCK TABLE identity_providers IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *holder)
        .await?;
    let (one, two, released) = tokio::join!(
        save(&lab.f.token, "/v1/admin/providers/gitlab"),
        save(&lab.f.other_token, "/v1/admin/providers/permesi"),
        async {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            holder.commit().await
        }
    );
    released?;
    let answers = [one?, two?];
    let with = |expected| answers.iter().filter(|one| code(one) == expected).count();
    assert_eq!(with((200, "")), 1, "{answers:?}");
    assert_eq!(with((409, "issuer_taken")), 1, "{answers:?}");
    assert_eq!(
        lab.count("SELECT count(*) FROM identity_providers").await?,
        1
    );
    Ok(())
}

/// Nothing is stored unless all of it can be, and a wrong value costs no request.
#[tokio::test]
async fn added_server_refuses_what_people_could_mistake() -> Result<()> {
    let lab = Lab::recent().await?;
    let wanted = lab.wanted(json!({})).await?;
    let before = lab.calls_to_google().await;
    for (changes, expected) in [
        (json!({"provider":"google"}), "invalid_provider_id"),
        (json!({"provider":"acme"}), "invalid_provider_id"),
        (json!({"provider":"check"}), "invalid_provider_id"),
        (json!({"provider":"oidc_a"}), "invalid_provider_id"),
        (json!({"provider":"oidc_A/../b"}), "invalid_provider_id"),
        (json!({"name":""}), "invalid_provider_name"),
        (json!({"name":"\u{200b}"}), "invalid_provider_name"),
        (
            json!({"name":"Acme\u{202e}elgooG"}),
            "invalid_provider_name",
        ),
        (
            json!({"name":"Acme\r\nBcc: a@b.example"}),
            "invalid_provider_name",
        ),
        (json!({"client_id":"a b"}), "invalid_provider_settings"),
        (json!({"client_secret":""}), "invalid_provider_settings"),
        (json!({"domains":["1.2.3.4"]}), "invalid_provider_domains"),
        (
            json!({"domains":["-a.example"]}),
            "invalid_provider_domains",
        ),
        (
            json!({"domains":["acme.example","gmail.com"]}),
            "public_domain",
        ),
        (json!({"domains":[]}), "provider_confirms_no_addresses"),
        (
            json!({"entry":{"new_people":"anyone","company_hours":0}}),
            "invalid_company_hours",
        ),
        (
            json!({"initial_rules":["@evil.example"]}),
            "domain_not_confirmed",
        ),
        (
            json!({"initial_rules":["a@sub.acme.example"]}),
            "domain_not_confirmed",
        ),
        (json!({"initial_rules":["acme"]}), "invalid_entry_rule"),
        (
            json!({"domains":null,"entry":null,"initial_rules":["@acme.example"]}),
            "provider_confirms_no_addresses",
        ),
    ] {
        let mut body = wanted.clone();
        merge(&mut body, changes.clone());
        let answer = lab.send("POST", LIST, Some(body)).await?;
        assert_eq!(code(&answer), (400, expected), "{changes}");
    }
    assert_eq!(lab.calls_to_google().await, before);

    for (changes, expected) in [
        (json!({"name":"google"}), "provider_name_taken"),
        (json!({"name":"Git-Hub"}), "provider_name_taken"),
        // The second rule fails after the server and the first one were written.
        (
            json!({"domains":["acme.example","deletion-browser.test"],
                "initial_rules":["@acme.example","other@deletion-browser.test"]}),
            "account_exists",
        ),
        (
            json!({"initial_rules":vec!["@acme.example"; 51]}),
            "too_many_entry_rules",
        ),
        (json!({"digest":"0"}), "provider_document_changed"),
    ] {
        let mut body = wanted.clone();
        merge(&mut body, changes.clone());
        let answer = lab.send("POST", LIST, Some(body)).await?;
        assert_eq!(code(&answer), (409, expected), "{changes}");
    }
    // The server moves its token address between the check and the confirmation.
    let moved = document(json!({"token_endpoint":"https://evil.example/token"}));
    lab.publishes(ISSUER, &moved).await;
    let answer = lab.send("POST", LIST, Some(wanted.clone())).await?;
    assert_eq!(code(&answer), (409, "provider_document_changed"));
    for table in [
        "SELECT count(*) FROM identity_providers",
        "SELECT count(*) FROM entry_rules",
        "SELECT count(*) FROM identity_provider_audit_log",
        "SELECT count(*) FROM entry_rule_audit_log",
    ] {
        assert_eq!(lab.count(table).await?, 0, "{table}");
    }

    lab.run(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address,name,domains,
             authorization_endpoint,token_endpoint,jwks_uri,client_auth,names_issuer,pairwise,discovered_at)
         SELECT 'oidc_n'||n,'x','vault:v1:x',FALSE,'https://n'||n||'.example','N '||n,'{}','https://a.example',
             'https://a.example','https://a.example','basic',FALSE,FALSE,NOW() FROM generate_series(1,16) n",
    )
    .await?;
    lab.publishes(ISSUER, &document(json!({}))).await;
    let answer = lab.send("POST", LIST, Some(wanted)).await?;
    assert_eq!(code(&answer), (409, "too_many_providers"));
    Ok(())
}

#[tokio::test]
async fn added_server_changes_without_moving_the_secret() -> Result<()> {
    let lab = Lab::recent().await?;
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    let revision = lab.revision().await?;
    let (status, body) = lab.change(json!({"address":ISSUER})).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(lab.revision().await?, revision, "nothing changed");
    assert_eq!(body.pointer("/entry/company_hours"), Some(&json!(8)));

    let entry = json!({"new_people":"anyone","company_hours":24});
    let named = json!({"name":"Acme 2","domains":["b.example","acme.example"],"entry":entry});
    let (status, body) = lab.change(named).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.get("name"), Some(&json!("Acme 2")));
    assert_eq!(
        body.pointer("/custom/domains/0/domain"),
        Some(&json!("b.example"))
    );
    assert_ne!(lab.revision().await?, revision, "pending sign-ins end");

    for (changes, expected) in [
        (
            json!({"address":"https://evil.example"}),
            (400, "provider_address_fixed"),
        ),
        (json!({"name":" "}), (400, "invalid_provider_name")),
        (json!({"name":"Google"}), (409, "provider_name_taken")),
        (json!({"domains":["gmail.com"]}), (400, "public_domain")),
        (
            json!({"client_id":"another"}),
            (409, "client_secret_required"),
        ),
        (json!({"digest":"0"}), (409, "provider_document_changed")),
    ] {
        let answer = lab.change(changes.clone()).await?;
        assert_eq!(code(&answer), expected, "{changes}");
    }
    // A later version may refuse what is stored. The server can be turned off all the same.
    lab.run("UPDATE identity_providers SET name='Google',domains='{gmail.com,acme.example}'")
        .await?;
    let kept = json!({"enabled":false,"name":"Google","domains":["gmail.com","acme.example"]});
    let (status, body) = lab.change(kept).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let repaired = json!({"name":"Acme 2","domains":["b.example","acme.example"]});
    assert_eq!(lab.change(repaired).await?.0, StatusCode::OK);

    let builtin = json!({"enabled":false,"client_id":"x","client_secret":"x","name":"Mine"});
    let answer = lab.send("PUT", SETTINGS, Some(builtin)).await?;
    assert_eq!(code(&answer), (400, "invalid_provider_settings"));

    // Another token address needs the digest and the secret: the stored one can't go there.
    let moved = document(
        json!({"token_endpoint":"https://new.example.net/token","subject_types_supported":["pairwise"]}),
    );
    lab.publishes(ISSUER, &moved).await;
    let again = json!({"address":ISSUER,"provider":"oidc_acme"});
    let (_, checked) = lab.send("POST", CHECK, Some(again)).await?;
    let digest = checked.get("digest").cloned();
    let answer = lab.change(json!({ "digest": digest })).await?;
    assert_eq!(code(&answer), (409, "client_secret_required"));
    let stored = "SELECT token_endpoint FROM identity_providers";
    assert_eq!(lab.text(stored).await?, "https://token.example.net/token");
    let confirmed = json!({"digest":digest,"client_secret":SECRET});
    let (status, body) = lab.change(confirmed).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(lab.text(stored).await?, "https://new.example.net/token");
    assert_eq!(body.pointer("/custom/pairwise"), Some(&json!(true)));

    // Everybody would be somebody else there.
    lab.run("INSERT INTO user_identities (user_id,provider,subject) SELECT id,'oidc_acme','1' FROM users LIMIT 1")
        .await?;
    let other = json!({"client_id":"another","client_secret":SECRET});
    let answer = lab.change(other).await?;
    assert_eq!(code(&answer), (409, "provider_client_in_use"));

    // Without a domain nobody new can come in.
    let (status, body) = lab.change(json!({"domains":[]})).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.get("entry_modes"), Some(&json!([])));
    assert_eq!(
        lab.text("SELECT new_people FROM identity_providers")
            .await?,
        "nobody"
    );
    let replaced = "SELECT string_agg(action||secret_replaced::text,' ' ORDER BY created_at) FROM identity_provider_audit_log";
    assert_eq!(
        lab.text(replaced).await?,
        "addtrue changefalse changefalse changefalse changefalse changetrue changefalse"
    );
    Ok(())
}

/// A server that stops or starts naming itself has to be seen: its answers are refused until the
/// new value is stored.
#[tokio::test]
async fn added_server_shows_and_takes_over_whether_it_names_itself() -> Result<()> {
    let lab = Lab::recent().await?;
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    for names in [true, false] {
        let published =
            document(json!({ "authorization_response_iss_parameter_supported": names }));
        lab.publishes(ISSUER, &published).await;
        let again = json!({"address":ISSUER,"provider":"oidc_acme"});
        let (status, checked) = lab.send("POST", CHECK, Some(again)).await?;
        assert_eq!(status, StatusCode::OK, "{checked}");
        assert_eq!(checked.get("names_issuer"), Some(&json!(names)));
        let before = lab.text("SELECT names_issuer::text FROM identity_providers");
        assert_eq!(
            before.await?,
            (!names).to_string(),
            "a check stores nothing"
        );
        let (status, body) = lab
            .change(json!({ "digest": checked.get("digest") }))
            .await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body.pointer("/custom/server/names_issuer"),
            Some(&json!(names))
        );
    }
    Ok(())
}

/// A ciphertext works only for the client ID, issuer and token address it was made for.
#[tokio::test]
async fn added_server_secret_is_bound_to_where_it_goes() -> Result<()> {
    let lab = Lab::recent().await?;
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    let providers = lab.f.state.auth.providers().context("providers")?;
    let provider = || Provider::stored("oidc_acme").context("an ID");
    let opened = providers.test_unseal(lab.pool(), provider()?).await?;
    assert_eq!(opened, SECRET);
    for tampering in [
        "UPDATE identity_providers SET token_endpoint='https://evil.example/token'",
        "UPDATE identity_providers SET token_endpoint='https://token.example.net/token',client_id='another'",
        "UPDATE identity_providers SET client_id='instance.apps.example',address='https://evil.example'",
    ] {
        lab.run(tampering).await?;
        let opened = providers.test_unseal(lab.pool(), provider()?).await;
        assert!(opened.is_err(), "{tampering}");
    }
    Ok(())
}

#[tokio::test]
async fn added_server_goes_only_when_nobody_needs_it() -> Result<()> {
    let lab = Lab::recent().await?;
    let missing = lab.send("DELETE", ACME, None).await?;
    assert_eq!(code(&missing), (404, "not_found"));
    let builtin = lab.send("DELETE", SETTINGS, None).await?;
    assert_eq!(code(&builtin), (400, "built_in_provider"));
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    let answer = lab.send("DELETE", ACME, None).await?;
    assert_eq!(code(&answer), (409, "provider_enabled"));
    let off = json!({"enabled":false});
    assert_eq!(lab.change(off).await?.0, StatusCode::OK);
    for (uses, ends) in [
        (
            "INSERT INTO user_identities (user_id,provider,subject) SELECT id,'oidc_acme','1' FROM users LIMIT 1",
            "DELETE FROM user_identities",
        ),
        (
            "INSERT INTO user_origins (user_id,provider,subject,address,company)
             SELECT id,'oidc_acme','1','a@acme.example',FALSE FROM users WHERE email LIKE 'other@%'",
            "DELETE FROM user_origins",
        ),
        (
            "INSERT INTO entry_rules (provider,application_id,kind,value)
             SELECT 'oidc_acme',id,'domain','acme.example' FROM applications",
            "DELETE FROM entry_rules",
        ),
    ] {
        lab.run(uses).await?;
        let answer = lab.send("DELETE", ACME, None).await?;
        assert_eq!(code(&answer), (409, "provider_in_use"), "{uses}");
        lab.run(ends).await?;
    }
    let (status, _) = lab.send("DELETE", ACME, None).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let actions =
        "SELECT string_agg(action,' ' ORDER BY created_at) FROM identity_provider_audit_log
        WHERE provider='oidc_acme'";
    assert_eq!(lab.text(actions).await?, "add change remove");
    // The way out of a wrong address: the same ID again.
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    Ok(())
}

#[tokio::test]
async fn added_server_rules_stay_inside_of_its_domains() -> Result<()> {
    let lab = Lab::recent().await?;
    let rules = format!("{ACME}/rules");
    let company = json!({"value":"@acme.example"});
    let answer = lab.send("POST", &rules, Some(company.clone())).await?;
    assert_eq!(code(&answer), (404, "not_found"));
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    for value in ["@evil.example", "a@evil.example", "@sub.acme.example"] {
        let answer = lab
            .send("POST", &rules, Some(json!({ "value": value })))
            .await?;
        assert_eq!(code(&answer), (400, "domain_not_confirmed"), "{value}");
    }
    let (status, rule) = lab.send("POST", &rules, Some(company)).await?;
    assert_eq!(status, StatusCode::OK, "{rule}");
    let (_, list) = lab.send("GET", &rules, None).await?;
    assert_eq!(list, json!([rule]));
    let id = rule.get("id").and_then(Value::as_str).context("an ID")?;
    let (status, _) = lab.send("DELETE", &format!("{rules}/{id}"), None).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    Ok(())
}

/// Somebody at each domain with an open session, and an address rule that is in use.
const PEOPLE: [&str; 4] = [
    "INSERT INTO users (email,status) VALUES ('ann@acme.example','active'),('bob@b.example','active'),('cleo@b.example','active')",
    "INSERT INTO user_origins (user_id,provider,subject,address,organization,company)
     SELECT id,'oidc_acme',email,email,split_part(email::text,'@',2),email<>'cleo@b.example' FROM users WHERE email LIKE '%.example'",
    "UPDATE entry_rules SET subject=value WHERE kind='address'",
    "INSERT INTO user_sessions (user_id,session_hash,expires_at)
     SELECT id,sha256(email::text::bytea),NOW()+INTERVAL '1 hour' FROM users WHERE email LIKE '%.example'",
];

#[tokio::test]
async fn removed_domain_ends_sessions_and_rules_at_once() -> Result<()> {
    let lab = Lab::recent().await?;
    let server = json!({"domains":["acme.example","b.example"],
        "initial_rules":["@acme.example","@b.example","cleo@b.example"]});
    let (status, body) = lab.add(server).await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    lab.run("INSERT INTO entry_rules (provider,application_id,kind,value) SELECT 'oidc_acme',id,'domain','b.example' FROM applications")
        .await?;
    for statement in PEOPLE {
        lab.run(statement).await?;
    }
    let (_, list) = lab.send("GET", LIST, None).await?;
    let domains = list
        .as_array()
        .and_then(|list| list.last())
        .and_then(|last| last.pointer("/custom/domains"));
    let expected = json!([{"domain":"acme.example","accounts":1,"rules":1},{"domain":"b.example","accounts":2,"rules":3}]);
    assert_eq!(domains, Some(&expected));
    let allowed = "SELECT string_agg(split_part(email::text,'@',1),' ' ORDER BY email) FROM users
        WHERE email LIKE '%.example' AND session_allowed(id)";
    let sessions = "SELECT string_agg(split_part(email::text,'@',1),' ' ORDER BY email) FROM users
        JOIN user_sessions s ON s.user_id=users.id WHERE email LIKE '%.example'";
    assert_eq!(lab.text(allowed).await?, "ann bob cleo");

    // Another change leaves them alone.
    let renamed = json!({"name":"Acme","domains":["b.example","acme.example"]});
    assert_eq!(lab.change(renamed).await?.0, StatusCode::OK);
    assert_eq!(lab.text(sessions).await?, "ann bob cleo");

    let (status, body) = lab.change(json!({"domains":["acme.example"]})).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(lab.text(allowed).await?, "ann");
    assert_eq!(lab.text(sessions).await?, "ann");
    let rules = "SELECT string_agg(value,' ') FROM entry_rules";
    assert_eq!(lab.text(rules).await?, "acme.example");
    let history = "SELECT string_agg(value||' '||(application_id IS NOT NULL)::text,', ' ORDER BY value,application_id IS NOT NULL)
        FROM entry_rule_audit_log WHERE action='remove'";
    assert_eq!(
        lab.text(history).await?,
        "b.example false, b.example true, cleo@b.example false"
    );
    // Neither an old rule nor letting anyone in brings somebody of another domain back.
    lab.run(
        "INSERT INTO entry_rules (provider,kind,value) VALUES ('oidc_acme','domain','b.example')",
    )
    .await?;
    assert_eq!(lab.text(allowed).await?, "ann");
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    assert_eq!(lab.text(allowed).await?, "ann");

    // Without any domain nobody of the server stays.
    let (status, body) = lab.change(json!({"domains":[]})).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    for table in [
        "SELECT count(*) FROM entry_rules",
        "SELECT count(*) FROM users JOIN user_sessions s ON s.user_id=users.id WHERE email LIKE '%.example'",
    ] {
        assert_eq!(lab.count(table).await?, 0, "{table}");
    }
    Ok(())
}

/// Operators and people read the name that was entered, and the ID once the server is gone.
#[tokio::test]
async fn added_server_is_shown_by_its_name() -> Result<()> {
    let lab = Lab::recent().await?;
    assert_eq!(lab.add(json!({})).await?.0, StatusCode::CREATED);
    lab.run("INSERT INTO user_identities (user_id,provider,subject) SELECT id,'oidc_acme','1' FROM users WHERE email LIKE 'other@%'")
        .await?;
    lab.run("INSERT INTO user_origins (user_id,provider,subject,address,company)
             SELECT id,'oidc_acme','1','a@acme.example',FALSE FROM users WHERE email LIKE 'other@%'")
        .await?;
    lab.run("INSERT INTO sign_in_activity (user_id,kind,outcome,method) SELECT id,'login','success','provider:oidc_acme' FROM users WHERE email LIKE 'other@%'")
        .await?;
    let other = lab
        .text("SELECT id::text FROM users WHERE email LIKE 'other@%'")
        .await?;
    let user = format!("/v1/users/{other}");
    let shown = async || -> Result<Vec<Option<Value>>> {
        let (_, found) = lab
            .send("POST", "/v1/users/search", Some(json!({"search":"other@"})))
            .await?;
        let (_, user) = lab.send("GET", &user, None).await?;
        let (_, activity) = lab.send("GET", "/v1/admin/activity", None).await?;
        let provider = activity
            .pointer("/items")
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item.get("method") == Some(&json!("provider:oidc_acme")))
            })
            .and_then(|item| item.get("provider_name").cloned());
        Ok(vec![
            found.pointer("/users/0/sign_in/providers/0/name").cloned(),
            user.get("came_with").cloned(),
            provider,
        ])
    };
    let name = Some(json!("Acme Staff"));
    assert_eq!(shown().await?, [name.clone(), name.clone(), name]);
    lab.run("DELETE FROM user_origins").await?;
    lab.run("DELETE FROM user_identities").await?;
    assert_eq!(
        lab.change(json!({"enabled":false})).await?.0,
        StatusCode::OK
    );
    assert_eq!(
        lab.send("DELETE", ACME, None).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        shown().await?.last(),
        Some(&Some(json!("oidc_acme"))),
        "the history stays readable"
    );
    Ok(())
}
