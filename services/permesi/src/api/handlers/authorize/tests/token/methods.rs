//! Every way to authenticate against every registered one, at each endpoint for applications.
use super::{
    introspection::{Api, post},
    *,
};

const ENDPOINTS: [&str; 3] = ["/token", "/revoke", "/introspect"];

/// What each endpoint needs besides the authentication. The code and the token are made up, so a
/// client that is accepted gets another answer than one that is refused.
fn request<'a>(path: &str, added: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut form = if path == "/token" {
        vec![
            ("grant_type", "authorization_code"),
            ("code", "unknown"),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ]
    } else {
        vec![("token", "unknown")]
    };
    form.extend_from_slice(added);
    form
}

#[tokio::test]
async fn client_authentication_accepts_only_the_registered_method() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "Confidential").await?;
    let (public, confidential) = (t.f.client.to_string(), api.client.to_string());
    let secret =
        String::from_utf8(STANDARD.decode(api.basic.strip_prefix("Basic ").context("no Basic")?)?)?
            .split_once(':')
            .context("no secret")?
            .1
            .to_owned();
    for client in [&public, &confidential] {
        let basic = format!("Basic {}", STANDARD.encode(format!("{client}:{secret}")));
        for path in ENDPOINTS {
            let id = ("client_id", client.as_str());
            let in_form = ("client_secret", secret.as_str());
            let assertion = ("client_assertion", "a.b.c");
            let registered = if client == &public { "none" } else { "basic" };
            for (method, header, added) in [
                ("none", None, vec![id]),
                ("basic", Some(basic.as_str()), vec![]),
                ("form", None, vec![id, in_form]),
                ("assertion", None, vec![id, assertion]),
                ("two", Some(basic.as_str()), vec![in_form]),
                ("two", Some(basic.as_str()), vec![assertion]),
                ("two", None, vec![id, in_form, assertion]),
            ] {
                let answer = post(&t.f.router, path, &request(path, &added), header).await?;
                // Asking about a token needs a secret, so a public client never gets that far.
                let accepted = method == registered && (path, method) != ("/introspect", "none");
                let expected = match (accepted, path, method) {
                    (true, "/token", _) => {
                        (StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}))
                    }
                    (true, "/revoke", _) => (StatusCode::OK, Value::Null),
                    (true, ..) => (StatusCode::OK, json!({"active": false})),
                    (false, _, "two") => {
                        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
                    }
                    (false, _, "basic") => {
                        (StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}))
                    }
                    _ => (StatusCode::BAD_REQUEST, json!({"error": "invalid_client"})),
                };
                assert_eq!(answer, expected, "{registered} client, {method} at {path}");
            }
        }
    }
    Ok(())
}

/// The refused program learns nothing, so the operator needs to find both methods in the log. No
/// hash worker is free here: the comparison has to come before the check of the secret.
#[tokio::test]
async fn client_authentication_logs_the_expected_method_before_any_hash() -> Result<()> {
    use tracing::instrument::WithSubscriber as _;
    let mut t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "Confidential").await?;
    t.f.router = service_utils::request_id::with_request_correlation(t.f.router.clone());
    // As a later version may leave it: a client that has a secret and authenticates otherwise.
    sqlx::raw_sql(
        "ALTER TABLE oauth_clients DROP CONSTRAINT oauth_clients_auth_method_check;
         UPDATE oauth_clients SET auth_method='private_key_jwt' WHERE client_type='confidential'",
    )
    .execute(&t.f.pool)
    .await?;
    let _busy = t.f.state.oauth.credentials.saturate_for_test()?;
    for path in ENDPOINTS {
        let recording = trace_recording();
        let (status, body) = post(
            &t.f.router,
            path,
            &request(path, &[]),
            Some(api.basic.as_str()),
        )
        .with_subscriber(recording.subscriber())
        .await?;
        assert_eq!(
            (status, body),
            (StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"})),
            "{path}"
        );
        let logs = recording.text("http.request")?;
        for part in [
            api.client.to_string().as_str(),
            "client_secret_basic",
            "private_key_jwt",
        ] {
            ensure!(
                logs.contains(part),
                "{part} is missing in the log of {path}"
            );
        }
        let sent = api.basic.strip_prefix("Basic ").context("no Basic")?;
        ensure!(
            !logs.contains(sent) && !logs.contains("pcs."),
            "a secret is in the log"
        );
    }
    Ok(())
}

/// `/introspect` finds the secret in a second query, when the method may have changed already.
#[tokio::test]
async fn introspection_finds_no_secret_of_a_client_with_another_method() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "Confidential").await?;
    let sent = STANDARD.decode(api.basic.strip_prefix("Basic ").context("no Basic")?)?;
    let sent = String::from_utf8(sent)?;
    let (_, secret) = sent.split_once(':').context("no secret")?;
    let credentials = &t.f.state.oauth.credentials;
    ensure!(
        credentials
            .reader(&t.f.pool, api.client, secret)
            .await
            .is_ok()
    );
    sqlx::raw_sql(
        "ALTER TABLE oauth_clients DROP CONSTRAINT oauth_clients_auth_method_check;
         UPDATE oauth_clients SET auth_method='private_key_jwt' WHERE client_type='confidential'",
    )
    .execute(&t.f.pool)
    .await?;
    ensure!(matches!(
        credentials.reader(&t.f.pool, api.client, secret).await,
        Err(crate::oauth::credentials::CredentialError::InvalidCredentials)
    ));
    Ok(())
}
