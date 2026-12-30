//! An admission token fits only what it was requested for, on the real routes.
//!
//! The steps come from the API description, so that a new one cannot be left out here.

use super::{
    application_deletion::{Fixture, call, router},
    *,
};
use admission_token::AdmissionPurpose::{self, Account, Limit, Login, Reset, Signup};
use serde_json::Value;
use std::collections::BTreeSet;

const PURPOSES: [AdmissionPurpose; 5] = [Signup, Login, Reset, Account, Limit];

const LINK: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Method, path, the purpose it accepts and a body that is read before the token.
type Step = (&'static str, &'static str, AdmissionPurpose, Value);

/// The steps of somebody who is not signed in and wants to be.
fn entry_steps() -> Vec<Step> {
    let nobody = "nobody@example.com";
    let login =
        json!({"email": nobody, "login_id": Uuid::nil(), "credential_finalization": "AA=="});
    let assertion = json!({"id": "AAAA", "rawId": "AAAA", "type": "public-key", "extensions": {},
        "response": {"authenticatorData": "AAAA", "clientDataJSON": "AAAA", "signature": "AAAA", "userHandle": null}});
    vec![
        (
            "POST",
            "/v1/auth/opaque/signup/start",
            Signup,
            json!({"email": nobody, "registration_request": "AA=="}),
        ),
        (
            "POST",
            "/v1/auth/opaque/signup/finish",
            Signup,
            json!({"email": nobody, "registration_record": "AA=="}),
        ),
        (
            "POST",
            "/v1/auth/verify-email",
            Signup,
            json!({"token": LINK}),
        ),
        (
            "POST",
            "/v1/auth/resend-verification",
            Signup,
            json!({"email": "pending@example.com"}),
        ),
        (
            "POST",
            "/v1/auth/opaque/login/start",
            Login,
            json!({"email": nobody, "credential_request": "AA=="}),
        ),
        ("POST", "/v1/auth/opaque/login/finish", Login, login),
        ("POST", "/v1/auth/passkey/login/start", Login, json!({})),
        (
            "POST",
            "/v1/auth/passkey/login/finish",
            Login,
            json!({"auth_id": Uuid::nil(), "response": assertion}),
        ),
        (
            "POST",
            "/v1/auth/provider/{provider}/login",
            Login,
            json!({}),
        ),
    ]
}

/// The steps of resetting a password, of a signed-in account and of a blocked network.
fn other_steps() -> Vec<Step> {
    let reauth = json!({"login_id": Uuid::nil(), "credential_finalization": "AA=="});
    let credential = json!({"id": "AAAA", "rawId": "AAAA", "type": "public-key", "extensions": {},
        "response": {"attestationObject": "AAAA", "clientDataJSON": "AAAA"}});
    vec![
        (
            "POST",
            "/v1/auth/opaque/password-reset/request",
            Reset,
            json!({"email": "nobody@example.com"}),
        ),
        (
            "POST",
            "/v1/auth/opaque/password-reset/start",
            Reset,
            json!({"token": LINK, "registration_request": "AA=="}),
        ),
        (
            "POST",
            "/v1/auth/opaque/password-reset/finish",
            Reset,
            json!({"token": LINK, "registration_record": "AA=="}),
        ),
        (
            "POST",
            "/v1/auth/opaque/reauth/start",
            Account,
            json!({"credential_request": "AA=="}),
        ),
        ("POST", "/v1/auth/opaque/reauth/finish", Account, reauth),
        (
            "POST",
            "/v1/auth/opaque/password/start",
            Account,
            json!({"registration_request": "AA=="}),
        ),
        (
            "POST",
            "/v1/auth/opaque/password/finish",
            Account,
            json!({"registration_record": "AA=="}),
        ),
        (
            "POST",
            "/v1/me/webauthn/register/options",
            Account,
            json!({}),
        ),
        (
            "POST",
            "/v1/me/webauthn/register/finish",
            Account,
            json!({"reg_id": Uuid::nil(), "response": credential}),
        ),
        (
            "DELETE",
            "/v1/me/webauthn/credentials/{credential_id}",
            Account,
            Value::Null,
        ),
        (
            "POST",
            "/v1/auth/network-limit-requests",
            Limit,
            json!({"note": ""}),
        ),
    ]
}

/// The steps that the API description says need a token.
fn described() -> Result<BTreeSet<(String, String)>> {
    let api = serde_json::to_value(crate::api::router().split_for_parts().1)?;
    let mut found = BTreeSet::new();
    for (path, operations) in api
        .get("paths")
        .and_then(Value::as_object)
        .context("paths")?
    {
        for (method, operation) in operations.as_object().context("operations")? {
            let parameters = operation.get("parameters").and_then(Value::as_array);
            if parameters.is_some_and(|all| {
                all.iter()
                    .any(|one| one.get("name") == Some(&json!("X-Permesi-Zero-Token")))
            }) {
                found.insert((method.to_uppercase(), path.clone()));
            }
        }
    }
    Ok(found)
}

#[tokio::test]
async fn a_token_fits_only_the_steps_it_was_requested_for() -> Result<()> {
    let mut steps = entry_steps();
    steps.extend(other_steps());
    let covered: BTreeSet<_> = steps
        .iter()
        .map(|(method, path, ..)| ((*method).to_owned(), (*path).to_owned()))
        .collect();
    assert_eq!(described()?, covered, "every step that needs a token");

    let Some(mut fixture) = Fixture::new().await? else {
        return Ok(());
    };
    let (admission, signer, kid) = test_admission_context()?;
    fixture.state.admission = admission;
    let mut config = fixture.state.auth.config().clone();
    config.password_reset = Some(super::super::ResetWindow {
        ttl: 900,
        cooldown: 60,
        quota: super::super::registration::MailQuota {
            network: 1000,
            mailbox: 1000,
        },
    });
    fixture.state.auth = Arc::new(AuthState::new(
        config,
        OpaqueState::from_seed(
            [0u8; 32],
            "auth.permesi.dev".to_string(),
            Duration::from_mins(5),
            100,
        ),
        Arc::new(RateLimiter::noop()),
        MfaConfig::new(),
    ));
    let app = service_utils::request_id::with_request_correlation(router(&fixture.state));
    // Changing the password or a passkey also needs somebody who just signed in.
    sqlx::query("UPDATE user_sessions SET auth_time = now(), local_auth_at = now()")
        .execute(&fixture.db.pool)
        .await?;
    let spent = async || -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT count(*) FROM spent_admissions")
            .fetch_one(&fixture.db.pool)
            .await?)
    };
    // Somebody who can ask for the mail again and holds a link that works.
    sqlx::query(
        "WITH pending AS (INSERT INTO users (email, opaque_registration_record)
             VALUES ('pending@example.com', '\\x01') RETURNING id)
         INSERT INTO email_verification_tokens (user_id, token_hash, expires_at)
         SELECT id, $1, now() + INTERVAL '1 hour' FROM pending",
    )
    .bind(super::super::utils::hash_verification_token(LINK))
    .execute(&fixture.db.pool)
    .await?;

    for (method, path, expected, body) in steps {
        let path = path
            .replace("{provider}", "google")
            .replace("{credential_id}", "AAAA");
        let ask = async |token: &str| -> Result<(StatusCode, Value)> {
            let body = (!body.is_null()).then(|| body.clone());
            let (status, mut said) = call(&app, &fixture.token, token, method, &path, body).await?;
            if let Some(error) = said.get_mut("error").and_then(Value::as_object_mut) {
                error.remove("request_id");
            }
            Ok((status, said))
        };
        // What somebody without a valid token gets, and no other answer, whatever is wrong with it.
        let refused = ask("not-a-token").await?;
        for purpose in PURPOSES {
            let before = spent().await?;
            let token = issue_zero_token_for(&signer, &kid, Some(purpose))?;
            let answer = ask(&token).await?;
            let used = spent().await? > before;
            if purpose == expected {
                // Asking for the mail again always answers the same.
                assert!(
                    answer != refused || used,
                    "{path} refuses {purpose:?}: {answer:?}"
                );
            } else {
                assert_eq!(answer, refused, "{path} accepts {purpose:?}");
                assert!(!used, "{path} spends a token for {purpose:?}");
            }
        }
        // Web apps before 0.7.3 name no purpose. Two steps answer the same now: one always does, and
        // the link of the other is used up.
        if !["/v1/auth/resend-verification", "/v1/auth/verify-email"].contains(&path.as_str()) {
            let answer = ask(&issue_zero_token(&signer, &kid)?).await?;
            assert_ne!(answer, refused, "{path} refuses a token without a purpose");
        }
    }
    Ok(())
}
