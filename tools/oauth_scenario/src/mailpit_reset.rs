//! Browser-free recovery through the actual candidate, with no password or mail output.
//!
//! Flow Overview: register and activate, obtain full and MFA challenge sessions, then
//! reset from the captured mail without either session. The next real login must stop
//! at MFA, and neither former session nor the old password may still work.

mod ceremony;

use crate::{
    client::{Actor, Api, PasswordFlow},
    error::{Failure, Result, Safe, check},
    infrastructure::{Infrastructure, random},
    mailpit_resend::wait_for_second_message,
};
use reqwest::{Method, StatusCode, Url, header::SET_COOKIE};
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

const SESSION: &str = "/v1/auth/session";
const REQUEST: &str = "/v1/auth/opaque/password-reset/request";

/// Drive the same served OPAQUE and SMTP paths as a normal account recovery.
pub(crate) async fn assert_reset(api: &Api, infra: &Infrastructure) -> Result<()> {
    let actor = Actor::signup(api, &infra.mail).await?;
    let full_login = actor.password_proof(api, PasswordFlow::Login).await?;
    let full = api
        .authenticated_response(&full_login.finish(api).await?)
        .await?;
    let user = full.user_id.ok_or_else(|| {
        Failure::assertion("Verified login did not identify the fixture account.")
    })?;
    let enrollment = enroll_fixture_mfa(infra, user).await?;
    let challenge = assert_challenge(api, &actor, user).await?;
    full.status(Method::GET, SESSION, None, StatusCode::OK)
        .await?;

    let token = request_mail(api, infra, &actor).await?;
    let new_password = SecretString::from(random()?);
    let rotated = ceremony::replace_password(api, &token, new_password).await?;
    check(
        rotated.email == actor.email,
        "Reset did not return the canonical client identifier.",
    )?;

    for former in [&full, &challenge] {
        former
            .status(Method::GET, SESSION, None, StatusCode::NO_CONTENT)
            .await?;
    }
    check(
        actor
            .try_password_proof(api, PasswordFlow::Login)
            .await?
            .is_none(),
        "Former password still completed a real login proof.",
    )?;
    assert_challenge(api, &rotated, user).await?;
    let retained: bool = sqlx::query_scalar(
        "SELECT state='enabled' AND recovery_batch_id=$2 FROM user_mfa_state WHERE user_id=$1",
    )
    .bind(user)
    .bind(enrollment)
    .fetch_one(&infra.pool)
    .await
    .safe("Cannot inspect fixture MFA enrollment.")?;
    check(
        retained,
        "Password recovery changed the enrolled MFA state.",
    )
}

/// Sets only a synthetic enrollment marker; both old and new challenge cookies come from login.
async fn enroll_fixture_mfa(infra: &Infrastructure, user: Uuid) -> Result<Uuid> {
    let batch = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO user_mfa_state(user_id,state,recovery_batch_id) VALUES($1,'enabled',$2)",
    )
    .bind(user)
    .bind(batch)
    .execute(&infra.pool)
    .await
    .safe("Cannot set synthetic MFA enrollment.")?;
    Ok(batch)
}

/// Checks a real OPAQUE login has a restricted session for precisely the synthetic account.
async fn assert_challenge(api: &Api, actor: &Actor, user: Uuid) -> Result<Api> {
    let login = actor.password_proof(api, PasswordFlow::Login).await?;
    let challenge = api.session_from_login(&login.finish(api).await?)?;
    let session: Value = challenge
        .json(Method::GET, SESSION, None, StatusCode::OK)
        .await?;
    check(
        session.get("session_kind") == Some(&json!("mfa_challenge"))
            && session.get("user_id") == Some(&json!(user)),
        "Login did not reach the ordinary MFA challenge for this account.",
    )?;
    Ok(challenge)
}

/// Ask using a noncanonical spelling and accept only the letter's envelope and matched outbox ID.
async fn request_mail(api: &Api, infra: &Infrastructure, actor: &Actor) -> Result<SecretString> {
    let signup = infra
        .mail
        .wait_for_message(&actor.email)
        .await
        .safe("Signup mail missing.")?;
    let response = api
        .auth_response(REQUEST, json!({"email": actor.email.to_ascii_uppercase()}))
        .await?;
    check(
        response.status() == StatusCode::NO_CONTENT
            && !response.headers().contains_key(SET_COOKIE)
            && response
                .bytes()
                .await
                .safe("Cannot read reset request response.")?
                .is_empty(),
        "Reset request did not return an opaque empty response.",
    )?;
    let (job, persisted): (Uuid, String) = sqlx::query_as(
        "SELECT id,message_id FROM email_outbox WHERE purpose='password_reset' AND to_email=$1",
    )
    .bind(&actor.email)
    .fetch_one(&infra.pool)
    .await
    .safe("Cannot read committed reset delivery identity.")?;
    let captured = wait_for_second_message(infra, &actor.email, &signup.id).await?;
    let headers = infra
        .mail
        .headers(&captured.id)
        .await
        .safe("Cannot read reset mail headers.")?;
    check(
        captured.recipients().eq([actor.email.as_str()])
            && captured
                .from
                .as_ref()
                .is_some_and(|from| from.address == "no-reply@example.test")
            && captured.subject == "Reset your Permesi password"
            && persisted == format!("<{job}@example.test>")
            && headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("Message-ID"))
                .flat_map(|(_, values)| values)
                .eq([&persisted]),
        "Reset envelope, subject or stable SMTP Message-ID did not match its committed intent.",
    )?;
    let url = captured
        .text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("https://"))
        .ok_or_else(|| Failure::assertion("Reset mail did not contain its link."))?;
    check(
        !url.contains(&actor.email),
        "Reset link disclosed the account identity.",
    )?;
    let url = Url::parse(url).safe("Reset mail contained an invalid link.")?;
    check(
        url.origin().ascii_serialization() == api.origin
            && url.path() == "/reset-password"
            && url.query().is_none()
            && url.username().is_empty()
            && url.password().is_none(),
        "Reset link did not target the isolated issuer's token-only route.",
    )?;
    let token = url
        .fragment()
        .and_then(|fragment| fragment.strip_prefix("token="))
        .filter(|token| {
            token.len() == 43
                && token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        })
        .ok_or_else(|| {
            Failure::assertion("Reset link lacked exactly one canonical token fragment.")
        })?;
    Ok(SecretString::from(token))
}
