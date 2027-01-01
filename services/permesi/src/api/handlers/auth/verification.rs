//! Mailbox verification and opaque resend endpoints with bounded shared persistence.
//!
//! Flow Overview: admission and shared limits precede a user-first transaction.
//! Only a live single-use verifier activates a pending user; all sibling links retire.
//! The link must arrive with the signup-binding cookie of the browser that registered
//! the pending record (see `signup_binding`); without it nothing is consumed or activated.
//! Resend serializes status/cooldown and enqueue against activation. Mailbox proof
//! never overrides disabled state or grants application access.

use admission_token::AdmissionPurpose;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::IntoResponse,
};
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;

use crate::api::handlers::AdmissionVerifier;

use super::human_check::{ChallengeEnvelope, Purpose};
use super::rate_limit::RateLimitAction;
use super::signup_binding;
use super::state::AuthState;
use super::storage::{
    ResendOutcome, VerificationOutcome, consume_verification_token, enqueue_resend_verification,
    lookup_email_by_token_hash,
};
use super::types::{ResendVerificationRequest, VerifyEmailRequest};
use super::utils::{Client, hash_verification_token, mailbox, normalize_email, valid_email};
use super::zero_token::{
    ZeroTokenError, require_unused, require_zero_token, zero_token_error_response,
};

/// Verify the email link by consuming the hashed token and activating the user.
/// Requires the signup-binding cookie set by signup finish; a live link without it
/// answers 409 and stays usable.
#[utoipa::path(
    post,
    path = "/v1/auth/verify-email",
    request_body = VerifyEmailRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=signup`.")
    ),
    responses(
        (status = 204, description = "Email verified"),
        (status = 400, description = "Invalid/expired token", body = String),
        (status = 403, description = "Registration not available", body = String),
        (status = 409, description = "Live link opened outside the browser that signed up", body = String),
        (status = 429, description = "Rate limited", body = String),
        (status = 503, description = "Verification storage unavailable", body = String)
    ),
    tag = "auth"
)]
pub async fn verify_email(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    payload: Option<Json<VerifyEmailRequest>>,
) -> impl IntoResponse {
    let request: VerifyEmailRequest = match payload {
        Some(Json(payload)) => payload,
        None => return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response(),
    };

    let token = request.token.trim();
    if token.is_empty() {
        return (StatusCode::BAD_REQUEST, "Missing token".to_string()).into_response();
    }

    let client = Client::of(&headers);
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_client(&client, RateLimitAction::VerifyEmail)
        .await
    {
        // Rate limits are enforced before any token work to avoid amplification.
        return refused.into_response();
    }

    if let Err(err) = require_zero_token(&headers, &admission, AdmissionPurpose::Signup).await {
        let (status, message) = zero_token_error_response(&err);
        return (status, message).into_response();
    }

    // Only the hash is used for verification; delivery payloads stay in the protected outbox.
    let token_hash = hash_verification_token(token);
    let binding = signup_binding::presented(&headers);
    let result =
        super::registration::bounded(auth_state.config().registration().timeout_ms, async {
            // Rate-limit before checking out a transaction: one-connection pools must progress.
            let email = lookup_email_by_token_hash(&pool, &token_hash).await?;
            if let Some(email) = &email
                && let Some(status) = auth_state
                    .rate_limiter()
                    .check_email(email, RateLimitAction::VerifyEmail)
                    .await
                    .denial_status()
            {
                return Ok(status);
            }
            let mut tx =
                super::operations::begin(&pool, auth_state.config().registration().timeout_ms)
                    .await?;
            // Before the account, as a signup does.
            let enabled = super::email_registration::enabled_until_commit(&mut tx).await?;
            let cancelled = match consume_verification_token(
                &mut tx,
                &token_hash,
                auth_state.opaque(),
                binding.as_deref(),
            )
            .await?
            {
                VerificationOutcome::Activated(cancelled) => cancelled,
                VerificationOutcome::Invalid => return Ok(StatusCode::BAD_REQUEST),
                // Not an error state to persist: the link stays usable in the right browser.
                VerificationOutcome::UnboundBrowser => return Ok(StatusCode::CONFLICT),
            };
            // Closing or restricting registration also covers accounts still waiting for
            // confirmation. Only the holder of a live link in the right browser learns it, and
            // without the commit the link works again after reopening.
            if !email.is_some_and(|email| auth_state.config().registration().permits(&email))
                || !enabled
            {
                return Ok(StatusCode::FORBIDDEN);
            }
            tx.commit().await?;
            auth_state
                .config()
                .record_cancelled(crate::api::email::payload::Purpose::Verification, cancelled);
            Ok(StatusCode::NO_CONTENT)
        })
        .await;
    match result {
        Ok(StatusCode::NO_CONTENT) => match signup_binding::clear_cookie(auth_state.config()) {
            Ok(cookie) => (StatusCode::NO_CONTENT, [(SET_COOKIE, cookie)]).into_response(),
            Err(_) => StatusCode::NO_CONTENT.into_response(),
        },
        Ok(StatusCode::BAD_REQUEST) => (StatusCode::BAD_REQUEST, "Invalid token").into_response(),
        Ok(StatusCode::CONFLICT) => (
            StatusCode::CONFLICT,
            signup_binding::UNBOUND_BROWSER_MESSAGE,
        )
            .into_response(),
        Ok(StatusCode::FORBIDDEN) => {
            (StatusCode::FORBIDDEN, "Registration not available").into_response()
        }
        Ok(status) => (status, "Verification unavailable").into_response(),
        Err(_) => {
            error!("Email verification storage unavailable");
            (StatusCode::SERVICE_UNAVAILABLE, "Verification unavailable").into_response()
        }
    }
}

/// Resends opaquely for unknown accounts/cooldowns; storage failure is a generic 503.
#[utoipa::path(
    post,
    path = "/v1/auth/resend-verification",
    request_body = ResendVerificationRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=signup`. One request uses it up.")
    ),
    responses(
        (status = 204, description = "Resend accepted"),
        (status = 403, description = "`challenge_required` or `challenge_failed` from the human check", body = ChallengeEnvelope),
        (status = 429, description = "Rate limited", body = String),
        (status = 503, description = "Verification storage or the human check unavailable", body = String)
    ),
    tag = "auth"
)]
pub async fn resend_verification(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    payload: Option<Json<ResendVerificationRequest>>,
) -> impl IntoResponse {
    let request: ResendVerificationRequest = match payload {
        Some(Json(payload)) => payload,
        None => return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response(),
    };

    let email = normalize_email(&request.email);
    if !valid_email(&email) {
        // Always return 204 for invalid emails to avoid account probing.
        return StatusCode::NO_CONTENT.into_response();
    }
    if !auth_state.config().registration().permits(&email) {
        // No mail can go there, so it must not use up the network's daily quota either.
        return StatusCode::NO_CONTENT.into_response();
    }

    let client = Client::of(&headers);
    // Counted for the network before the address matters, so saying so reveals nothing about it.
    // The limits below stay silent.
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_client(&client, RateLimitAction::ResendVerification)
        .await
    {
        return refused.into_response();
    }
    // Only a caller with a valid admission token may spend the account's budget: anyone can
    // name an address, and an exhausted budget keeps its owner out.
    let timeout = auth_state.config().registration().timeout_ms;
    let admitted = match require_unused(
        &headers,
        &admission,
        &pool,
        timeout,
        AdmissionPurpose::Signup,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(ZeroTokenError::Unavailable) => {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        // Fail closed but keep the response opaque.
        Err(_) => return StatusCode::NO_CONTENT.into_response(),
    };
    // It depends on the network and the operator's setting, not on the address.
    if let Err(refused) = auth_state
        .require_human(&client, Purpose::Resend, request.challenge_token.as_deref())
        .await
    {
        return refused.into_response();
    }
    if let Some(status) = auth_state
        .rate_limiter()
        .check_email(&mailbox(&email), RateLimitAction::ResendVerification)
        .await
        .denial_status()
    {
        return if status == StatusCode::SERVICE_UNAVAILABLE {
            status
        } else {
            StatusCode::NO_CONTENT
        }
        .into_response();
    }

    if let Some(status) = auth_state
        .rate_limiter()
        .admit_signup_mail(
            client.ip(),
            &mailbox(&email),
            auth_state.config().registration().mail_quota,
        )
        .await
        .denial_status()
    {
        return if status == StatusCode::SERVICE_UNAVAILABLE {
            status
        } else {
            StatusCode::NO_CONTENT
        }
        .into_response();
    }

    match enqueue_resend_verification(&pool, &email, auth_state.config(), admitted).await {
        Ok(
            ResendOutcome::Queued
            | ResendOutcome::Cooldown
            | ResendOutcome::Noop
            | ResendOutcome::AdmissionUsed,
        ) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => {
            error!("Verification resend storage unavailable");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::rate_limit::RateLimiter;
    use super::super::state::{AuthConfig, AuthState, OpaqueState};
    use super::{VerifyEmailRequest, resend_verification, verify_email};
    use crate::api::handlers::AdmissionVerifier;
    use admission_token::{PaserkKey, PaserkKeySet};
    use anyhow::Result;
    use axum::Json;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use sqlx::postgres::PgPoolOptions;
    use std::sync::Arc;
    use std::time::Duration;

    fn admission_verifier() -> Result<Arc<AdmissionVerifier>> {
        let key = PaserkKey::from_ed25519_public_key_bytes(&[7u8; 32])?;
        let keyset = PaserkKeySet {
            version: "v4".to_string(),
            purpose: "public".to_string(),
            active_kid: key.kid.clone(),
            keys: vec![key],
        };
        Ok(Arc::new(AdmissionVerifier::new(
            keyset,
            "https://genesis.test".to_string(),
            "permesi".to_string(),
        )))
    }

    fn auth_state() -> Arc<AuthState> {
        let config = AuthConfig::new("https://permesi.dev".to_string());
        let opaque = OpaqueState::from_seed(
            [1u8; 32],
            "auth.permesi.dev".to_string(),
            Duration::from_secs(30),
            10_000,
        );
        let limiter = Arc::new(RateLimiter::noop());
        Arc::new(AuthState::new(
            config,
            opaque,
            limiter,
            super::super::mfa::MfaConfig::new(),
        ))
    }

    #[tokio::test]
    async fn verify_email_missing_payload() -> Result<()> {
        let pool = PgPoolOptions::new().connect_lazy("postgres://postgres@localhost/postgres")?;
        let response = verify_email(
            HeaderMap::new(),
            State(pool),
            State(auth_state()),
            State(admission_verifier()?),
            None,
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[tokio::test]
    async fn verify_email_empty_token() -> Result<()> {
        let pool = PgPoolOptions::new().connect_lazy("postgres://postgres@localhost/postgres")?;
        let response = verify_email(
            HeaderMap::new(),
            State(pool),
            State(auth_state()),
            State(admission_verifier()?),
            Some(Json(VerifyEmailRequest {
                token: " ".to_string(),
            })),
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[tokio::test]
    async fn resend_verification_missing_payload() -> Result<()> {
        let pool = PgPoolOptions::new().connect_lazy("postgres://postgres@localhost/postgres")?;
        let response = resend_verification(
            HeaderMap::new(),
            State(pool),
            State(auth_state()),
            State(admission_verifier()?),
            None,
        )
        .await
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }
}
