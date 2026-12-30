//! OPAQUE authentication handlers for user registration.
//!
//! This module provides endpoints for starting and finishing the OPAQUE PAKE
//! registration flow. Both endpoints apply server-owned signup eligibility independently;
//! finish atomically stores only a pending user, hashed verifier and protected email outbox.
//! Admission is not proof of mailbox control, application access or user consent.
//!
//! A signup for an address whose account is still unverified replaces that pending record,
//! and finish binds the record to the registering browser with a cookie (see
//! `signup_binding`). The mailed link activates the account only together with that
//! cookie, so a link cannot turn on a password someone else registered for the address.

use super::super::known_browser::budgets;
use crate::api::handlers::{
    AdmissionVerifier,
    auth::{
        email_registration,
        human_check::{ChallengeEnvelope, Purpose},
        rate_limit::RateLimitAction,
        signup_binding,
        state::{AuthState, OpaqueSuite},
        storage::{SignupOutcome, insert_user_and_verification},
        types::{
            OpaqueSignupFinishRequest, OpaqueSignupFinishResponse, OpaqueSignupStartRequest,
            OpaqueSignupStartResponse,
        },
        utils::{Client, decode_base64_field, mailbox, normalize_email, valid_email},
        zero_token::{
            ZeroTokenError, require_unused, require_zero_token, zero_token_error_response,
        },
    },
};
use admission_token::AdmissionPurpose;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::{IntoResponse, Response},
};
use base64::Engine;
use opaque_ke::{RegistrationRequest, RegistrationUpload, ServerRegistration};
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;

/// Starts registration only after server-owned domain/mode, shared limits and admission checks.
#[utoipa::path(
    post,
    path = "/v1/auth/opaque/signup/start",
    request_body = OpaqueSignupStartRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=signup`.")
    ),
    responses(
        (status = 200, description = "OPAQUE signup started", body = OpaqueSignupStartResponse),
        (status = 400, description = "Validation error", body = String),
        (status = 403, description = "Registration not available, or `challenge_required` or `challenge_failed` from the human check", body = ChallengeEnvelope),
        (status = 503, description = "Registration storage or the human check unavailable", body = String),
        (status = 429, description = "Rate limited", body = String)
    ),
    tag = "auth"
)]
pub async fn opaque_signup_start(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    payload: Option<Json<OpaqueSignupStartRequest>>,
) -> impl IntoResponse {
    let request: OpaqueSignupStartRequest = match payload {
        Some(Json(payload)) => payload,
        None => return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response(),
    };

    let email = normalize_email(&request.email);
    if !valid_email(&email) {
        return (StatusCode::BAD_REQUEST, "Invalid email".to_string()).into_response();
    }

    if !auth_state.config().registration().permits(&email) {
        return not_available();
    }

    // Rate-limit before zero-token verification to keep abuse cheap to reject.
    let client = Client::of(&headers);
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_client(&client, RateLimitAction::Signup)
        .await
    {
        return refused.into_response();
    }
    // Only a caller with a valid admission token may spend the account's budget: anyone can
    // name an address, and an exhausted budget keeps its owner out.
    if let Err(err) = require_zero_token(&headers, &admission, AdmissionPurpose::Signup).await {
        let (status, message) = zero_token_error_response(&err);
        return (status, message).into_response();
    }
    match email_registration::open(&pool, auth_state.config().registration()).await {
        Ok(true) => {}
        Ok(false) => return not_available(),
        Err(err) => {
            error!("Failed to read the email registration switch: {err}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }
    if let Err(refused) = auth_state
        .require_human(&client, Purpose::Signup, request.challenge_token.as_deref())
        .await
    {
        return refused.into_response();
    }
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_email(&mailbox(&email), RateLimitAction::Signup)
        .await
        .refusal()
    {
        return refused.into_response();
    }

    // Registration start evaluates the same per-account OPRF key as login, so
    // each evaluation is worth one password guess against an existing account.
    // Charge it to that account's login budget; the signup budget alone would
    // hand out extra guesses.
    let budgets = budgets(&pool, &auth_state, &email, &client).await;
    if let Err(refused) = auth_state
        .rate_limiter()
        .admit_password_guess(budgets)
        .await
    {
        return refused.into_response();
    }

    // Decode the OPAQUE registration request before starting the server flow.
    let request_bytes = match decode_base64_field(&request.registration_request) {
        Ok(bytes) => bytes,
        Err(err) => return (StatusCode::BAD_REQUEST, err).into_response(),
    };

    let Ok(registration_request) = RegistrationRequest::<OpaqueSuite>::deserialize(&request_bytes)
    else {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid registration request".to_string(),
        )
            .into_response();
    };

    let Ok(response) = ServerRegistration::start(
        auth_state.opaque().server_setup(),
        registration_request,
        email.as_bytes(),
    ) else {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid registration request".to_string(),
        )
            .into_response();
    };

    let Ok(signup_ticket) = auth_state.signup_ticket(&email) else {
        error!("Signup ticket unavailable");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let registration_response =
        base64::engine::general_purpose::STANDARD.encode(response.message.serialize());
    (
        StatusCode::OK,
        Json(OpaqueSignupStartResponse {
            registration_response,
            signup_ticket,
        }),
    )
        .into_response()
}

/// Rechecks signup admission independently; browser fields cannot activate the pending account.
/// Sets the signup-binding cookie that email verification later requires.
#[utoipa::path(
    post,
    path = "/v1/auth/opaque/signup/finish",
    request_body = OpaqueSignupFinishRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=signup`. One request uses it up.")
    ),
    responses(
        (status = 201, description = "Signup accepted", body = OpaqueSignupFinishResponse),
        (status = 400, description = "Validation error", body = String),
        (status = 403, description = "Registration not available, or `challenge_required` without the ticket of an accepted start", body = ChallengeEnvelope),
        (status = 503, description = "Registration storage unavailable", body = String),
        (status = 429, description = "Rate limited", body = String)
    ),
    tag = "auth"
)]
pub async fn opaque_signup_finish(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    payload: Option<Json<OpaqueSignupFinishRequest>>,
) -> impl IntoResponse {
    let Some(Json(request)) = payload else {
        return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response();
    };

    let email = normalize_email(&request.email);
    if !valid_email(&email) {
        return (StatusCode::BAD_REQUEST, "Invalid email".to_string()).into_response();
    }

    if !auth_state.config().registration().permits(&email) {
        return not_available();
    }

    // Rate-limit before zero-token verification to keep abuse cheap to reject.
    let client = Client::of(&headers);
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_client(&client, RateLimitAction::Signup)
        .await
    {
        return refused.into_response();
    }
    // As at the start: without admission, nobody else's budget is spent.
    let timeout = auth_state.config().registration().timeout_ms;
    let purpose = AdmissionPurpose::Signup;
    let admitted = match require_unused(&headers, &admission, &pool, timeout, purpose).await {
        Ok(admitted) => admitted,
        Err(err) => return zero_token_error_response(&err).into_response(),
    };
    if let Err(refused) = auth_state.require_signup_ticket(&email, request.signup_ticket.as_deref())
    {
        return refused.into_response();
    }
    if let Some(refused) = auth_state
        .rate_limiter()
        .check_email(&mailbox(&email), RateLimitAction::Signup)
        .await
        .refusal()
    {
        return refused.into_response();
    }

    let opaque_record = match password_file(&request.registration_record) {
        Ok(record) => record,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };

    if let Some(refused) = auth_state
        .rate_limiter()
        .admit_signup_mail(
            client.ip(),
            &mailbox(&email),
            auth_state.config().registration().mail_quota,
        )
        .await
        .refusal()
    {
        return refused.into_response();
    }

    // This inserts the user, stores the registration record, and queues a
    // verification token (stored hashed, emailed as a link).
    let outcome =
        insert_user_and_verification(&pool, &email, &opaque_record, auth_state.config(), admitted)
            .await;

    // The response is intentionally vague to avoid account enumeration: both outcomes
    // answer 201 with a cookie of the same shape. Only a pending record gets its real
    // binding; a taken address gets a decoy that matches nothing.
    let message = "If the account can be created, you'll receive a verification email.".to_string();
    match outcome {
        Ok(outcome @ (SignupOutcome::Pending(_) | SignupOutcome::Conflict)) => {
            let opaque = auth_state.opaque();
            let cookie = match outcome {
                SignupOutcome::Pending(user_id) => opaque.signup_binding(user_id, &opaque_record),
                _ => opaque.signup_decoy(&email, &opaque_record),
            }
            .ok()
            .and_then(|binding| signup_binding::cookie(auth_state.config(), &binding).ok());
            let Some(cookie) = cookie else {
                error!("Signup binding unavailable");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(OpaqueSignupFinishResponse {
                        message: "Signup failed".to_string(),
                    }),
                )
                    .into_response();
            };
            (
                StatusCode::CREATED,
                [(SET_COOKIE, cookie)],
                Json(OpaqueSignupFinishResponse { message }),
            )
                .into_response()
        }
        Ok(SignupOutcome::Rejected) => not_available(),
        Ok(SignupOutcome::AdmissionUsed) => {
            zero_token_error_response(&ZeroTokenError::Invalid).into_response()
        }
        Err(_err) => {
            error!("Signup persistence unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(OpaqueSignupFinishResponse {
                    message: "Signup failed".to_string(),
                }),
            )
                .into_response()
        }
    }
}

/// The registration policy does not accept this address.
fn not_available() -> Response {
    (StatusCode::FORBIDDEN, "Registration not available").into_response()
}

/// Derives the stored password file from an uploaded registration record. The raw password
/// never leaves the client; an unreadable record is the client's error.
fn password_file(registration_record: &str) -> Result<Vec<u8>, String> {
    let record = decode_base64_field(registration_record)?;
    let upload = RegistrationUpload::<OpaqueSuite>::deserialize(&record)
        .map_err(|_| "Invalid registration record".to_string())?;
    Ok(ServerRegistration::finish(upload).serialize().to_vec())
}

#[cfg(test)]
mod tests {
    use super::{opaque_signup_finish, opaque_signup_start};
    use crate::api::handlers::auth::opaque::test_support::{admission_verifier, auth_state};
    use anyhow::Result;
    use axum::{
        extract::State,
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
    };
    use sqlx::postgres::PgPoolOptions;

    #[tokio::test]
    async fn opaque_signup_start_missing_payload() -> Result<()> {
        let pool = PgPoolOptions::new().connect_lazy("postgres://postgres@localhost/postgres")?;
        let response = opaque_signup_start(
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
    async fn opaque_signup_finish_missing_payload() -> Result<()> {
        let pool = PgPoolOptions::new().connect_lazy("postgres://postgres@localhost/postgres")?;
        let response = opaque_signup_finish(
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
