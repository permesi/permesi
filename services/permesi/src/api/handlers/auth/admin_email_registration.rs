//! Operator control of registration with an email address.
//!
//! Flow Overview: an elevated operator reads the switch or sets it. It can be turned off only while
//! a sign-in provider lets new people in, so that one click never closes the instance by mistake.
//! The change rechecks the session, the account, the designation and the elevation on the
//! transaction that stores it. What the switch stops is described in `email_registration`.
//!
//! Security boundary: the signup options of the server are deployment configuration. They are shown
//! here and cannot be changed. Turning a provider off later leaves the switch as it is: it never
//! opens registration again by itself.

use super::{
    AuthState,
    admin::require_elevation,
    admin_user_images::{confirm_elevation, unavailable},
    authority_guard::{AuthorityGuard, Policy},
    email_registration,
    principal::require_auth,
    registration::SignupRule,
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use service_utils::api_error::ApiError;
use sqlx::{PgConnection, PgPool};
use std::sync::Arc;
use utoipa::ToSchema;

/// Registration with an email address as operators see it.
#[derive(Debug, Serialize, ToSchema)]
pub struct EmailRegistrationStatus {
    enabled: bool,
    /// Whether a sign-in provider lets anybody new in. Only then can the switch be turned off.
    provider_accepts_new_people: bool,
    /// The signup options of the server. While they are closed, the switch has no effect.
    signup: SignupRule,
}

/// The state an operator asks for.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailRegistrationChange {
    enabled: bool,
}

/// Reads whether people can register with an email address. Requires a live operator elevation.
#[utoipa::path(
    get,
    path = "/v1/auth/admin/email-registration",
    responses(
        (status = 200, description = "Current state of the switch.", body = EmailRegistrationStatus),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 503, description = "Database unavailable."),
    ),
    tag = "auth"
)]
pub async fn get_email_registration(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    if let Err(status) = require_elevation(&headers, &pool).await {
        return status.into_response();
    }
    let read = async {
        let mut connection = pool.acquire().await?;
        read(&mut connection, &auth).await
    };
    match read.await {
        Ok(status) => Json(status).into_response(),
        Err(err) => unavailable("read the email registration switch", &err).into_response(),
    }
}

/// Turns registration with an email address on or off. Requires a live operator elevation.
///
/// Off refuses new registrations and the confirmation of waiting ones on every replica from the
/// next request, and cancels confirmation mails that were not sent yet.
#[utoipa::path(
    put,
    path = "/v1/auth/admin/email-registration",
    request_body = EmailRegistrationChange,
    responses(
        (status = 200, description = "The switch is in the requested state.", body = EmailRegistrationStatus),
        (status = 400, description = "Malformed JSON."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 409, description = "`no_provider_for_new_people`: no sign-in provider lets anybody new in."),
        (status = 422, description = "Invalid request."),
        (status = 503, description = "Database unavailable. The change was not made unless only the commit's acknowledgement was lost."),
    ),
    tag = "auth"
)]
pub async fn set_email_registration(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(request): Json<EmailRegistrationChange>,
) -> Response {
    match change(&headers, &pool, &auth, request.enabled).await {
        Ok(status) => Json(status).into_response(),
        Err(refused) => refused,
    }
}

async fn read(
    connection: &mut PgConnection,
    auth: &AuthState,
) -> Result<EmailRegistrationStatus, sqlx::Error> {
    let policy = auth.config().registration();
    Ok(EmailRegistrationStatus {
        enabled: email_registration::enabled(&mut *connection).await?,
        provider_accepts_new_people: match auth.providers() {
            Some(providers) => {
                providers
                    .accept_new_people(connection, policy.takes_signups())
                    .await?
            }
            None => false,
        },
        signup: policy.signup_rule(),
    })
}

async fn change(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
    enabled: bool,
) -> Result<EmailRegistrationStatus, Response> {
    let failed =
        |step: &'static str| move |err: sqlx::Error| unavailable(step, &err).into_response();
    // Only an elevated operator may queue for the lock. The check that authorizes the change is
    // the one below, made once that lock is held.
    require_elevation(headers, pool)
        .await
        .map_err(IntoResponse::into_response)?;
    let principal = require_auth(headers, pool)
        .await
        .map_err(IntoResponse::into_response)?;
    let timeout = auth.config().opaque_exchange_timeout_ms();
    let mut guard =
        AuthorityGuard::acquire(pool, headers, principal.user_id, Policy::Full, timeout)
            .await
            .map_err(IntoResponse::into_response)?;
    email_registration::lock(guard.connection())
        .await
        .map_err(failed("lock the email registration switch"))?;
    confirm_elevation(guard.connection(), headers)
        .await
        .map_err(IntoResponse::into_response)?;
    let current = read(guard.connection(), auth)
        .await
        .map_err(failed("read the email registration switch"))?;
    if current.enabled == enabled {
        return Ok(current);
    }
    if !enabled && !current.provider_accepts_new_people {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_provider_for_new_people",
            "Turn on a sign-in provider that lets new people in first.",
        )
        .into_response());
    }
    email_registration::store(guard.connection(), principal.user_id, enabled)
        .await
        .map_err(failed("change the email registration switch"))?;
    guard
        .commit()
        .await
        .map_err(|err| unavailable("commit the email registration switch", &err).into_response())?;
    Ok(EmailRegistrationStatus { enabled, ..current })
}
