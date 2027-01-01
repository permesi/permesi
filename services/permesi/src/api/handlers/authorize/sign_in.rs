//! Browser adapter for an authorization that demands a new sign-in.
//!
//! The sign-in page learns here which application asks, and what the person can do. It can also send
//! them back without a sign-in. Both need the cookie of the browser that started the request; going
//! back needs the page's proof and origin as well. Neither signs anybody in or binds a session.

use super::{
    ResumeInput, consent_origin_allowed, protocol_location,
    provider_hint::{browser_and_budget, ip_budget},
    secured, session_binding,
};
use crate::{
    api::handlers::auth::AuthState,
    oauth::{
        authorization::{AuthorizationService, Error, ProtocolError, sign_in::PendingSignIn},
        config::OAuthConfig,
        oidc::OAuthState,
    },
};
use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// Going back to the application uses only the browser-bound locator and the page's proof.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeclineInput {
    #[schema(value_type = String, format = "uuid")]
    request_id: Uuid,
    proof: String,
}

/// Where the browser goes next: the registered address of the application with `login_required`.
#[derive(Serialize, ToSchema)]
pub(crate) struct Declined {
    url: String,
}

/// Tell the sign-in page what the waiting authorization demands.
#[utoipa::path(
    get, path = "/v1/auth/authorization",
    params(ResumeInput),
    responses(
        (status = 200, description = "What the sign-in page has to show; no-store.", body = PendingSignIn),
        (status = 400, description = "Invalid, expired, finished or foreign authorization."),
        (status = 429, description = "Shared authorization rate limit exceeded."),
        (status = 503, description = "Authorization storage unavailable.")
    ),
    tag = "oauth"
)]
pub(crate) async fn get_pending(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    headers: HeaderMap,
    input: Result<Query<ResumeInput>, QueryRejection>,
) -> Response {
    secured(
        get(&pool, &oauth.config, &auth, &headers, input)
            .await
            .into_response(),
    )
}

async fn get(
    pool: &PgPool,
    config: &OAuthConfig,
    auth: &AuthState,
    headers: &HeaderMap,
    input: Result<Query<ResumeInput>, QueryRejection>,
) -> Result<Json<PendingSignIn>, StatusCode> {
    ip_budget(auth, headers).await?;
    let id = input.map_err(|_| StatusCode::BAD_REQUEST)?.0.request_id;
    let browser = browser_and_budget(auth, headers, id).await?;
    let session = session_binding(headers, pool).await?;
    AuthorizationService { pool, config }
        .pending_sign_in(id, &browser, session.as_ref())
        .await
        .map(Json)
        .map_err(|error| status(&error))
}

/// Send the person back to the application without a new sign-in.
#[utoipa::path(
    post, path = "/v1/auth/authorization/decline",
    request_body = DeclineInput,
    responses(
        (status = 200, description = "The authorization ended. The address tells the application `login_required`; no-store.", body = Declined),
        (status = 400, description = "Invalid request or proof, or an authorization that demands no new sign-in, already has a session or is over."),
        (status = 403, description = "Origin refused."),
        (status = 429, description = "Shared authorization rate limit exceeded."),
        (status = 503, description = "Authorization storage unavailable.")
    ),
    tag = "oauth"
)]
pub(crate) async fn post_decline(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    headers: HeaderMap,
    input: Result<Json<DeclineInput>, JsonRejection>,
) -> Response {
    secured(
        decline(&pool, &oauth.config, &auth, &headers, input)
            .await
            .into_response(),
    )
}

async fn decline(
    pool: &PgPool,
    config: &OAuthConfig,
    auth: &AuthState,
    headers: &HeaderMap,
    input: Result<Json<DeclineInput>, JsonRejection>,
) -> Result<Json<Declined>, StatusCode> {
    if !consent_origin_allowed(headers, auth.config().frontend_origin()) {
        return Err(StatusCode::FORBIDDEN);
    }
    ip_budget(auth, headers).await?;
    let Json(input) = input.map_err(|_| StatusCode::BAD_REQUEST)?;
    let browser = browser_and_budget(auth, headers, input.request_id).await?;
    let (redirect, state) = AuthorizationService { pool, config }
        .decline_sign_in(input.request_id, &browser, &input.proof)
        .await
        .map_err(|error| status(&error))?;
    Ok(Json(Declined {
        url: protocol_location(
            &redirect,
            &[Some(("error", ProtocolError::LoginRequired.as_str()))],
            state.as_deref(),
            &config.issuer,
        ),
    }))
}

/// Answers the page itself: nothing here redirects an application's browser.
fn status(error: &Error) -> StatusCode {
    if error.database {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_REQUEST
    }
}
