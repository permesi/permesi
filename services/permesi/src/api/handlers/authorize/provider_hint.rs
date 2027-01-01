//! Browser adapter for the authorization provider preference.
//!
//! The frontend gets presentation data on the same browser-bound request that
//! /authorize/resume uses. Its explicit choice requires a current CSRF proof,
//! the frontend origin policy and the exact session seen by the decision page.

use super::{
    AuthState, Client, RateLimitAction, ResumeInput, SessionBinding, SessionKind,
    authenticate_session, browser_token, consent_origin_allowed, extract_session_token,
    hash_session_token, oauth_rate_limited, request_rate_limited, secured,
};
use crate::api::handlers::auth::providers::Provider;
use crate::oauth::{
    authorization::{
        AuthorizationService,
        crypto::SecretValue,
        provider_hint::{
            ChoiceDecision, ChoiceError, ChoiceSession, ProviderChoice, ProviderStart,
        },
    },
    config::OAuthConfig,
    oidc::OAuthState,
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
use serde::Deserialize;
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// A choice uses only the browser-bound locator and the current proof.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderDecisionInput {
    #[schema(value_type = String, format = "uuid")]
    request_id: Uuid,
    csrf: String,
    decision: ChoiceDecision,
}

/// Read a pending preference and a proof scoped to the current session state.
#[utoipa::path(
    get, path = "/v1/auth/authorization-provider",
    params(ResumeInput),
    responses(
        (status = 200, description = "Current provider choice; no-store.", body = ProviderChoice),
        (status = 400, description = "Invalid, expired, finished or foreign authorization."),
        (status = 409, description = "The session changed."),
        (status = 429, description = "Shared authorization rate limit exceeded."),
        (status = 503, description = "Authorization storage unavailable.")
    ),
    tag = "oauth"
)]
pub(crate) async fn get_choice(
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
) -> Result<Json<ProviderChoice>, StatusCode> {
    ip_budget(auth, headers).await?;
    let id = input.map_err(|_| StatusCode::BAD_REQUEST)?.0.request_id;
    let browser = browser_and_budget(auth, headers, id).await?;
    let session = choice_session(headers, pool).await?;
    let choice = AuthorizationService { pool, config }
        .provider_choice(id, &browser, &session)
        .await
        .map_err(choice_status)?;
    Ok(Json(choice))
}

/// Retire the preference without substituting for consent or creating a code.
#[utoipa::path(
    post, path = "/v1/auth/authorization-provider",
    request_body = ProviderDecisionInput,
    responses(
        (status = 204, description = "Choice committed; no-store."),
        (status = 400, description = "Invalid request or malformed proof."),
        (status = 403, description = "Origin refused."),
        (status = 409, description = "Stale proof, changed session or choice already used."),
        (status = 429, description = "Shared authorization rate limit exceeded."),
        (status = 503, description = "Authorization storage unavailable.")
    ),
    tag = "oauth"
)]
pub(crate) async fn post_choice(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    headers: HeaderMap,
    input: Result<Json<ProviderDecisionInput>, JsonRejection>,
) -> Response {
    secured(
        post(&pool, &oauth.config, &auth, &headers, input)
            .await
            .into_response(),
    )
}

async fn post(
    pool: &PgPool,
    config: &OAuthConfig,
    auth: &AuthState,
    headers: &HeaderMap,
    input: Result<Json<ProviderDecisionInput>, JsonRejection>,
) -> Result<StatusCode, StatusCode> {
    if !consent_origin_allowed(headers, auth.config().frontend_origin()) {
        return Err(StatusCode::FORBIDDEN);
    }
    ip_budget(auth, headers).await?;
    let Json(input) = input.map_err(|_| StatusCode::BAD_REQUEST)?;
    let browser = browser_and_budget(auth, headers, input.request_id).await?;
    let csrf = SecretValue::parse(&input.csrf).map_err(|_| StatusCode::BAD_REQUEST)?;
    let session = choice_session(headers, pool).await?;
    AuthorizationService { pool, config }
        .finish_provider_choice(input.request_id, &browser, &session, &csrf, input.decision)
        .await
        .map_err(choice_status)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Proofs for the existing provider-start route, without addressing or redirect authority.
pub(crate) struct HintStart {
    id: Uuid,
    browser: SecretValue,
    csrf: SecretValue,
    session: ChoiceSession,
}

impl HintStart {
    /// Verify the request shape, rate budget and current cookie before entering the start transaction.
    pub(crate) async fn prepare(
        pool: &PgPool,
        auth: &AuthState,
        headers: &HeaderMap,
        id: Uuid,
        csrf: &str,
    ) -> Result<Self, StatusCode> {
        let browser = browser_and_budget(auth, headers, id).await?;
        let csrf = SecretValue::parse(csrf).map_err(|_| StatusCode::BAD_REQUEST)?;
        let session = choice_session(headers, pool).await?;
        Ok(Self {
            id,
            browser,
            csrf,
            session,
        })
    }

    /// Claim the preference in the same transaction that creates a provider exchange.
    pub(crate) async fn claim(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        pool: &PgPool,
        config: &OAuthConfig,
        provider: Provider,
    ) -> Result<ProviderStart, StatusCode> {
        AuthorizationService { pool, config }
            .claim_provider_choice(
                tx,
                self.id,
                &self.browser,
                &self.session,
                &self.csrf,
                provider,
            )
            .await
            .map_err(choice_status)
    }
}

/// Load only the existing session kind and exact cookie digest. A full session is
/// rechecked under lock before a decision can use it.
async fn choice_session(headers: &HeaderMap, pool: &PgPool) -> Result<ChoiceSession, StatusCode> {
    Ok(match authenticate_session(headers, pool).await? {
        Some(session) if session.kind == SessionKind::Full => {
            let token = extract_session_token(headers).ok_or(StatusCode::CONFLICT)?;
            ChoiceSession::Full(SessionBinding {
                user_id: session.user_id,
                hash: hash_session_token(&token),
                client: Client::of(headers),
            })
        }
        Some(_) => ChoiceSession::Limited,
        None => ChoiceSession::Anonymous,
    })
}

/// Charge the existing shared IP budget for reading or deciding a preference.
pub(super) async fn ip_budget(auth: &AuthState, headers: &HeaderMap) -> Result<(), StatusCode> {
    oauth_rate_limited(auth, headers, RateLimitAction::Authorize)
        .await
        .map_or(Ok(()), Err)
}

/// Extract the `HttpOnly` browser binding before charging the request budget.
pub(super) async fn browser_and_budget(
    auth: &AuthState,
    headers: &HeaderMap,
    id: Uuid,
) -> Result<SecretValue, StatusCode> {
    let browser = browser_token(headers).ok_or(StatusCode::BAD_REQUEST)?;
    if let Some(status) = request_rate_limited(auth, id, &browser).await {
        return Err(status);
    }
    Ok(browser)
}

/// Translate stale, invalid and unavailable choices without protocol redirects.
fn choice_status(error: ChoiceError) -> StatusCode {
    match error {
        ChoiceError::Invalid => StatusCode::BAD_REQUEST,
        ChoiceError::Conflict => StatusCode::CONFLICT,
        ChoiceError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}
