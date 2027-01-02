//! Opening the admin pages with a trusted passkey, and becoming the first operator by link.
//!
//! Somebody who runs an instance in the web app need not hold an OpenBao credential. The
//! infrastructure operator makes a one-time link instead, and the link makes one passkey of
//! its owner a trusted one. From then on that passkey opens the admin pages.
//!
//! ## Flow Overview
//! 1. `permesi operator-link` stores the hash of a random code for one address and prints the
//!    link. The code stands behind the `#`, so no server or proxy sees it.
//! 2. `POST /v1/auth/admin/passkey/start` gives the session a passkey challenge. Operators may
//!    answer it only with a trusted passkey. While nobody ever ran the instance, everybody may
//!    answer it with any passkey of their account.
//! 3. `POST /v1/auth/admin/link` takes the code and the answer together. One transaction checks
//!    both, names the operator, trusts exactly that passkey, spends the link and opens the
//!    admin pages for the session.
//! 4. `POST /v1/auth/admin/passkey/elevate` opens them again later, for ten minutes.
//!
//! ## Security boundaries
//! A passkey can be added with a recent password, so having one proves too little: only
//! `trusted_at` counts. Only the link sets it, or an operator with an OpenBao token, in
//! [`super::admin_passkey_trust`]. A challenge belongs to one account and one
//! session, is consumed before the answer is checked, and requires user verification. The link
//! works for the account that confirmed exactly its address, once, and only while this instance
//! never had an operator. Neither the code nor its hash is logged, and a refusal does not say
//! which of the conditions failed. Attempts count toward the limits of [`super::admin_rate_limit`].

use super::{
    AuthState,
    admin::{AdminState, attempt_refused, reject_large_body},
    admin_elevation,
    admin_rate_limit::AdminRateLimiter,
    admin_storage::{BootstrapOutcome, FirstOperator, become_first_operator, had_operator},
    authority_guard::{AuthorityGuard, Policy},
    passkeys::record_passkey_use,
    principal::{Principal, require_auth},
    session::extract_session_token,
    types::{
        AdminElevateResponse, OperatorLinkRequest, OperatorPasskeyRequest,
        OperatorPasskeyStartResponse,
    },
    utils::{Client, hash_session_token},
};
use crate::webauthn::{
    PasskeyService, deserialize_passkey,
    exchange::{Purpose, challenge_json},
};
use axum::{
    Json,
    extract::{Extension, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header::ORIGIN},
    response::{IntoResponse, Response},
};
use service_utils::request_id::RequestId;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use std::sync::Arc;
use tracing::error;
use uuid::Uuid;
use webauthn_rs::prelude::{AuthenticationResult, Passkey, PublicKeyCredential};

/// How long a passkey keeps the admin pages open. The configured lifetime can only shorten it.
const ELEVATION_SECONDS: i64 = 10 * 60;

/// Reports a failed statement without its text and refuses the request.
pub(super) fn unavailable(step: &'static str) -> impl Fn(sqlx::Error) -> StatusCode {
    move |err| {
        error!(
            "Failed to {step}: {}",
            service_utils::database::safe_error_summary(&err)
        );
        StatusCode::SERVICE_UNAVAILABLE
    }
}

/// The passkeys with which this account may answer an operator challenge: the trusted ones of
/// an enabled operator, or every one while nobody ever ran this instance. `None` when the
/// account has nothing to do here.
pub(super) async fn usable_passkeys(
    pool: &PgPool,
    user: Uuid,
) -> Result<Option<Vec<Vec<u8>>>, sqlx::Error> {
    let operator: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM platform_operators WHERE user_id=$1 AND enabled)",
    )
    .bind(user)
    .fetch_one(pool)
    .await?;
    if !operator && had_operator(pool).await? {
        return Ok(None);
    }
    sqlx::query_scalar(
        "SELECT passkey_data FROM passkeys WHERE user_id=$1 AND (trusted_at IS NOT NULL OR NOT $2)
         ORDER BY created_at DESC",
    )
    .bind(user)
    .bind(operator)
    .fetch_all(pool)
    .await
    .map(Some)
}

#[utoipa::path(
    post,
    path = "/v1/auth/admin/passkey/start",
    responses(
        (status = 200, description = "Passkey challenge for this session. Cache-Control: no-store.", body = OperatorPasskeyStartResponse),
        (status = 400, description = "Missing origin, or passkeys are only a preview here.", body = String),
        (status = 401, description = "Missing or invalid session."),
        (status = 403, description = "Foreign origin."),
        (status = 404, description = "This instance already had an operator and the account is none."),
        (status = 409, description = "The account has no passkey it may use here.", body = String),
        (status = 429, description = "Too many unfinished challenges."),
        (status = 503, description = "Authentication storage unavailable."),
    ),
    tag = "auth"
)]
/// Starts the passkey proof an operator needs. The challenge grants nothing by itself.
pub async fn operator_passkey_start(
    headers: HeaderMap,
    pool: State<PgPool>,
    passkeys: State<Arc<PasskeyService>>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    match usable_passkeys(&pool, principal.user_id).await {
        Ok(Some(stored)) => {
            begin(
                Purpose::PasskeyOperator,
                &headers,
                &passkeys,
                principal.user_id,
                &stored,
            )
            .await
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => unavailable("read operator passkeys")(err).into_response(),
    }
}

/// Answers with a challenge for these stored passkeys, bound to the account and the session.
pub(super) async fn begin(
    purpose: Purpose,
    headers: &HeaderMap,
    passkeys: &PasskeyService,
    user: Uuid,
    stored: &[Vec<u8>],
) -> Response {
    let (origin, session) = match ceremony(headers, passkeys) {
        Ok(ceremony) => ceremony,
        Err(response) => return *response,
    };
    let usable: Vec<Passkey> = stored
        .iter()
        .filter_map(|stored| deserialize_passkey(stored).ok())
        .collect();
    if usable.is_empty() {
        return (StatusCode::CONFLICT, "No usable passkey").into_response();
    }
    match passkeys
        .confirm_begin(purpose, user, &origin, &session, &usable)
        .await
        .and_then(|(id, challenge)| Ok((id, challenge_json(&challenge)?)))
    {
        Ok((auth_id, challenge)) => Json(OperatorPasskeyStartResponse {
            auth_id: auth_id.to_string(),
            challenge,
        })
        .into_response(),
        Err(err) => crate::webauthn::exchange::error_response(&err),
    }
}

#[utoipa::path(
    post,
    path = "/v1/auth/admin/passkey/elevate",
    request_body = OperatorPasskeyRequest,
    responses(
        (status = 200, description = "The session is elevated until `expires_at`, ten minutes at most. Cache-Control: no-store.", body = AdminElevateResponse),
        (status = 400, description = "Invalid request.", body = String),
        (status = 401, description = "Missing or ended session, or a passkey answer that is not valid for it.", body = String),
        (status = 403, description = "Foreign origin, not an enabled operator, or the passkey is not a trusted one."),
        (status = 413, description = "Request body too large."),
        (status = 429, description = "Rate limited or in cooldown."),
        (status = 503, description = "Authentication storage unavailable."),
    ),
    tag = "auth"
)]
/// Opens the admin pages for this session with a trusted passkey, instead of an OpenBao token.
/// Requires an enabled operator, rechecked together with the passkey when the grant is written.
pub async fn operator_passkey_elevate(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admin_state: State<Arc<AdminState>>,
    passkeys: State<Arc<PasskeyService>>,
    payload: Result<Json<OperatorPasskeyRequest>, JsonRejection>,
) -> Response {
    if let Some(status) = reject_large_body(&headers) {
        return status.into_response();
    }
    let Ok(Json(request)) = payload else {
        return (StatusCode::BAD_REQUEST, "Invalid payload").into_response();
    };
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    match super::admin_storage::operator_enabled(&pool, principal.user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let answer = Answer {
        auth_id: request.auth_id,
        response: request.response,
        code: None,
    };
    let context = Context {
        headers: &headers,
        request_id: request_id.to_string(),
        pool: &pool,
        auth: &auth_state,
        admin: &admin_state,
        passkeys: &passkeys,
    };
    context.finish(&principal, answer).await
}

#[utoipa::path(
    post,
    path = "/v1/auth/admin/link",
    request_body = OperatorLinkRequest,
    responses(
        (status = 200, description = "The account is the first operator, the passkey is trusted and the session is elevated until `expires_at`. Cache-Control: no-store.", body = AdminElevateResponse),
        (status = 400, description = "Invalid request.", body = String),
        (status = 401, description = "Missing or ended session, or a passkey answer that is not valid for it.", body = String),
        (status = 403, description = "Foreign origin, or the link does not work: unknown, ended, replaced, or made for another address."),
        (status = 404, description = "This instance already had an operator, for example because the link was used."),
        (status = 413, description = "Request body too large."),
        (status = 429, description = "Rate limited or in cooldown."),
        (status = 503, description = "Authentication storage unavailable. Nothing changed unless only the acknowledgement was lost."),
    ),
    tag = "auth"
)]
/// Makes the account the first operator with a one-time link and a passkey, all or nothing.
pub async fn operator_link(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admin_state: State<Arc<AdminState>>,
    passkeys: State<Arc<PasskeyService>>,
    payload: Result<Json<OperatorLinkRequest>, JsonRejection>,
) -> Response {
    if let Some(status) = reject_large_body(&headers) {
        return status.into_response();
    }
    let Ok(Json(request)) = payload else {
        return (StatusCode::BAD_REQUEST, "Invalid payload").into_response();
    };
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    match had_operator(&*pool).await {
        Ok(false) => {}
        Ok(true) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => return unavailable("read the operator history")(err).into_response(),
    }
    let answer = Answer {
        auth_id: request.auth_id,
        response: request.response,
        code: Some(Sha256::digest(request.code.as_bytes()).to_vec()),
    };
    let context = Context {
        headers: &headers,
        request_id: request_id.to_string(),
        pool: &pool,
        auth: &auth_state,
        admin: &admin_state,
        passkeys: &passkeys,
    };
    context.finish(&principal, answer).await
}

/// What the browser sent back, with the hash of a link's code if there was one.
struct Answer {
    auth_id: String,
    response: PublicKeyCredential,
    code: Option<Vec<u8>>,
}

struct Context<'a> {
    headers: &'a HeaderMap,
    request_id: String,
    pool: &'a PgPool,
    auth: &'a AuthState,
    admin: &'a AdminState,
    passkeys: &'a PasskeyService,
}

impl Context<'_> {
    /// Reserves an attempt, verifies the passkey and records what it allows. The reservation
    /// counts as a failure until the transaction that grants something also marks it.
    async fn finish(&self, principal: &Principal, answer: Answer) -> Response {
        let (origin, session) = match ceremony(self.headers, self.passkeys) {
            Ok(ceremony) => ceremony,
            Err(response) => return *response,
        };
        let Ok(auth_id) = Uuid::parse_str(&answer.auth_id) else {
            return (StatusCode::BAD_REQUEST, "Invalid authentication id").into_response();
        };
        let client = Client::of(self.headers);
        let attempt = match self
            .admin
            .rate_limiter()
            .register_attempt(principal.user_id, client.ip(), client.country())
            .await
        {
            Ok(attempt) => attempt,
            Err(err) => return attempt_refused(err),
        };
        let user = principal.user_id;
        let proof = match self
            .passkeys
            .confirm_finish(
                Purpose::PasskeyOperator,
                auth_id,
                user,
                &origin,
                &session,
                &answer.response,
            )
            .await
        {
            Ok(proof) => proof,
            Err(crate::webauthn::PasskeyAuthenticationError::Unavailable) => {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            Err(_) => return (StatusCode::UNAUTHORIZED, "Passkey not accepted").into_response(),
        };
        let recorded = self
            .record(user, &session, &proof, answer.code.as_deref(), attempt)
            .await;
        match recorded {
            Ok(expires_at) => Json(AdminElevateResponse {
                expires_at: crate::api::timestamp::rfc3339(expires_at),
            })
            .into_response(),
            Err(status) => status.into_response(),
        }
    }

    /// Rechecks everything under the locks of account, session and, for a link, of who runs this
    /// instance, in this order, and commits all of it or nothing.
    async fn record(
        &self,
        user: Uuid,
        session: &[u8],
        proof: &AuthenticationResult,
        code: Option<&[u8]>,
        attempt: Uuid,
    ) -> Result<jiff_sqlx::Timestamp, StatusCode> {
        let timeout = self.auth.config().opaque_exchange_timeout_ms();
        let mut guard =
            AuthorityGuard::acquire(self.pool, self.headers, user, Policy::Full, timeout).await?;
        let connection = guard.connection();
        let credential = proof.cred_id().as_slice();
        if let Some(code) = code {
            let first = FirstOperator::ByLink { code };
            match become_first_operator(connection, user, first, None).await {
                Ok(BootstrapOutcome::Inserted) => {}
                Ok(BootstrapOutcome::Closed) => return Err(StatusCode::NOT_FOUND),
                Ok(BootstrapOutcome::LinkRefused) => return Err(StatusCode::FORBIDDEN),
                Err(err) => return Err(unavailable("name the first operator")(err)),
            }
            trust(connection, user, credential).await?;
        } else {
            require_trusted(connection, user, credential).await?;
        }
        record_passkey_use(
            connection,
            user,
            proof,
            &self.request_id,
            &Client::of(self.headers),
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let seconds = self
            .admin
            .config()
            .admin_ttl_seconds()
            .min(ELEVATION_SECONDS);
        let expires_at =
            admin_elevation::grant_with_passkey(connection, user, session, seconds, credential)
                .await
                .map_err(|err| {
                    error!("Failed to record operator elevation: {err}");
                    StatusCode::SERVICE_UNAVAILABLE
                })?
                .ok_or(StatusCode::FORBIDDEN)?;
        let counted = AdminRateLimiter::record_success_on(connection, attempt)
            .await
            .map_err(unavailable("record the attempt's success"))?;
        if !counted {
            error!("Failed to record the attempt's success: it no longer exists");
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        guard
            .commit()
            .await
            .map_err(unavailable("commit the operator passkey"))?;
        Ok(expires_at)
    }
}

/// Trusts one passkey of the account the caller locked. `401` when it was removed meanwhile.
async fn trust(
    connection: &mut PgConnection,
    user: Uuid,
    credential: &[u8],
) -> Result<(), StatusCode> {
    let trusted = sqlx::query(
        "UPDATE passkeys SET trusted_at=clock_timestamp() WHERE user_id=$1 AND credential_id=$2",
    )
    .bind(user)
    .bind(credential)
    .execute(connection)
    .await
    .map_err(unavailable("trust the operator's passkey"))?;
    if trusted.rows_affected() == 1 {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

/// Authorizes only a passkey of this account that is trusted now, and keeps it locked.
async fn require_trusted(
    connection: &mut PgConnection,
    user: Uuid,
    credential: &[u8],
) -> Result<(), StatusCode> {
    let trusted: Option<bool> = sqlx::query_scalar(
        "SELECT trusted_at IS NOT NULL FROM passkeys WHERE user_id=$1 AND credential_id=$2 FOR UPDATE",
    )
    .bind(user)
    .bind(credential)
    .fetch_optional(connection)
    .await
    .map_err(unavailable("read the operator's passkey"))?;
    if trusted == Some(true) {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

/// The checked origin and the hash of the session the challenge belongs to.
pub(super) fn ceremony(
    headers: &HeaderMap,
    passkeys: &PasskeyService,
) -> Result<(String, Vec<u8>), Box<Response>> {
    if passkeys.config().preview_mode() {
        return Err(Box::new(
            (StatusCode::BAD_REQUEST, "Passkeys are only a preview here").into_response(),
        ));
    }
    let origin = headers
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .and_then(|origin| passkeys.match_origin(origin.trim()))
        .ok_or_else(|| Box::new((StatusCode::BAD_REQUEST, "Origin not allowed").into_response()))?;
    let session = extract_session_token(headers)
        .map(|token| hash_session_token(&token))
        .ok_or_else(|| Box::new(StatusCode::UNAUTHORIZED.into_response()))?;
    Ok((origin, session))
}
