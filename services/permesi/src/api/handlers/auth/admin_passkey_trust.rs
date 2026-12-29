//! Making a passkey open the admin pages, and ending that again.
//!
//! An operator who was named with an OpenBao token, or by another operator, has no trusted
//! passkey: only the link for the first operator trusts one by itself. Here they trust one of
//! their own, so that the token is not needed every time.
//!
//! ## Flow Overview
//! 1. `POST /v1/auth/admin/passkey/trust/start` gives the session a challenge for the passkeys
//!    of the operator that are not trusted yet.
//! 2. `POST /v1/auth/admin/passkey/trust` takes the answer together with an OpenBao token. One
//!    transaction checks the operator again, opens the admin pages, trusts the passkey, records
//!    it and queues a mail to the operator.
//! 3. `DELETE /v1/me/webauthn/credentials/{credential_id}/trust` ends the trust.
//!
//! ## Security boundaries
//! Trust lasts, while a token ends, so an open admin page is not enough: somebody who took over
//! the browser session could otherwise trust a passkey of their own. The token is checked with
//! OpenBao in the same request. A trusted passkey can therefore never trust another one. The
//! challenge grants nothing by itself, and [`super::admin_passkey`] still accepts only passkeys
//! that are trusted already. Ending the trust takes only a recent password or passkey, since it
//! takes authority away, and works even while no mail can be queued; admin pages opened with that
//! passkey close at once.

use super::{
    AuthState,
    admin::{
        AdminState, attempt_refused, normalize_openbao_token, reject_large_body,
        validate_openbao_token,
    },
    admin_elevation,
    admin_passkey::{begin, ceremony, unavailable},
    admin_rate_limit::AdminRateLimiter,
    admin_storage::operator_enabled,
    authority_guard::{AuthorityGuard, Policy},
    passkeys::record_passkey_use,
    principal::require_auth,
    providers::connect,
    security_notice,
    types::{AdminElevateResponse, OperatorPasskeyStartResponse, OperatorPasskeyTrustRequest},
    utils::Client,
};
use crate::{
    api::email::notice::Notice,
    webauthn::{PasskeyService, exchange::Purpose},
};
use axum::{
    Json,
    extract::{Extension, Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use service_utils::request_id::RequestId;
use sqlx::{PgConnection, PgPool};
use std::sync::Arc;
use tracing::error;
use uuid::Uuid;
use webauthn_rs::prelude::AuthenticationResult;

/// The passkeys this account could still trust: none unless it may run this instance, or could
/// become its first operator.
pub(super) async fn untrusted(pool: &PgPool, user: Uuid) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT passkey_data FROM passkeys WHERE user_id=$1 AND trusted_at IS NULL
             AND (NOT had_platform_operator()
                  OR EXISTS (SELECT FROM platform_operators WHERE user_id=$1 AND enabled))
         ORDER BY created_at DESC",
    )
    .bind(user)
    .fetch_all(pool)
    .await
}

#[utoipa::path(
    post,
    path = "/v1/auth/admin/passkey/trust/start",
    responses(
        (status = 200, description = "Passkey challenge for this session. Cache-Control: no-store.", body = OperatorPasskeyStartResponse),
        (status = 400, description = "Missing origin, or passkeys are only a preview here.", body = String),
        (status = 401, description = "Missing or invalid session."),
        (status = 403, description = "Foreign origin, or not an enabled operator."),
        (status = 409, description = "Every passkey of the account is trusted already, or it has none.", body = String),
        (status = 429, description = "Too many unfinished challenges."),
        (status = 503, description = "Authentication storage unavailable."),
    ),
    tag = "auth"
)]
/// Starts to trust one of the operator's passkeys. The challenge grants nothing by itself.
pub async fn operator_passkey_trust_start(
    headers: HeaderMap,
    pool: State<PgPool>,
    passkeys: State<Arc<PasskeyService>>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    match operator_enabled(&pool, principal.user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    match untrusted(&pool, principal.user_id).await {
        Ok(stored) => {
            begin(
                Purpose::PasskeyOperator,
                &headers,
                &passkeys,
                principal.user_id,
                &stored,
            )
            .await
        }
        Err(err) => unavailable("read operator passkeys")(err).into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/auth/admin/passkey/trust",
    request_body = OperatorPasskeyTrustRequest,
    responses(
        (status = 200, description = "The passkey opens the admin pages from now on, and this session is elevated until `expires_at`. The operator gets a mail. Cache-Control: no-store.", body = AdminElevateResponse),
        (status = 400, description = "Invalid request.", body = String),
        (status = 401, description = "Missing or ended session, a passkey answer that is not valid for it, or an OpenBao token that OpenBao rejects.", body = String),
        (status = 403, description = "Foreign origin, not an enabled operator, or the OpenBao token lacks the policy or has no remaining lifetime.", body = String),
        (status = 413, description = "Request body too large."),
        (status = 429, description = "Rate limited or in cooldown."),
        (status = 502, description = "OpenBao answered the token lookup with an invalid response.", body = String),
        (status = 503, description = "OpenBao, authentication storage or the mail queue unavailable. Nothing changed unless only the acknowledgement was lost."),
    ),
    tag = "auth"
)]
/// Makes one passkey of an enabled operator open the admin pages. Requires that passkey and an
/// OpenBao token with the operator policy in this request; an open admin page does not count.
pub async fn operator_passkey_trust(
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admin_state: State<Arc<AdminState>>,
    passkeys: State<Arc<PasskeyService>>,
    payload: Result<Json<OperatorPasskeyTrustRequest>, JsonRejection>,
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
    match operator_enabled(&pool, principal.user_id).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let trust = Trust {
        headers: &headers,
        request_id: request_id.to_string(),
        pool: &pool,
        auth: &auth_state,
        admin: &admin_state,
        passkeys: &passkeys,
        user: principal.user_id,
    };
    match trust.prove(request).await {
        Ok(expires_at) => Json(AdminElevateResponse {
            expires_at: crate::api::timestamp::rfc3339(expires_at),
        })
        .into_response(),
        Err(response) => *response,
    }
}

struct Trust<'a> {
    headers: &'a HeaderMap,
    request_id: String,
    pool: &'a PgPool,
    auth: &'a AuthState,
    admin: &'a AdminState,
    passkeys: &'a PasskeyService,
    user: Uuid,
}

impl Trust<'_> {
    /// Reserves an attempt, which counts as a failure until everything is stored, and checks both
    /// proofs before any lock is taken: OpenBao can take long to answer.
    async fn prove(
        &self,
        request: OperatorPasskeyTrustRequest,
    ) -> Result<jiff_sqlx::Timestamp, Box<Response>> {
        let refuse = |status: StatusCode| Box::new(status.into_response());
        let (origin, session) = ceremony(self.headers, self.passkeys)?;
        let auth_id = Uuid::parse_str(&request.auth_id).map_err(|_| {
            Box::new((StatusCode::BAD_REQUEST, "Invalid authentication id").into_response())
        })?;
        let token = normalize_openbao_token(&request.openbao_token)
            .map_err(|message| Box::new((StatusCode::BAD_REQUEST, message).into_response()))?;
        let client = Client::of(self.headers);
        let attempt = self
            .admin
            .rate_limiter()
            .register_attempt(self.user, client.ip(), client.country())
            .await
            .map_err(|err| Box::new(attempt_refused(err)))?;
        let proof = self
            .passkeys
            .confirm_finish(
                Purpose::PasskeyOperator,
                auth_id,
                self.user,
                &origin,
                &session,
                &request.response,
            )
            .await
            .map_err(|err| match err {
                crate::webauthn::PasskeyAuthenticationError::Unavailable => {
                    refuse(StatusCode::SERVICE_UNAVAILABLE)
                }
                _ => Box::new((StatusCode::UNAUTHORIZED, "Passkey not accepted").into_response()),
            })?;
        // Read before the lookup, so that the time OpenBao takes is not added to the elevation.
        let anchor = admin_elevation::clock(self.pool).await.map_err(|err| {
            error!("Failed to read the database clock: {err}");
            refuse(StatusCode::SERVICE_UNAVAILABLE)
        })?;
        let info = validate_openbao_token(self.admin, token).await?;
        let deadline = admin_elevation::openbao_deadline(anchor, info.ttl)
            .ok_or_else(|| refuse(StatusCode::FORBIDDEN))?;
        self.record(&session, &proof, deadline, attempt)
            .await
            .map_err(refuse)
    }

    /// Checks the operator again under the locks of account and session, and commits the
    /// elevation, the trust, its record and the mail together or not at all. A passkey that is
    /// trusted already stays as it is, without a second record or mail.
    async fn record(
        &self,
        session: &[u8],
        proof: &AuthenticationResult,
        deadline: jiff_sqlx::Timestamp,
        attempt: Uuid,
    ) -> Result<jiff_sqlx::Timestamp, StatusCode> {
        let config = self.auth.config();
        let timeout = config.opaque_exchange_timeout_ms();
        let mut guard =
            AuthorityGuard::acquire(self.pool, self.headers, self.user, Policy::Full, timeout)
                .await?;
        let connection = guard.connection();
        let seconds = self.admin.config().admin_ttl_seconds();
        // Writes nothing unless the account is an enabled operator now.
        let expires_at = admin_elevation::grant(connection, self.user, session, seconds, deadline)
            .await
            .map_err(|err| {
                error!("Failed to record operator elevation: {err}");
                StatusCode::SERVICE_UNAVAILABLE
            })?
            .ok_or(StatusCode::FORBIDDEN)?;
        let client = Client::of(self.headers);
        record_passkey_use(connection, self.user, proof, &self.request_id, &client)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let changed = sqlx::query(
            "UPDATE passkeys SET trusted_at=clock_timestamp()
             WHERE user_id=$1 AND credential_id=$2 AND trusted_at IS NULL",
        )
        .bind(self.user)
        .bind(proof.cred_id().as_slice())
        .execute(&mut *connection)
        .await
        .map_err(unavailable("trust the operator's passkey"))?;
        let queued = if changed.rows_affected() == 1 {
            Some(self.tell(connection).await?)
        } else {
            None
        };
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
            .map_err(unavailable("commit the trusted passkey"))?;
        if let Some(queued) = queued {
            queued.committed(config);
        }
        Ok(expires_at)
    }

    async fn tell(
        &self,
        connection: &mut PgConnection,
    ) -> Result<security_notice::Queued, StatusCode> {
        sqlx::query(
            "INSERT INTO platform_operator_audit_log(actor_id,target_id,action,reason,method)
             VALUES($1,$1,'trust_passkey','administrative','openbao_token')",
        )
        .bind(self.user)
        .execute(&mut *connection)
        .await
        .map_err(unavailable("record the trusted passkey"))?;
        security_notice::queue(
            connection,
            self.auth.config(),
            self.user,
            &Notice::PasskeyTrusted,
        )
        .await
        .map_err(|err| {
            error!("Failed to queue the notice of a trusted passkey: {err}");
            StatusCode::SERVICE_UNAVAILABLE
        })
    }
}

#[utoipa::path(
    delete,
    path = "/v1/me/webauthn/credentials/{credential_id}/trust",
    params(("credential_id" = String, Path, description = "Base64url credential id")),
    responses(
        (status = 204, description = "The passkey no longer opens the admin pages. It still signs the account in. The owner gets a mail."),
        (status = 400, description = "Invalid credential id."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 404, description = "No trusted passkey of this account."),
        (status = 429, description = "Rate limited."),
        (status = 503, description = "Authentication storage unavailable. Nothing changed unless only the acknowledgement was lost."),
    ),
    tag = "me"
)]
/// Ends the trust in one passkey of the account, also in the last one: an OpenBao token can always
/// open the admin pages and trust a passkey again.
pub async fn untrust_passkey(
    Path(credential_id): Path<String>,
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
) -> Response {
    let Ok(credential) = URL_SAFE_NO_PAD.decode(credential_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (principal, mut guard) = match connect::authorize(&headers, &pool, &auth_state).await {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    let config = auth_state.config();
    let result = async {
        let ended = sqlx::query(
            "UPDATE passkeys SET trusted_at=NULL
             WHERE user_id=$1 AND credential_id=$2 AND trusted_at IS NOT NULL",
        )
        .bind(principal.user_id)
        .bind(credential)
        .execute(guard.connection())
        .await?;
        if ended.rows_affected() == 0 {
            return Ok(StatusCode::NOT_FOUND);
        }
        sqlx::query(
            "INSERT INTO platform_operator_audit_log(actor_id,target_id,action,reason)
             VALUES($1,$1,'untrust_passkey','administrative')",
        )
        .bind(principal.user_id)
        .execute(guard.connection())
        .await?;
        let notice = Notice::PasskeyUntrusted;
        let queued = security_notice::queue_if_possible(
            guard.connection(),
            config,
            principal.user_id,
            &notice,
        )
        .await?;
        guard.commit().await?;
        queued.committed(config);
        Ok::<_, sqlx::Error>(StatusCode::NO_CONTENT)
    }
    .await;
    match result {
        Ok(status) => status.into_response(),
        Err(err) => {
            error!("Failed to end the trust in a passkey: {err}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
