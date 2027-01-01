//! OPAQUE authentication handlers for user login.
//!
//! Flow Overview: admission-protected start persists an encrypted exchange in
//! PostgreSQL; finish consumes one attempt and verifies the client proof on any
//! replica. Server-bound identity and the current credential revision determine
//! authority. A user-row lock spans session issuance, with the existing MFA policy
//! selecting a full, bootstrap or challenge session. Browser email fields cannot
//! replace the bound identity, and storage failures never issue a successful response.

use super::super::known_browser::{admit, enter, remember};
use crate::api::handlers::{
    AdmissionVerifier,
    auth::{
        activity,
        mfa::{self, MfaState},
        session::session_cookie_with_ttl,
        state::{AuthState, OpaqueSuite},
        storage::{
            SignIn, insert_login_session_on, insert_mfa_bootstrap_session_on,
            insert_mfa_challenge_session_on, lookup_login_record,
        },
        types::{OpaqueLoginFinishRequest, OpaqueLoginStartRequest, OpaqueLoginStartResponse},
        utils::{Client, decode_base64_field, normalize_email, valid_email},
        zero_token::{require_zero_token, zero_token_error_response},
    },
};
use admission_token::AdmissionPurpose;
use anyhow::anyhow;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::IntoResponse,
};
use base64::Engine;
use opaque_ke::{
    CredentialFinalization, CredentialRequest, Identifiers, ServerLogin, ServerLoginParameters,
    ServerRegistration,
};
use rand::{
    SeedableRng as _,
    rngs::{StdRng, SysRng},
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;
use uuid::Uuid;

use super::exchange::{ExchangeIdentity, ExchangePurpose, lock_identity};

/// Start a real or indistinguishable dummy exchange with shared capacity and expiry.
/// Admission and rate limits apply before persistence; only a hashed reference is stored.
#[utoipa::path(
    post,
    path = "/v1/auth/opaque/login/start",
    request_body = OpaqueLoginStartRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=login`.")
    ),
    responses(
        (status = 200, description = "OPAQUE login started", body = OpaqueLoginStartResponse),
        (status = 400, description = "Validation error", body = String),
        (status = 429, description = "Rate limited, or too many unfinished sign-ins of this client", body = String),
        (status = 503, description = "Authentication storage unavailable; no exchange is issued", body = String)
    ),
    tag = "auth"
)]
pub async fn opaque_login_start(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    payload: Option<Json<OpaqueLoginStartRequest>>,
) -> impl IntoResponse {
    let request: OpaqueLoginStartRequest = match payload {
        Some(Json(payload)) => payload,
        None => return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response(),
    };

    let email = normalize_email(&request.email);
    if !valid_email(&email) {
        return (StatusCode::BAD_REQUEST, "Invalid email".to_string()).into_response();
    }

    // Rate-limit the address before zero-token verification to keep abuse cheap to reject.
    let client = Client::of(&headers);
    let entry = match enter(&auth_state, &email, &client).await {
        Ok(entry) => entry,
        Err(refused) => return refused.into_response(),
    };
    // Only a caller with a valid admission token may spend the account's budget: anyone can
    // name an address, and an exhausted budget keeps its owner out.
    if let Err(err) = require_zero_token(&headers, &admission, AdmissionPurpose::Login).await {
        let (status, message) = zero_token_error_response(&err);
        return (status, message).into_response();
    }
    let share = match admit(&pool, &auth_state, &email, &client, entry).await {
        Ok(share) => share,
        Err(refused) => return refused.into_response(),
    };

    // Decode the OPAQUE credential request before touching stored credentials.
    let credential_bytes = match decode_base64_field(&request.credential_request) {
        Ok(bytes) => bytes,
        Err(err) => return (StatusCode::BAD_REQUEST, err).into_response(),
    };

    let Ok(credential_request) = CredentialRequest::<OpaqueSuite>::deserialize(&credential_bytes)
    else {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid credential request".to_string(),
        )
            .into_response();
    };

    // Build a response even for unknown users to keep the flow indistinguishable.
    let response = match build_login_start_response(
        &pool,
        &auth_state,
        &email,
        credential_request,
        (&client, &share),
    )
    .await
    {
        Ok(response) => response,
        Err((status, message)) => return super::super::operations::failure(status, message),
    };

    (StatusCode::OK, Json(response)).into_response()
}

/// Hide absent/inactive accounts behind a dummy transcript and persist only sealed server state.
/// The server-derived identity and credential revision determine all later session authority.
/// `share` is the budget that paid for the attempt; unfinished sign-ins are counted under it.
async fn build_login_start_response(
    pool: &PgPool,
    auth_state: &AuthState,
    email: &str,
    credential_request: CredentialRequest<OpaqueSuite>,
    (client, share): (&Client, &str),
) -> Result<OpaqueLoginStartResponse, (StatusCode, String)> {
    let login_record = match lookup_login_record(pool, email).await {
        Ok(record) => record,
        Err(err) => {
            error!("Login lookup failed: {err}");
            return Err((StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string()));
        }
    };

    // Only active users with a password get a real password file; everybody else gets a dummy flow.
    let known = login_record
        .filter(|record| record.status == "active")
        .and_then(|record| Some((record.user_id, record.opaque_record?)));
    let (password_file, identity) = match known {
        Some((user_id, opaque_record)) => {
            let password_file = ServerRegistration::deserialize(&opaque_record)
                .map_err(|_| anyhow!("Invalid stored registration record"));
            match password_file {
                Ok(file) => (
                    Some(file),
                    Some(ExchangeIdentity {
                        user_id,
                        credential_hash: Sha256::digest(&opaque_record).into(),
                    }),
                ),
                Err(err) => {
                    error!("Invalid registration record: {err}");
                    (None, None)
                }
            }
        }
        None => (None, None),
    };

    let params = ServerLoginParameters {
        context: None,
        identifiers: Identifiers {
            client: Some(email.as_bytes()),
            server: Some(auth_state.opaque().server_id()),
        },
    };

    let mut rng = StdRng::try_from_rng(&mut SysRng)
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string()))?;
    let Ok(start_result) = ServerLogin::start(
        &mut rng,
        auth_state.opaque().server_setup(),
        password_file,
        credential_request,
        email.as_bytes(),
        params,
    ) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid credential request".to_string(),
        ));
    };

    // Store the login state server-side so finish can complete the exchange.
    let login_id = match auth_state
        .opaque()
        .store_login_state(
            pool,
            start_result.state,
            identity,
            ExchangePurpose::Login,
            super::exchange::Admission {
                subject: share,
                policy: auth_state.config().operations(),
                timeout_ms: auth_state.config().opaque_exchange_timeout_ms(),
                client,
            },
        )
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Too many pending login attempts".to_string(),
            ));
        }
        Err(_) => {
            error!("OPAQUE exchange storage failed");
            return Err((StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string()));
        }
    };
    let credential_response =
        base64::engine::general_purpose::STANDARD.encode(start_result.message.serialize());

    Ok(OpaqueLoginStartResponse {
        login_id: login_id.to_string(),
        credential_response,
    })
}

/// Consume one exchange attempt and issue the MFA-appropriate session after proof verification.
/// Identity/status/credential checks and session writes share a transaction before cookie disclosure.
#[utoipa::path(
    post,
    path = "/v1/auth/opaque/login/finish",
    request_body = OpaqueLoginFinishRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=login`.")
    ),
    responses(
        (status = 204, description = "Login success"),
        (status = 400, description = "Validation error", body = String),
        (status = 401, description = "Invalid, expired or already attempted exchange", body = String),
        (status = 503, description = "Authentication storage unavailable; no successful login", body = String)
    ),
    tag = "auth"
)]
#[allow(clippy::too_many_lines)]
pub async fn opaque_login_finish(
    headers: HeaderMap,
    pool: State<PgPool>,
    auth_state: State<Arc<AuthState>>,
    admission: State<Arc<AdmissionVerifier>>,
    payload: Option<Json<OpaqueLoginFinishRequest>>,
) -> impl IntoResponse {
    let request: OpaqueLoginFinishRequest = match payload {
        Some(Json(payload)) => payload,
        None => return (StatusCode::BAD_REQUEST, "Missing payload".to_string()).into_response(),
    };

    if let Err(err) = require_zero_token(&headers, &admission, AdmissionPurpose::Login).await {
        let (status, message) = zero_token_error_response(&err);
        return (status, message).into_response();
    }

    // Login IDs are opaque server-side references; reject anything malformed.
    let Ok(login_id) = Uuid::parse_str(request.login_id.trim()) else {
        return (StatusCode::BAD_REQUEST, "Invalid login id".to_string()).into_response();
    };

    // Decode the finalization message before finishing the OPAQUE exchange.
    let credential_bytes = match decode_base64_field(&request.credential_finalization) {
        Ok(bytes) => bytes,
        Err(err) => return (StatusCode::BAD_REQUEST, err).into_response(),
    };

    let Ok(credential_finalization) =
        CredentialFinalization::<OpaqueSuite>::deserialize(&credential_bytes)
    else {
        return (
            StatusCode::BAD_REQUEST,
            "Invalid credential finalization".to_string(),
        )
            .into_response();
    };

    let login_state = match auth_state
        .opaque()
        .take_login_state(
            &pool,
            login_id,
            ExchangePurpose::Login,
            auth_state.config().opaque_exchange_timeout_ms(),
        )
        .await
    {
        Ok(Some(state)) => state,
        Ok(None) => return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response(),
        Err(_) => {
            error!("OPAQUE exchange storage failed");
            return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string()).into_response();
        }
    };

    // Always finish the protocol before resolving the intentionally hidden user
    // association. Unknown accounts and wrong passwords therefore perform the
    // same server-side OPAQUE verification work.
    let finish_result = login_state
        .state
        .finish(credential_finalization, ServerLoginParameters::default());

    match (finish_result, login_state.identity) {
        (Ok(_), Some(identity)) => {
            let user_id = identity.user_id;
            let client = Client::of(&headers);
            let attempt = activity::Attempt::new(activity::Method::Password, &client);
            let mut tx = match lock_identity(
                &pool,
                &identity,
                login_state.created_at,
                auth_state.config().opaque_exchange_timeout_ms(),
            )
            .await
            {
                Ok(Some(tx)) => tx,
                Ok(None) => {
                    return (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response();
                }
                Err(_) => {
                    error!("OPAQUE login identity validation failed");
                    return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                        .into_response();
                }
            };
            let Ok(sign_in) = SignIn::with_password(login_state.taken_at)
                .replacing(&mut tx, &headers)
                .await
            else {
                error!("OPAQUE login session lookup failed");
                return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                    .into_response();
            };
            let mfa_state =
                match mfa::resolve_login_mfa_state_on(&mut tx, user_id, auth_state.mfa()).await {
                    Ok(state) => state,
                    Err(err) => {
                        error!("Failed to resolve MFA state: {err}");
                        return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                            .into_response();
                    }
                };

            let mut owed = activity::Owed::default();
            let (token, ttl_seconds) = match mfa_state {
                MfaState::RequiredUnenrolled => {
                    let Ok(ended) = mfa::storage::delete_full_sessions(&mut *tx, user_id).await
                    else {
                        error!("OPAQUE login full-session revocation failed");
                        return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                            .into_response();
                    };
                    activity::sessions_ended(
                        &mut tx,
                        user_id,
                        activity::Cause::System,
                        ended,
                        &client,
                    )
                    .await;
                    match insert_mfa_bootstrap_session_on(
                        &mut tx,
                        user_id,
                        auth_state.mfa().bootstrap_session_ttl_seconds(),
                        &sign_in,
                    )
                    .await
                    {
                        Ok(token) => (token, auth_state.mfa().bootstrap_session_ttl_seconds()),
                        Err(err) => {
                            error!("Failed to create MFA bootstrap session: {err}");
                            return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                                .into_response();
                        }
                    }
                }
                MfaState::Enabled => {
                    match insert_mfa_challenge_session_on(
                        &mut tx,
                        user_id,
                        auth_state.mfa().challenge_session_ttl_seconds(),
                        auth_state.config().mfa_challenge_max_attempts(),
                        &sign_in,
                    )
                    .await
                    {
                        Ok(token) => (token, auth_state.mfa().challenge_session_ttl_seconds()),
                        Err(err) => {
                            error!("Failed to create MFA challenge session: {err}");
                            return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                                .into_response();
                        }
                    }
                }
                MfaState::Disabled => {
                    match insert_login_session_on(
                        &mut tx,
                        user_id,
                        auth_state.config(),
                        attempt,
                        sign_in,
                    )
                    .await
                    {
                        Ok((token, still)) => {
                            owed = still;
                            (token, auth_state.config().session_ttl_seconds())
                        }
                        Err(err) => {
                            error!("Failed to create session: {err}");
                            return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                                .into_response();
                        }
                    }
                }
            };

            if !matches!(mfa_state, MfaState::Disabled)
                && activity::second_factor_required(&mut tx, user_id, attempt)
                    .await
                    .is_err()
            {
                error!("OPAQUE login activity record failed");
                return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                    .into_response();
            }
            if activity::password_proven(&mut tx, login_state.activity)
                .await
                .is_err()
            {
                error!("OPAQUE login activity update failed");
                return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                    .into_response();
            }
            let known = if matches!(mfa_state, MfaState::Disabled) {
                let Ok(cookie) = remember(&mut tx, &auth_state, &client, user_id).await else {
                    error!("Failed to remember the browser");
                    return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                        .into_response();
                };
                cookie
            } else {
                None
            };
            if owed.commit(tx, &pool).await.is_err() {
                error!("OPAQUE login session transaction commit failed");
                return (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string())
                    .into_response();
            }
            let mut response_headers = HeaderMap::new();
            match session_cookie_with_ttl(&auth_state, &token, ttl_seconds) {
                Ok(cookie) => {
                    // Attach the cookie so the browser can present it on future requests.
                    response_headers.insert(SET_COOKIE, cookie);
                    if let Some(known) = known {
                        response_headers.append(SET_COOKIE, known);
                    }
                    (StatusCode::NO_CONTENT, response_headers).into_response()
                }
                Err(err) => {
                    error!("Failed to set session cookie: {err}");
                    (StatusCode::SERVICE_UNAVAILABLE, "Login failed".to_string()).into_response()
                }
            }
        }
        _ => (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::{opaque_login_finish, opaque_login_start};
    use crate::api::handlers::auth::opaque::test_support::{admission_verifier, auth_state};
    use anyhow::Result;
    use axum::{
        extract::State,
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
    };
    use sqlx::postgres::PgPoolOptions;

    #[tokio::test]
    async fn opaque_login_start_missing_payload() -> Result<()> {
        let pool = PgPoolOptions::new().connect_lazy("postgres://postgres@localhost/postgres")?;
        let response = opaque_login_start(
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
    async fn opaque_login_finish_missing_payload() -> Result<()> {
        let pool = PgPoolOptions::new().connect_lazy("postgres://postgres@localhost/postgres")?;
        let response = opaque_login_finish(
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
