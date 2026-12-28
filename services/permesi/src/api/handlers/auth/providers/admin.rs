//! Operators enter the registration of this instance at a provider.
//!
//! Reading and changing it needs an enabled platform operator; a change also needs a recent
//! password or passkey, which is checked again on the transaction that writes. The client secret
//! goes in and never comes out: answers only say that one is stored. A change ends pending round
//! trips and leaves sessions and connections alone.

use super::{
    super::{
        AuthState,
        authority_guard::{AuthorityGuard, FACTOR_RECENT_AUTH_SECONDS, Policy},
        principal::{Permission, require_auth},
    },
    Provider, Providers,
    settings::{self, Stored},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use service_utils::api_error::ApiError;
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;
use utoipa::ToSchema;
use uuid::Uuid;

/// Far longer than any identifier or secret of a provider.
const MAX_VALUE_BYTES: usize = 255;

/// A provider as operators see it.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ProviderSettings {
    provider: Provider,
    enabled: bool,
    client_id: Option<String>,
    /// Whether a client secret is stored. It is never shown again.
    has_secret: bool,
    /// The return address to enter at the provider, character by character.
    redirect_uri: String,
}

/// The wanted settings.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderChange {
    enabled: bool,
    client_id: String,
    /// Needed the first time and with another client ID. Without it the stored one stays.
    #[schema(value_type = Option<String>, write_only)]
    client_secret: Option<SecretString>,
}

fn answer(providers: &Providers, provider: Provider, stored: Option<Stored>) -> ProviderSettings {
    ProviderSettings {
        provider,
        enabled: stored.as_ref().is_some_and(|stored| stored.enabled),
        has_secret: stored.is_some(),
        client_id: stored.map(|stored| stored.client_id),
        redirect_uri: providers.redirect_uri(provider),
    }
}

/// Without an issuer there is no address a provider could return to.
fn no_issuer() -> Response {
    ApiError::new(
        StatusCode::CONFLICT,
        "issuer_required",
        "Set PERMESI_OIDC_ISSUER before adding a sign-in provider.",
    )
    .into_response()
}

fn storage(step: &str, error: &dyn std::fmt::Display) -> Response {
    error!("Failed to {step} a sign-in provider: {error}");
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

fn reauthenticate() -> Response {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "reauthentication_required",
        "Verify your password again to change a sign-in provider.",
    )
    .into_response()
}

/// Reads the settings of every supported provider.
#[utoipa::path(get, path = "/v1/admin/providers",
    responses((status = 200, description = "Settings without secrets.", body = [ProviderSettings]),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 409, description = "This server has no issuer address."),
        (status = 503, description = "Database unavailable.")),
    tag = "admin")]
pub(crate) async fn list_provider_settings(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    match require_auth(&headers, &pool).await {
        Ok(principal) if principal.allows(Permission::ManageProviders) => {}
        Ok(_) => return StatusCode::FORBIDDEN.into_response(),
        Err(status) => return status.into_response(),
    }
    let Some(providers) = auth.providers() else {
        return no_issuer();
    };
    let mut list = Vec::new();
    for provider in Provider::ALL {
        match Stored::read(&pool, provider).await {
            Ok(stored) => list.push(answer(providers, provider, stored)),
            Err(error) => return storage("read", &error),
        }
    }
    ([(CACHE_CONTROL, "no-store")], Json(list)).into_response()
}

/// Stores the registration, or enables and disables the provider.
#[utoipa::path(put, path = "/v1/admin/providers/{provider}",
    params(("provider" = Provider, Path, description = "The provider.")),
    request_body = ProviderChange,
    responses((status = 200, description = "Stored.", body = ProviderSettings),
        (status = 400, description = "Malformed JSON, or an unusable client ID or secret."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 409, description = "This server has no issuer address, or the secret is missing."),
        (status = 422, description = "Invalid request."),
        (status = 503, description = "OpenBao or the database is unavailable.")),
    tag = "admin")]
pub(crate) async fn put_provider_settings(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(change): Json<ProviderChange>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    if !principal.allows(Permission::ManageProviders) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !principal.recent_auth_ok(FACTOR_RECENT_AUTH_SECONDS) {
        return reauthenticate();
    }
    let Some(providers) = auth.providers() else {
        return no_issuer();
    };
    let secret = change.client_secret.as_ref();
    if !usable(&change.client_id) || secret.is_some_and(|secret| !usable(secret.expose_secret())) {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_provider_settings",
            "The client ID and secret must be copied exactly, without spaces.",
        )
        .into_response();
    }
    // Encrypted before any lock: OpenBao may be slow.
    let sealed = match secret {
        Some(secret) => {
            match settings::seal(&providers.globals, provider, &change.client_id, secret).await {
                Ok(sealed) => Some(sealed),
                Err(error) => return storage("encrypt the secret of", &error),
            }
        }
        None => None,
    };
    let timeout = auth.config().opaque_exchange_timeout_ms();
    let user = principal.user_id;
    let mut guard =
        match AuthorityGuard::acquire(&pool, &headers, user, Policy::Full, timeout).await {
            Ok(guard) => guard,
            Err(status) => return status.into_response(),
        };
    match write(&mut guard, provider, user, &change, sealed).await {
        Ok(Ok(())) => {}
        Ok(Err(response)) => return response,
        Err(error) => return storage("store", &error),
    }
    let stored = match Stored::read(guard.connection(), provider).await {
        Ok(stored) => stored,
        Err(error) => return storage("read", &error),
    };
    if let Err(error) = guard.commit().await {
        return storage("commit", &error);
    }
    (
        [(CACHE_CONTROL, "no-store")],
        Json(answer(providers, provider, stored)),
    )
        .into_response()
}

/// Values are opaque, but a pasted space or line break is always a mistake.
fn usable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_VALUE_BYTES
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Rechecks the operator and the session under their locks, then writes settings and history.
async fn write(
    guard: &mut AuthorityGuard,
    provider: Provider,
    actor: Uuid,
    change: &ProviderChange,
    sealed: Option<String>,
) -> Result<Result<(), Response>, sqlx::Error> {
    let operator: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM platform_operators WHERE user_id=$1 AND enabled FOR SHARE",
    )
    .bind(actor)
    .fetch_optional(guard.connection())
    .await?;
    if operator.is_none() {
        return Ok(Err(StatusCode::FORBIDDEN.into_response()));
    }
    let secret_replaced = sealed.is_some();
    let written = if let Some(sealed) = sealed {
        sqlx::query(
            "INSERT INTO identity_providers (provider,client_id,client_secret,enabled)
             VALUES ($1,$2,$3,$4)
             ON CONFLICT (provider) DO UPDATE SET client_id=EXCLUDED.client_id,
                client_secret=EXCLUDED.client_secret,enabled=EXCLUDED.enabled,
                revision=uuidv4(),updated_at=clock_timestamp()",
        )
        .bind(provider.name())
        .bind(&change.client_id)
        .bind(sealed)
        .bind(change.enabled)
        .execute(guard.connection())
        .await?
    } else {
        // The stored secret belongs to the stored client ID. Saving the same settings again
        // doesn't end the sign-ins that are under way.
        sqlx::query(
            "UPDATE identity_providers SET enabled=$3,updated_at=clock_timestamp(),
                revision=CASE WHEN enabled=$3 THEN revision ELSE uuidv4() END
             WHERE provider=$1 AND client_id=$2",
        )
        .bind(provider.name())
        .bind(&change.client_id)
        .bind(change.enabled)
        .execute(guard.connection())
        .await?
    };
    if written.rows_affected() != 1 {
        return Ok(Err(ApiError::new(
            StatusCode::CONFLICT,
            "client_secret_required",
            "Enter the client secret that belongs to this client ID.",
        )
        .into_response()));
    }
    // After the last lock wait: the session can have ended or grown too old meanwhile.
    if let Err(status) = guard.require_recent_auth(FACTOR_RECENT_AUTH_SECONDS).await {
        return Ok(Err(if status == StatusCode::UNAUTHORIZED {
            reauthenticate()
        } else {
            status.into_response()
        }));
    }
    sqlx::query(
        "INSERT INTO identity_provider_audit_log (provider,client_id,enabled,secret_replaced,actor_id)
         VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(provider.name())
    .bind(&change.client_id)
    .bind(change.enabled)
    .bind(secret_replaced)
    .bind(actor)
    .execute(guard.connection())
    .await?;
    Ok(Ok(()))
}
