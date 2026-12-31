//! Connecting an account at a provider to the signed-in account, listing and disconnecting.
//!
//! Connecting adds a way to sign in, so it needs a full session with a recent password or passkey,
//! when it starts and again when it is stored. The browser has to return with the same session.
//! An outside account belongs to one account here, and an account has one per provider.
//! Disconnecting never locks anybody out: every account has a password. The owner gets a mail about
//! both. Without a place for it in the queue nothing is connected; disconnecting always works.

use super::{
    super::{
        AuthState, Client, RateLimitAction, activity,
        authority_guard::{AuthorityGuard, FACTOR_RECENT_AUTH_SECONDS},
        hash_session_token, operations,
        principal::{Principal, require_auth},
        security_notice,
        session::extract_session_token,
    },
    Failure, Provider, ProviderRedirect,
    catalog::Description,
    entry,
    exchange::{self, Pending, Registration, Starter},
    login::{Visit, start_refused},
    settings::{self, Stored},
    started, unavailable,
};
use crate::api::email::notice::Notice;
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use service_utils::api_error::ApiError;
use sqlx::PgPool;
use std::sync::Arc;
use tracing::error;
use utoipa::ToSchema;

/// One provider as the owner of the account sees it.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ConnectedProvider {
    #[schema(value_type = String)]
    provider: Provider,
    name: String,
    /// An SVG image as a `data:` address.
    icon: String,
    /// Whether people can use it now. A connection outlives an operator disabling the provider.
    enabled: bool,
    connected: bool,
    /// RFC 3339, only while connected.
    connected_at: Option<String>,
    last_used_at: Option<String>,
}

/// Lists the providers that are enabled or connected.
#[utoipa::path(get, path = "/v1/me/providers",
    responses((status = 200, description = "Providers of this account.", body = [ConnectedProvider]),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 503, description = "Database unavailable.")),
    tag = "me")]
pub(crate) async fn list_my_providers(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let principal = match require_auth(&headers, &pool).await {
        Ok(principal) => principal,
        Err(status) => return status.into_response(),
    };
    let mut list = Vec::new();
    let found = async {
        let all = Stored::all(&pool).await?;
        let connected: Vec<(String, jiff_sqlx::Timestamp, Option<jiff_sqlx::Timestamp>)> =
            sqlx::query_as(
                "SELECT provider,created_at,last_used_at FROM user_identities WHERE user_id=$1",
            )
            .bind(principal.user_id)
            .fetch_all(&pool)
            .await?;
        Ok::<_, sqlx::Error>((all, connected))
    };
    let (all, connected) = match found.await {
        Ok(found) => found,
        Err(error) => {
            error!("Failed to list the providers of an account: {error}");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    let time = |at: jiff_sqlx::Timestamp| at.to_jiff().to_string();
    // A connection refers to the registration of its provider, so every one of them is in it.
    for stored in all.iter().filter(|stored| stored.provider.open_to_people()) {
        let Some(description) = stored.description() else {
            continue;
        };
        let enabled = auth.providers().is_some() && stored.usable();
        let connection = connected
            .iter()
            .find(|(provider, ..)| provider == stored.provider.id());
        if enabled || connection.is_some() {
            list.push(ConnectedProvider {
                provider: stored.provider,
                name: description.name.to_owned(),
                icon: description.icon(),
                enabled,
                connected: connection.is_some(),
                connected_at: connection.map(|(_, at, _)| time(*at)),
                last_used_at: connection.and_then(|(_, _, used)| *used).map(time),
            });
        }
    }
    Json(list).into_response()
}

/// Checks the person before any lock: the session, its last password or passkey, and the limits
/// for changing how somebody signs in.
pub(in crate::api::handlers::auth) async fn authorize(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
) -> Result<(Principal, AuthorityGuard), Response> {
    let principal = require_auth(headers, pool)
        .await
        .map_err(IntoResponse::into_response)?;
    if !principal.recent_auth_ok(FACTOR_RECENT_AUTH_SECONDS) {
        return Err(reauthenticate());
    }
    let action = RateLimitAction::WebauthnEnrollment;
    operations::factor_admission(auth, headers, &principal.email, action)
        .await
        .map_err(IntoResponse::into_response)?;
    let guard = AuthorityGuard::acquire_recent_full(
        pool,
        headers,
        principal.user_id,
        auth.config().opaque_exchange_timeout_ms(),
        FACTOR_RECENT_AUTH_SECONDS,
    )
    .await
    .map_err(|status| {
        if status == StatusCode::UNAUTHORIZED {
            reauthenticate()
        } else {
            status.into_response()
        }
    })?;
    Ok((principal, guard))
}

fn reauthenticate() -> Response {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "reauthentication_required",
        "Verify your password again to change how you sign in.",
    )
    .into_response()
}

/// Starts to connect. The page then opens the returned address.
#[utoipa::path(post, path = "/v1/me/providers/{provider}",
    params(("provider" = String, Path, description = "The provider.")),
    responses((status = 200, description = "Address of the provider's sign-in page.", body = ProviderRedirect),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 404, description = "This provider is not enabled."),
        (status = 409, description = "The account is already connected to this provider, or belongs to a company and signs in only with its provider."),
        (status = 429, description = "Rate limited."),
        (status = 503, description = "Database unavailable.")),
    tag = "me")]
pub(crate) async fn connect_provider(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let (principal, mut guard) = match authorize(&headers, &pool, &auth).await {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    let Some(providers) = auth.providers() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(token) = extract_session_token(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let result = async {
        let stored = Stored::enabled(guard.connection(), provider).await?;
        let Some((stored, description)) = stored
            .as_ref()
            .and_then(|stored| Some((stored, stored.description()?)))
        else {
            return Ok(Err(StatusCode::NOT_FOUND));
        };
        let connected: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM user_identities WHERE user_id=$1 AND provider=$2)",
        )
        .bind(principal.user_id)
        .bind(provider.id())
        .fetch_one(guard.connection())
        .await?;
        if connected || entry::is_company(guard.connection(), principal.user_id).await? {
            return Ok(Err(StatusCode::CONFLICT));
        }
        let round_trip = exchange::start(
            guard.connection(),
            providers,
            auth.config(),
            provider,
            &Registration {
                description: &description,
                client_id: &stored.client_id,
                address: stored.address.as_deref(),
                revision: stored.revision,
                with_email: false,
            },
            &Starter::Person {
                user: principal.user_id,
                session_hash: &hash_session_token(&token),
            },
        )
        .await?;
        guard.commit().await?;
        Ok(Ok(round_trip))
    }
    .await;
    match result {
        Ok(Ok(round_trip)) => started(round_trip),
        Ok(Err(status)) => status.into_response(),
        Err(error) => start_refused(&error),
    }
}

/// Stores the connection after the provider confirmed the outside account. The browser must still
/// hold the session that started it, with a recent password or passkey.
pub(super) async fn store(
    visit: &Visit<'_>,
    description: &Description<'_>,
    subject: &str,
    pending: &Pending,
) -> Result<(), Failure> {
    let (user, session_hash) = pending.person.as_ref().ok_or(Failure::Failed)?;
    let presented = extract_session_token(visit.headers).map(|token| hash_session_token(&token));
    if presented.as_ref() != Some(session_hash) {
        return Err(Failure::Failed);
    }
    let mut guard = AuthorityGuard::acquire_recent_full(
        visit.pool,
        visit.headers,
        *user,
        visit.auth.config().opaque_exchange_timeout_ms(),
        FACTOR_RECENT_AUTH_SECONDS,
    )
    .await
    .map_err(|status| {
        if status == StatusCode::UNAUTHORIZED {
            Failure::Reauthenticate
        } else {
            Failure::Unavailable
        }
    })?;
    settings::hold(guard.connection(), visit.provider, pending.revision).await?;
    let storage = |error: sqlx::Error| unavailable("store a connection", &error);
    // Another way in would stay open after the person left the company.
    if entry::is_company(guard.connection(), *user)
        .await
        .map_err(storage)?
    {
        return Err(Failure::Failed);
    }
    let stored = sqlx::query(
        "INSERT INTO user_identities (user_id,provider,subject) VALUES ($1,$2,$3)
         ON CONFLICT DO NOTHING",
    )
    .bind(user)
    .bind(visit.provider.id())
    .bind(subject)
    .execute(guard.connection())
    .await
    .map_err(storage)?
    .rows_affected()
        == 1;
    if !stored {
        return Err(Failure::Taken);
    }
    activity::provider_changed(
        guard.connection(),
        *user,
        activity::ProviderChange::Connected,
        activity::Attempt::new(visit.provider.method(), visit.client),
    )
    .await
    .map_err(storage)?;
    let notice = Notice::ProviderConnected(description.name.to_owned().into());
    let queued = security_notice::queue(guard.connection(), visit.auth.config(), *user, &notice)
        .await
        .map_err(|error| unavailable("queue the notice of a connection", &error))?;
    guard.commit().await.map_err(storage)?;
    queued.committed(visit.auth.config());
    Ok(())
}

/// Removes the connection. It works while the provider is disabled too.
#[utoipa::path(delete, path = "/v1/me/providers/{provider}",
    params(("provider" = String, Path, description = "The provider.")),
    responses((status = 204, description = "Disconnected."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 404, description = "Not connected."),
        (status = 409, description = "It is the only way to sign in to this account."),
        (status = 429, description = "Rate limited."),
        (status = 503, description = "Database unavailable.")),
    tag = "me")]
pub(crate) async fn disconnect_provider(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let (principal, mut guard) = match authorize(&headers, &pool, &auth).await {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    let result = async {
        if entry::is_company(guard.connection(), principal.user_id).await? {
            return Ok(StatusCode::CONFLICT);
        }
        let removed = sqlx::query("DELETE FROM user_identities WHERE user_id=$1 AND provider=$2")
            .bind(principal.user_id)
            .bind(provider.id())
            .execute(guard.connection())
            .await?
            .rows_affected();
        if removed == 0 {
            return Ok(StatusCode::NOT_FOUND);
        }
        // Decided after the removal, under the lock of the account; returning undoes it.
        if entry::nothing_signs_in(guard.connection(), principal.user_id).await? {
            return Ok(StatusCode::CONFLICT);
        }
        activity::provider_changed(
            guard.connection(),
            principal.user_id,
            activity::ProviderChange::Disconnected,
            activity::Attempt::new(provider.method(), &Client::of(&headers)),
        )
        .await?;
        let notice = Notice::ProviderDisconnected(
            settings::name(guard.connection(), provider).await?.into(),
        );
        let user = principal.user_id;
        let queued =
            security_notice::queue_if_possible(guard.connection(), auth.config(), user, &notice)
                .await?;
        guard.commit().await?;
        queued.committed(auth.config());
        Ok::<_, sqlx::Error>(StatusCode::NO_CONTENT)
    }
    .await;
    match result {
        Ok(status) => status.into_response(),
        Err(error) => {
            error!("Failed to disconnect a provider: {error}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
