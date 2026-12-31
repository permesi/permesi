//! Operators enter the registration of this instance at a provider.
//!
//! Reading and changing it needs an enabled platform operator; a change also needs a recent
//! password or passkey, which is checked again on the transaction that writes. The client secret
//! goes in and never comes out: answers only say that one is stored. A change ends pending round
//! trips and leaves sessions and connections alone, except of people who came in with the provider
//! and whom the new settings no longer let in. The catalog determines which entry modes
//! operators may select. Verifiers can allow public signup but cannot grant listed entry.

use super::{
    super::{
        AuthState,
        authority_guard::{AuthorityGuard, FACTOR_RECENT_AUTH_SECONDS, Policy},
        principal::{Permission, require_auth},
        registration::{self, SignupRule},
    },
    Provider, Providers,
    catalog::Description,
    rules,
    settings::{self, NewPeople, Stored},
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
/// The default and the limits of the column.
const DEFAULT_COMPANY_HOURS: i32 = 24;
const COMPANY_HOURS: std::ops::RangeInclusive<i32> = 1..=720;

/// A provider as operators see it.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ProviderSettings {
    #[schema(value_type = String)]
    provider: Provider,
    name: &'static str,
    /// An SVG image as a `data:` address.
    icon: String,
    /// What the provider is and whom it is for.
    summary: &'static str,
    /// How to register this server there, step by step.
    setup: &'static [&'static str],
    /// Where the registration starts, if that is the same for everybody.
    console: Option<&'static str>,
    /// Whether the server of the provider has to be entered.
    asks_address: bool,
    /// The stored server, or the usual one as a suggestion.
    address: Option<String>,
    enabled: bool,
    client_id: Option<String>,
    /// Whether a client secret is stored. It is never shown again.
    has_secret: bool,
    /// The return address to enter at the provider, character by character.
    redirect_uri: String,
    /// Only a host can offer listed entry, company settings or application rules.
    entry_modes: Vec<NewPeople>,
    /// Who may come in without an account here. Absent if there is no address evidence.
    entry: Option<EntrySettings>,
    /// The signup setting of the server, which also decides about new people when anyone may come
    /// in. Missing when `entry` is.
    signup: Option<SignupRule>,
}

/// People without an account here.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntrySettings {
    /// Who may come in.
    new_people: NewPeople,
    /// After how many hours people of a company have to sign in with the provider again, here and
    /// in applications.
    #[schema(minimum = 1, maximum = 720)]
    company_hours: i32,
}

/// The wanted settings.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderChange {
    enabled: bool,
    client_id: String,
    /// The server of the provider, for one that asks for it: `https://` and its name.
    address: Option<String>,
    /// Needed the first time and with another client ID or server. Without it the stored one stays.
    #[schema(value_type = Option<String>, write_only)]
    client_secret: Option<SecretString>,
    /// Without it the stored settings stay, at first nobody and 24 hours.
    entry: Option<EntrySettings>,
}

fn answer(
    providers: &Providers,
    policy: &registration::Policy,
    description: &'static Description<'static>,
    stored: Option<Stored>,
) -> ProviderSettings {
    let provider = Provider::from(description);
    ProviderSettings {
        entry_modes: description.entry_modes().to_vec(),
        signup: description
            .confirms_addresses()
            .then(|| policy.signup_rule()),
        provider,
        name: description.name,
        icon: description.icon(),
        summary: description.summary,
        setup: description.setup,
        console: description.console,
        asks_address: description.asks_address(),
        address: stored
            .as_ref()
            .and_then(|stored| stored.address.clone())
            .or_else(|| description.usual_address().map(str::to_owned)),
        enabled: stored.as_ref().is_some_and(|stored| stored.enabled),
        has_secret: stored.is_some(),
        entry: description.confirms_addresses().then(|| EntrySettings {
            new_people: stored
                .as_ref()
                .map_or(NewPeople::Nobody, |stored| stored.new_people),
            company_hours: stored
                .as_ref()
                .map_or(DEFAULT_COMPANY_HOURS, |stored| stored.company_hours),
        }),
        client_id: stored.map(|stored| stored.client_id),
        redirect_uri: providers.redirect_uri(provider),
    }
}

pub(super) fn storage(step: &str, error: &dyn std::fmt::Display) -> Response {
    error!("Failed to {step} a sign-in provider: {error}");
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

pub(super) fn reauthenticate() -> Response {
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
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut list = Vec::new();
    for description in Description::all() {
        match Stored::read(&pool, description.into()).await {
            Ok(stored) => list.push(answer(
                providers,
                auth.config().registration(),
                description,
                stored,
            )),
            Err(error) => return storage("read", &error),
        }
    }
    ([(CACHE_CONTROL, "no-store")], Json(list)).into_response()
}

/// Stores the registration, or enables and disables the provider.
#[utoipa::path(put, path = "/v1/admin/providers/{provider}",
    params(("provider" = String, Path, description = "The provider.")),
    request_body = ProviderChange,
    responses((status = 200, description = "Stored.", body = ProviderSettings),
        (status = 400, description = "Malformed JSON, unusable credentials or an entry mode outside `entry_modes`."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 409, description = "The secret is missing, or people are connected to another server."),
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
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(description) = provider.known() else {
        return StatusCode::NOT_FOUND.into_response();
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
    if let Some(refused) = invalid_entry(description, &change) {
        return refused;
    }
    let address = change.address.as_deref();
    let accepted = address.is_none_or(|address| providers.accepts_address(address));
    if address.is_some() != description.asks_address() || (change.enabled && !accepted) {
        return invalid_address();
    }
    // Encrypted before any lock: OpenBao may be slow.
    let sealed = match secret {
        Some(secret) => {
            let globals = &providers.globals;
            match settings::seal(globals, provider, &change.client_id, address, secret).await {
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
    let entry_changed = match write(&mut guard, provider, user, (&change, accepted), sealed).await {
        Ok(Ok(entry_changed)) => entry_changed,
        Ok(Err(response)) => return response,
        Err(error) => return storage("store", &error),
    };
    let stored = match Stored::read(guard.connection(), provider).await {
        Ok(stored) => stored,
        Err(error) => return storage("read", &error),
    };
    if let Err(error) = guard.commit().await {
        return storage("commit", &error);
    }
    if entry_changed {
        rules::end_lost_entry(&pool).await;
    }
    (
        [(CACHE_CONTROL, "no-store")],
        Json(answer(
            providers,
            auth.config().registration(),
            description,
            stored,
        )),
    )
        .into_response()
}

/// Values are opaque, but a pasted space or line break is always a mistake.
fn usable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_VALUE_BYTES
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Refuses a setting that this provider can't honour, or a time out of range.
fn invalid_entry(description: &Description<'_>, change: &ProviderChange) -> Option<Response> {
    let entry = change.entry?;
    if !description.entry_modes().contains(&entry.new_people) {
        return Some(rules::Refused::Provider.into_response());
    }
    (!COMPANY_HOURS.contains(&entry.company_hours)).then(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_company_hours",
            "Enter a time from 1 hour to 30 days.",
        )
        .into_response()
    })
}

/// Whether the actor is an enabled operator, who then stays one until the transaction ends.
pub(super) async fn lock_operator(
    guard: &mut AuthorityGuard,
    actor: Uuid,
) -> Result<bool, sqlx::Error> {
    let operator: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM platform_operators WHERE user_id=$1 AND enabled FOR SHARE",
    )
    .bind(actor)
    .fetch_optional(guard.connection())
    .await?;
    Ok(operator.is_some())
}

fn invalid_address() -> Response {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_provider_address",
        "Enter the address of the server as https:// and its name, without anything after it.",
    )
    .into_response()
}

/// Refuses another server while people are connected to the stored one. Their identifiers were
/// given out by that server, and another one could give the same identifier to somebody else.
///
/// The lock comes first, in a statement of its own: a connection that is being stored holds the row,
/// and the count has to see it. The first registration has no row yet, so operators take turns.
///
/// An address that is not `accepted` any more, because the server's options changed, can only stay
/// where it is: that is how such a provider is turned off.
async fn keep_connected_server(
    guard: &mut AuthorityGuard,
    provider: Provider,
    (change, accepted): (&ProviderChange, bool),
) -> Result<Option<Response>, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('permesi:provider/'||$1,0))")
        .bind(provider.id())
        .execute(guard.connection())
        .await?;
    let stored: Option<Option<String>> =
        sqlx::query_scalar("SELECT address FROM identity_providers WHERE provider=$1 FOR UPDATE")
            .bind(provider.id())
            .fetch_optional(guard.connection())
            .await?;
    let same = stored.as_ref() == Some(&change.address);
    if !same && !accepted {
        return Ok(Some(invalid_address()));
    }
    if same || stored.is_none() {
        return Ok(None);
    }
    let connected: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM user_identities WHERE provider=$1)")
            .bind(provider.id())
            .fetch_one(guard.connection())
            .await?;
    Ok(connected.then(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "provider_address_in_use",
            "People are connected to the current server, so its address can't change.",
        )
        .into_response()
    }))
}

/// Rechecks the operator and the session under their locks, then writes settings and history. Returns
/// whether who may come in, or for how long, changed.
async fn write(
    guard: &mut AuthorityGuard,
    provider: Provider,
    actor: Uuid,
    (change, accepted): (&ProviderChange, bool),
    sealed: Option<String>,
) -> Result<Result<bool, Response>, sqlx::Error> {
    if !lock_operator(guard, actor).await? {
        return Ok(Err(StatusCode::FORBIDDEN.into_response()));
    }
    if let Some(refused) = keep_connected_server(guard, provider, (change, accepted)).await? {
        return Ok(Err(refused));
    }
    let secret_replaced = sealed.is_some();
    let written = if let Some(sealed) = sealed {
        sqlx::query(
            "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address)
             VALUES ($1,$2,$3,$4,$5)
             ON CONFLICT (provider) DO UPDATE SET client_id=EXCLUDED.client_id,
                client_secret=EXCLUDED.client_secret,enabled=EXCLUDED.enabled,
                address=EXCLUDED.address,
                revision=uuidv4(),updated_at=clock_timestamp()",
        )
        .bind(provider.id())
        .bind(&change.client_id)
        .bind(sealed)
        .bind(change.enabled)
        .bind(&change.address)
        .execute(guard.connection())
        .await?
    } else {
        // The stored secret belongs to the stored client ID and server. Saving the same settings again
        // doesn't end the sign-ins that are under way.
        sqlx::query(
            "UPDATE identity_providers SET enabled=$3,updated_at=clock_timestamp(),
                revision=CASE WHEN enabled=$3 THEN revision ELSE uuidv4() END
             WHERE provider=$1 AND client_id=$2 AND address IS NOT DISTINCT FROM $4",
        )
        .bind(provider.id())
        .bind(&change.client_id)
        .bind(change.enabled)
        .bind(&change.address)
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
    let entry_changed = sqlx::query(
        "UPDATE identity_providers SET new_people=$2,company_hours=$3
         WHERE provider=$1 AND (new_people,company_hours) IS DISTINCT FROM ($2,$3) AND $2 IS NOT NULL",
    )
    .bind(provider.id())
    .bind(change.entry.map(|entry| entry.new_people.as_str()))
    .bind(change.entry.map(|entry| entry.company_hours))
    .execute(guard.connection())
    .await?
    .rows_affected()
        == 1;
    // After the last lock wait: the session can have ended or grown too old meanwhile.
    if let Err(status) = guard.require_recent_auth(FACTOR_RECENT_AUTH_SECONDS).await {
        return Ok(Err(if status == StatusCode::UNAUTHORIZED {
            reauthenticate()
        } else {
            status.into_response()
        }));
    }
    sqlx::query(
        "INSERT INTO identity_provider_audit_log (provider,client_id,enabled,secret_replaced,actor_id,address,new_people,company_hours)
         SELECT $1,$2,$3,$4,$5,$6,new_people,company_hours FROM identity_providers WHERE provider=$1",
    )
    .bind(provider.id())
    .bind(&change.client_id)
    .bind(change.enabled)
    .bind(secret_replaced)
    .bind(actor)
    .bind(&change.address)
    .execute(guard.connection())
    .await?;
    Ok(Ok(entry_changed))
}
