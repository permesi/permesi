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
        principal::{Permission, Principal, require_auth},
        registration::{self, SignupRule},
    },
    Provider, Providers,
    catalog::Description,
    rules,
    servers::{self, AddedServer, Use},
    settings::{self, Binding, NewPeople, Stored},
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
use std::{collections::HashMap, sync::Arc};
use tracing::error;
use utoipa::ToSchema;
use uuid::Uuid;

/// Far longer than any identifier or secret of a provider.
const MAX_VALUE_BYTES: usize = 255;
/// The default and the limits of the column.
pub(super) const DEFAULT_COMPANY_HOURS: i32 = 24;
const COMPANY_HOURS: std::ops::RangeInclusive<i32> = 1..=720;

/// A provider as operators see it.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ProviderSettings {
    #[schema(value_type = String)]
    provider: Provider,
    name: String,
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
    /// Only for a server that operators added.
    #[serde(skip_serializing_if = "Option::is_none")]
    custom: Option<AddedServer>,
}

/// People without an account here.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntrySettings {
    /// Who may come in.
    pub(super) new_people: NewPeople,
    /// After how many hours people of a company have to sign in with the provider again, here and
    /// in applications.
    #[schema(minimum = 1, maximum = 720)]
    pub(super) company_hours: i32,
}

/// The wanted settings.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderChange {
    pub(super) enabled: bool,
    pub(super) client_id: String,
    /// The server of the provider, for one that asks for it: `https://` and its name.
    pub(super) address: Option<String>,
    /// Needed the first time and with another client ID, server or token address. Without it the stored one stays.
    #[schema(value_type = Option<String>, write_only)]
    pub(super) client_secret: Option<SecretString>,
    /// Without it the stored settings stay, at first nobody and 24 hours.
    pub(super) entry: Option<EntrySettings>,
    /// Another name for an added server.
    #[schema(max_length = 40)]
    pub(super) name: Option<String>,
    /// All domains whose addresses an added server may confirm. One that is missing here ends at once,
    /// with its rules and the sessions of everybody whom nothing else lets in.
    #[schema(max_items = 50)]
    pub(super) domains: Option<Vec<String>>,
    /// Takes over the addresses of an added server from the check that returned this.
    pub(super) digest: Option<String>,
    /// Required for an added server: `custom.revision` as it was read. Another one means that somebody
    /// changed the settings since.
    pub(super) revision: Option<String>,
}

fn answer(
    providers: &Providers,
    policy: &registration::Policy,
    (provider, description): (Provider, &Description<'_>),
    stored: Option<&Stored>,
    custom: Option<AddedServer>,
) -> ProviderSettings {
    ProviderSettings {
        custom,
        entry_modes: description.entry_modes().to_vec(),
        signup: description
            .confirms_addresses()
            .then(|| policy.signup_rule()),
        provider,
        name: description.name.to_owned(),
        icon: description.icon(),
        summary: description.summary,
        setup: description.setup,
        console: description.console,
        asks_address: description.asks_address(),
        address: stored
            .and_then(|stored| stored.address.clone())
            .or_else(|| description.usual_address().map(str::to_owned)),
        enabled: stored.is_some_and(|stored| stored.enabled),
        has_secret: stored.is_some(),
        entry: description.confirms_addresses().then(|| EntrySettings {
            new_people: stored.map_or(NewPeople::Nobody, |stored| stored.new_people),
            company_hours: stored.map_or(DEFAULT_COMPANY_HOURS, |stored| stored.company_hours),
        }),
        client_id: stored.map(|stored| stored.client_id.clone()),
        redirect_uri: providers.redirect_uri(provider),
    }
}

/// An added server as operators see it.
pub(super) fn added(
    providers: &Providers,
    policy: &registration::Policy,
    stored: &Stored,
    used: Use,
) -> Option<ProviderSettings> {
    let description = stored.description()?;
    let named = (stored.provider, &description);
    let custom = servers::view(stored, used)?;
    Some(answer(providers, policy, named, Some(stored), Some(custom)))
}

/// Authorizes an enabled platform operator with a recent password or passkey. Whoever writes checks
/// both again on the transaction.
pub(super) async fn recent_operator(
    headers: &HeaderMap,
    pool: &PgPool,
) -> Result<Principal, Response> {
    let principal = require_auth(headers, pool)
        .await
        .map_err(IntoResponse::into_response)?;
    if !principal.allows(Permission::ManageProviders) {
        return Err(StatusCode::FORBIDDEN.into_response());
    }
    if !principal.recent_auth_ok(FACTOR_RECENT_AUTH_SECONDS) {
        return Err(reauthenticate());
    }
    Ok(principal)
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

/// Reads the settings of every built-in provider and every added server.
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
    let read = async {
        let mut connection = pool.acquire().await?;
        let stored = Stored::all(&mut *connection).await?;
        let uses = if Provider::added_ready() {
            servers::uses(&mut connection, None).await?
        } else {
            HashMap::new()
        };
        Ok::<_, sqlx::Error>((stored, uses))
    };
    let (stored, mut uses) = match read.await {
        Ok(read) => read,
        Err(error) => return storage("read", &error),
    };
    let policy = auth.config().registration();
    let mut list: Vec<ProviderSettings> = Description::all()
        .iter()
        .map(|description| {
            let provider = Provider::from(description);
            let own = stored.iter().find(|stored| stored.provider == provider);
            answer(providers, policy, (provider, description), own, None)
        })
        .collect();
    if Provider::added_ready() {
        list.extend(stored.iter().filter_map(|stored| {
            let own = uses.remove(stored.provider.id()).unwrap_or_default();
            added(providers, policy, stored, own)
        }));
    }
    ([(CACHE_CONTROL, "no-store")], Json(list)).into_response()
}

/// Stores the registration, or enables and disables the provider.
#[utoipa::path(put, path = "/v1/admin/providers/{provider}",
    params(("provider" = String, Path, description = "The provider.")),
    request_body = ProviderChange,
    responses((status = 200, description = "Stored.", body = ProviderSettings),
        (status = 400, description = "Malformed JSON, unusable values or an entry mode outside `entry_modes`."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 404, description = "No such added server."),
        (status = 409, description = "The secret is missing, the name or the address belongs to another provider, the added server or its settings changed meanwhile, or people are connected and would get other identifiers."),
        (status = 422, description = "Invalid request, or an added server that can't be used anymore."),
        (status = 429, description = "Too many checks of added servers."),
        (status = 503, description = "OpenBao or the database is unavailable.")),
    tag = "admin")]
pub(crate) async fn put_provider_settings(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(change): Json<ProviderChange>,
) -> Response {
    let principal = match recent_operator(&headers, &pool).await {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Some(providers) = auth.providers() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(description) = provider.known() else {
        let context = (&headers, &pool, &*auth, providers);
        return match servers::change(context, principal.user_id, provider, &change).await {
            Ok(settings) => ([(CACHE_CONTROL, "no-store")], Json(settings)).into_response(),
            Err(response) => response,
        };
    };
    if change.name.is_some()
        || change.domains.is_some()
        || change.digest.is_some()
        || change.revision.is_some()
    {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_provider_settings",
            "A built-in provider has a fixed name, domains and addresses.",
        )
        .into_response();
    }
    let secret = change.client_secret.as_ref();
    if let Err(refused) = usable_credentials(&change.client_id, secret) {
        return refused;
    }
    if let Some(refused) = invalid_entry(description.entry_modes(), change.entry) {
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
            let binding = Binding::BuiltIn {
                client_id: &change.client_id,
                address,
            };
            match settings::seal(globals, provider, binding, secret).await {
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
            (provider, description),
            stored.as_ref(),
            None,
        )),
    )
        .into_response()
}

/// Refuses a client ID or a secret that can't have been copied completely.
pub(super) fn usable_credentials(
    client_id: &str,
    secret: Option<&SecretString>,
) -> Result<(), Response> {
    if usable(client_id) && secret.is_none_or(|secret| usable(secret.expose_secret())) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_provider_settings",
        "The client ID and secret must be copied exactly, without spaces.",
    )
    .into_response())
}

/// Values are opaque, but a pasted space or line break is always a mistake.
fn usable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_VALUE_BYTES
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Refuses a setting that this provider can't honour, or a time out of range.
pub(super) fn invalid_entry(modes: &[NewPeople], entry: Option<EntrySettings>) -> Option<Response> {
    let entry = entry?;
    if !modes.contains(&entry.new_people) {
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
/// Refuses a server that another entry has, too. Entries that shared one before this check existed
/// keep it, and can be changed and turned off.
///
/// The locks come first, in statements of their own: a connection that is being stored holds the row,
/// and the count has to see it. The first registration has no row yet, so operators take turns. The
/// turns with added servers come before all others, as there, and let nobody enter the same server
/// at the same time.
///
/// An address that is not `accepted` any more, because the server's options changed, can only stay
/// where it is: that is how such a provider is turned off.
async fn keep_connected_server(
    guard: &mut AuthorityGuard,
    provider: Provider,
    (change, accepted): (&ProviderChange, bool),
) -> Result<Option<Response>, sqlx::Error> {
    if change.address.is_some() {
        servers::take_turns(guard.connection()).await?;
    }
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
    if same {
        return Ok(None);
    }
    if let Some(address) = &change.address {
        let all = Stored::all(guard.connection()).await?;
        if servers::taken(&all, Some(provider), address) {
            return Ok(Some(servers::issuer_taken()));
        }
    }
    if stored.is_none() {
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
