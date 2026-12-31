//! Operators add servers of their own, change and remove them.
//!
//! Flow Overview:
//! 1) An operator enters the address of a server. [`check_provider`] reads what it says about itself
//!    and answers with every address that this server would use, and a digest of them.
//! 2) The operator confirms them, and enters the registration and the domains the server may confirm.
//! 3) [`add_provider`] reads the document again, compares the digest and stores the values. The browser
//!    never supplies an address besides the issuer.
//!
//! The issuer never changes: people are known by its identifiers. Taking over other addresses from it
//! needs the digest of a new check, and another token address also the client secret again, because the
//! stored one is bound to where it goes.
//!
//! Removing a domain takes effect at once: the functions of the schema ask for it with every session and
//! every application. Its rules go in the same transaction, and whoever has no other way in is signed out.
//!
//! Security boundary: every route needs an enabled operator with a recent password or passkey, also the
//! check, because it makes this server send requests. Whoever changes something is checked again on the
//! transaction that writes. Requests and encryption happen before any lock.

use super::{
    super::{
        AuthState,
        authority_guard::{AuthorityGuard, FACTOR_RECENT_AUTH_SECONDS, Policy},
        principal::Principal,
        rate_limit::RateLimitAction,
    },
    Provider, Providers,
    admin::{
        self, DEFAULT_COMPANY_HOURS, EntrySettings, ProviderChange, ProviderSettings,
        lock_operator, storage,
    },
    catalog::{AnswersFor, Claim, ClientAuthentication},
    custom::{self, RefusedDomains},
    discovery::{self, Found, Refused, Subjects},
    rules::{self, Wanted},
    settings::{self, Binding, NewPeople, Stored},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, RETRY_AFTER},
    },
    response::{IntoResponse, Response},
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use service_utils::api_error::ApiError;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool, Row as _};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;

/// Bounds the sign-in page and the keys that every replica holds.
const MAX_SERVERS: usize = 16;
/// More can be added once the server is stored.
const MAX_FIRST_RULES: usize = 50;
/// Another check ends within this time.
const BUSY_SECONDS: u16 = 5;

/// What an added server says about itself.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServerFacts {
    /// Exactly as the server writes it.
    issuer: String,
    authorization_endpoint: String,
    /// It gets the client secret.
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: Option<String>,
    /// Hosts of these addresses that are not the issuer's.
    other_hosts: Vec<String>,
    #[schema(value_type = String)]
    client_auth: ClientAuthentication,
    /// Whether it names itself (`iss`) when it sends people back. Then every answer has to.
    names_issuer: bool,
    /// The claim that has to be `true` before an address counts: `email_verified` or `xms_edov`.
    address_proof: &'static str,
}

/// An added server beyond what every provider has.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AddedServer {
    /// Stands for the stored settings. A change has to send it back.
    revision: String,
    /// Whose addresses it may confirm.
    domains: Vec<DomainUse>,
    server: ServerFacts,
    /// Another client ID gives everybody another identifier there.
    pairwise: bool,
    /// When an operator confirmed the addresses.
    #[serde(serialize_with = "rules::timestamp")]
    #[schema(value_type = String, format = DateTime)]
    checked_at: jiff_sqlx::Timestamp,
    /// People who connected it.
    connected: i64,
    /// Accounts that came from it.
    accounts: i64,
    /// Rules of the instance that name it.
    rules: i64,
    /// Rules of applications that name it.
    application_rules: i64,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub(crate) struct DomainUse {
    domain: String,
    /// Accounts that came from the server with an address in it.
    accounts: i64,
    /// Rules for it or for addresses in it, of the instance and of applications. They go with it.
    rules: i64,
}

/// Who depends on an added server.
#[derive(Default)]
pub(super) struct Use {
    connected: i64,
    accounts: i64,
    rules: i64,
    application_rules: i64,
    domains: Vec<DomainUse>,
}

/// Counts for one added server, or for all of them.
pub(super) async fn uses(
    connection: &mut PgConnection,
    only: Option<Provider>,
) -> Result<HashMap<String, Use>, sqlx::Error> {
    let only = only.as_ref().map(Provider::id);
    let mut uses = HashMap::new();
    for row in sqlx::query(
        "SELECT p.provider,(SELECT count(*) FROM user_identities i WHERE i.provider=p.provider) AS connected,
             (SELECT count(*) FROM user_origins o WHERE o.provider=p.provider) AS accounts,r.rules,r.application_rules
         FROM identity_providers p CROSS JOIN LATERAL (
             SELECT count(*) FILTER (WHERE application_id IS NULL) AS rules,count(application_id) AS application_rules
             FROM entry_rules WHERE provider=p.provider) r
         WHERE starts_with(p.provider,'oidc_') AND ($1::text IS NULL OR p.provider=$1)",
    )
    .bind(only)
    .fetch_all(&mut *connection)
    .await?
    {
        let found = Use {
            connected: row.try_get("connected")?,
            accounts: row.try_get("accounts")?,
            rules: row.try_get("rules")?,
            application_rules: row.try_get("application_rules")?,
            domains: Vec::new(),
        };
        uses.insert(row.try_get("provider")?, found);
    }
    for row in sqlx::query(
        "SELECT p.provider,d.domain,COALESCE(o.found,0) AS accounts,COALESCE(r.found,0) AS rules
         FROM identity_providers p CROSS JOIN LATERAL unnest(p.domains) WITH ORDINALITY AS d(domain,position)
         LEFT JOIN (SELECT provider,split_part(address,'@',-1) AS domain,count(*) AS found
             FROM user_origins GROUP BY 1,2) o ON o.provider=p.provider AND o.domain=d.domain
         LEFT JOIN (SELECT provider,split_part(value,'@',-1) AS domain,count(*) AS found
             FROM entry_rules GROUP BY 1,2) r ON r.provider=p.provider AND r.domain=d.domain
         WHERE $1::text IS NULL OR p.provider=$1 ORDER BY p.provider,d.position",
    )
    .bind(only)
    .fetch_all(connection)
    .await?
    {
        let provider: String = row.try_get("provider")?;
        uses.entry(provider)
            .or_insert_with(Use::default)
            .domains
            .push(DomainUse {
                domain: row.try_get("domain")?,
                accounts: row.try_get("accounts")?,
                rules: row.try_get("rules")?,
            });
    }
    Ok(uses)
}

/// Another text for other settings, so that a page that was open meanwhile can't undo a change it
/// didn't show. The stored revision alone doesn't change with who may come in: that would end the
/// round trips under way.
fn version(stored: &Stored) -> String {
    let settings = (
        stored.revision,
        stored.new_people.as_str(),
        stored.company_hours,
    );
    hex::encode(Sha256::digest(format!("{settings:?}")))
}

/// What operators see of an added server. `None` for a built-in provider.
pub(super) fn view(stored: &Stored, used: Use) -> Option<AddedServer> {
    let added = stored.added.as_ref()?;
    let addresses = Addresses {
        issuer: stored.address.as_deref()?,
        authorization: &added.authorization_endpoint,
        token: &added.token_endpoint,
        jwks: &added.jwks_uri,
        userinfo: added.userinfo_endpoint.as_deref(),
    };
    Some(AddedServer {
        revision: version(stored),
        domains: used.domains,
        server: addresses.facts(added.client_auth, added.names_issuer),
        pairwise: added.pairwise,
        checked_at: added.checked_at,
        connected: used.connected,
        accounts: used.accounts,
        rules: used.rules,
        application_rules: used.application_rules,
    })
}

/// Every address of a server that this one or the browser goes to.
#[derive(Clone, Copy)]
struct Addresses<'a> {
    issuer: &'a str,
    authorization: &'a str,
    token: &'a str,
    jwks: &'a str,
    userinfo: Option<&'a str>,
}

impl<'a> Addresses<'a> {
    fn found(found: &'a Found) -> Self {
        Self {
            issuer: &found.issuer,
            authorization: &found.authorization_endpoint,
            token: &found.token_endpoint,
            jwks: &found.jwks_uri,
            userinfo: found.userinfo_endpoint.as_deref(),
        }
    }

    /// Where each address leads, for the history: also the page where people type their password.
    fn purposes(&self) -> Vec<String> {
        [
            ("authorization", Some(self.authorization)),
            ("token", Some(self.token)),
            ("jwks", Some(self.jwks)),
            ("userinfo", self.userinfo),
        ]
        .into_iter()
        .filter_map(|(purpose, address)| Some(format!("{purpose}={}", host(address?)?)))
        .collect()
    }

    fn facts(&self, client_auth: ClientAuthentication, names_issuer: bool) -> ServerFacts {
        let own = host(self.issuer);
        let mut other_hosts = hosts([
            Some(self.authorization),
            Some(self.token),
            Some(self.jwks),
            self.userinfo,
        ]);
        other_hosts.retain(|other| Some(other) != own.as_ref());
        ServerFacts {
            issuer: self.issuer.to_owned(),
            authorization_endpoint: self.authorization.to_owned(),
            token_endpoint: self.token.to_owned(),
            jwks_uri: self.jwks.to_owned(),
            userinfo_endpoint: self.userinfo.map(str::to_owned),
            other_hosts,
            client_auth,
            names_issuer,
            address_proof: match settings::proof(self.issuer) {
                Claim::Verified => "email_verified",
                Claim::DomainOwner => "xms_edov",
            },
        }
    }
}

/// The host of an address, with the port if it is not the usual one.
fn host(address: &str) -> Option<String> {
    let url = Url::parse(address).ok()?;
    let name = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{name}:{port}"),
        None => name.to_owned(),
    })
}

fn hosts<const N: usize>(addresses: [Option<&str>; N]) -> Vec<String> {
    let all: BTreeSet<String> = addresses.into_iter().flatten().filter_map(host).collect();
    all.into_iter().collect()
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderCheck {
    /// The issuer: `https://`, the name of the server and an optional path.
    #[schema(max_length = 255)]
    address: String,
    /// The added server that is checked again.
    provider: Option<String>,
}

/// What would be stored about a server.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct CheckedServer {
    #[serde(flatten)]
    server: ServerFacts,
    /// Whether another client ID gives everybody another identifier there: `public` for no,
    /// `pairwise` for yes, `both` if it depends on the registration.
    #[schema(value_type = String)]
    subjects: Subjects,
    /// Confirms exactly these values when the server is stored.
    digest: String,
}

/// A new server.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewProvider {
    /// `oidc_` and 2 to 27 lowercase letters, digits or `_`. It is part of the return address and
    /// never changes.
    #[schema(pattern = "^oidc_[a-z0-9_]{2,27}$")]
    provider: String,
    /// What people read on the button.
    #[schema(max_length = 40)]
    name: String,
    /// The issuer, as the check returned it.
    #[schema(max_length = 255)]
    address: String,
    /// From the check.
    digest: String,
    client_id: String,
    #[schema(value_type = String, write_only)]
    client_secret: SecretString,
    enabled: bool,
    /// Whose addresses the server may confirm. Without any, people can only connect it to accounts
    /// they have.
    #[serde(default)]
    #[schema(max_items = 50)]
    domains: Vec<String>,
    /// Without it nobody without an account comes in.
    entry: Option<EntrySettings>,
    /// Addresses and domains that may come in from the start, as in the rules of a provider.
    #[serde(default)]
    #[schema(max_items = 50)]
    initial_rules: Vec<String>,
}

fn answer_with(status: StatusCode, code: &'static str, text: &str) -> Response {
    ApiError::new(status, code, text).into_response()
}

fn wrong(code: &'static str, text: &str) -> Response {
    answer_with(StatusCode::BAD_REQUEST, code, text)
}

fn conflict(code: &'static str, text: &str) -> Response {
    answer_with(StatusCode::CONFLICT, code, text)
}

/// The fixed answer for each reason. It never repeats what the server sent or where a name leads.
fn refusal(refused: Refused) -> Response {
    let (code, text) = match refused {
        Refused::InvalidAddress => {
            return wrong(
                "invalid_provider_address",
                "Enter the address as https://, the name of the server and its path, without anything after it.",
            );
        }
        Refused::Unreachable => ("unreachable", "The server gave no answer."),
        Refused::PrivateAddress => (
            "private_address",
            "The server, or an address it names, is in a private network or uses a port that is not allowed.",
        ),
        Refused::Certificate => (
            "certificate",
            "The certificate of the server is not trusted.",
        ),
        Refused::NotFound => (
            "document_not_found",
            "There is no OpenID Connect document below this address.",
        ),
        Refused::NotADocument => (
            "not_a_document",
            "The answer is no usable OpenID Connect document.",
        ),
        Refused::IssuerDiffers => (
            "issuer_differs",
            "The server names another address as its own. Enter it exactly as the server does.",
        ),
        Refused::PlaceholderIssuer => (
            "placeholder_issuer",
            "This address is for every tenant. Enter the one with the ID of your tenant.",
        ),
        Refused::OwnIssuer => ("own_issuer", "This is the address of this server."),
        Refused::CatalogIssuer => (
            "catalog_issuer",
            "This provider is built in. Use its own entry.",
        ),
        Refused::NoCodeFlow => (
            "no_code_flow",
            "The server does not offer the authorization code flow.",
        ),
        Refused::NoAlgorithm => (
            "no_algorithm",
            "The server signs with none of RS256, PS256 and ES256.",
        ),
        Refused::NoClientMethod => (
            "no_client_method",
            "The server accepts no client secret as Basic or in the request.",
        ),
        Refused::NoS256 => ("no_s256", "The server does not offer PKCE with S256."),
        Refused::NoKeys => (
            "no_keys",
            "The signing keys of the server are not readable or not usable.",
        ),
    };
    answer_with(StatusCode::UNPROCESSABLE_ENTITY, code, text)
}

pub(super) fn issuer_taken() -> Response {
    conflict(
        "issuer_taken",
        "Another sign-in provider has this server already. Each server can have only one entry.",
    )
}

fn document_changed() -> Response {
    conflict(
        "provider_document_changed",
        "The server says something else than when it was checked. Check it again.",
    )
}

fn changed_meanwhile() -> Response {
    conflict(
        "provider_changed",
        "Somebody changed this server meanwhile. Load it again and repeat your change.",
    )
}

fn secret_required() -> Response {
    conflict(
        "client_secret_required",
        "Enter the client secret. The stored one belongs to another client ID or token address.",
    )
}

/// Reads what the server at `entered` says about itself. An operator can do this a few times in a
/// while, and only two of them at once.
async fn discover(
    auth: &AuthState,
    providers: &Providers,
    operator: Uuid,
    entered: &str,
) -> Result<Found, Response> {
    let limiter = auth.rate_limiter();
    let decision = limiter
        .check_email(&operator.to_string(), RateLimitAction::ProviderCheck)
        .await;
    if let Some(refused) = decision.refusal() {
        return Err(refused.into_response());
    }
    let Ok(_place) = providers.checks.try_acquire() else {
        let mut busy = answer_with(
            StatusCode::TOO_MANY_REQUESTS,
            "provider_check_busy",
            "Other servers are being checked. Try again in a moment.",
        );
        busy.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(BUSY_SECONDS));
        return Err(busy);
    };
    discovery::check(&providers.wire, &providers.issuer, entered)
        .await
        .map_err(|refused| {
            tracing::info!("A sign-in server can't be used: {refused}");
            refusal(refused)
        })
}

/// As [`discover`], and refuses other values than the operator confirmed.
async fn discover_again(
    auth: &AuthState,
    providers: &Providers,
    operator: Uuid,
    (address, digest): (&str, &str),
) -> Result<Found, Response> {
    let found = discover(auth, providers, operator, address).await?;
    match found.digest() {
        Ok(current) if current == digest => Ok(found),
        Ok(_) => Err(document_changed()),
        Err(error) => Err(storage("check", &error)),
    }
}

/// The operator, and what is needed to talk to servers. Refuses everything while added servers are
/// not ready.
async fn begin<'a>(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &'a AuthState,
) -> Result<(Principal, &'a Providers), Response> {
    if !Provider::added_ready() {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    let principal = admin::recent_operator(headers, pool).await?;
    let providers = auth
        .providers()
        .ok_or_else(|| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
    Ok((principal, providers))
}

/// Reads what a server says about itself, for an operator to confirm. Stores nothing.
#[utoipa::path(post, path = "/v1/admin/providers/check",
    request_body = ProviderCheck,
    responses((status = 200, description = "What would be stored, and its digest.", body = CheckedServer),
        (status = 400, description = "Malformed JSON or an address that no issuer can have."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 404, description = "The server to check again does not exist."),
        (status = 409, description = "The server was added already."),
        (status = 422, description = "Invalid request, or a server that can't be used. The code says why."),
        (status = 429, description = "Too many checks."),
        (status = 503, description = "Database unavailable.")),
    tag = "admin")]
pub(crate) async fn check_provider(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(wanted): Json<ProviderCheck>,
) -> Response {
    let result = async {
        let (principal, providers) = begin(&headers, &pool, &auth).await?;
        let all = Stored::all(&pool)
            .await
            .map_err(|error| storage("read", &error))?;
        let own = match &wanted.provider {
            Some(id) => Some(
                all.iter()
                    .find(|stored| stored.added.is_some() && stored.provider.id() == id)
                    .ok_or_else(|| StatusCode::NOT_FOUND.into_response())?,
            ),
            None => None,
        };
        let found = discover(&auth, providers, principal.user_id, &wanted.address).await?;
        match own {
            Some(own) if own.address.as_deref() != Some(&found.issuer) => {
                return Err(refusal(Refused::IssuerDiffers));
            }
            None if taken(&all, None, &found.issuer) => return Err(issuer_taken()),
            _ => {}
        }
        let digest = found.digest().map_err(|error| storage("check", &error))?;
        Ok(CheckedServer {
            server: Addresses::found(&found).facts(found.client_auth, found.names_issuer),
            subjects: found.subjects,
            digest,
        })
    };
    match result.await {
        Ok(checked) => ([(CACHE_CONTROL, "no-store")], Json(checked)).into_response(),
        Err(response) => response,
    }
}

/// Whether an entry other than `own` has this issuer, with or without a slash at the end: an added
/// server, or a built-in provider whose server operators entered, turned on or not. One person would
/// be two otherwise. Take turns before asking, and store in the same transaction.
pub(super) fn taken(all: &[Stored], own: Option<Provider>, issuer: &str) -> bool {
    all.iter().any(|stored| {
        let address = stored.address.as_deref();
        Some(stored.provider) != own
            && address.is_some_and(|address| discovery::same_but_slash(address, issuer))
    })
}

/// Whether a provider other than `own` has a name that people can mistake for this one.
fn name_taken(all: &[Stored], own: Provider, name: &str) -> bool {
    let wanted = custom::name_key(name);
    let built_in = Provider::all().any(|known| custom::name_key(known.name()) == wanted);
    built_in
        || all.iter().any(|stored| {
            stored.provider != own
                && stored
                    .added
                    .as_ref()
                    .is_some_and(|added| custom::name_key(&added.name) == wanted)
        })
}

fn checked_name(name: &str) -> Result<(), Response> {
    if custom::valid_name(name) {
        return Ok(());
    }
    Err(wrong(
        "invalid_provider_name",
        "Enter a name of up to 40 visible characters.",
    ))
}

fn checked_domains(entered: &[String]) -> Result<Vec<String>, Response> {
    custom::domains(entered).map_err(|refused| match refused {
        RefusedDomains::Invalid => wrong(
            "invalid_provider_domains",
            "Enter up to 50 domains such as example.com, without an @.",
        ),
        RefusedDomains::Public => rules::Refused::PublicDomain.into_response(),
    })
}

/// Without a domain the server confirms nobody's address, so nobody new can come in.
fn checked_entry(domains: &[String], entry: Option<EntrySettings>) -> Result<(), Response> {
    let modes: &[NewPeople] = if domains.is_empty() {
        &[NewPeople::Nobody]
    } else {
        &[NewPeople::Nobody, NewPeople::Listed, NewPeople::Anyone]
    };
    admin::invalid_entry(modes, entry).map_or(Ok(()), Err)
}

/// Makes operators who add, name or remove servers, or enter the server of a built-in provider, take
/// turns, so that names, issuers and their number can be compared.
pub(super) async fn take_turns(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('permesi:added-providers',0))")
        .execute(connection)
        .await
        .map(|_| ())
}

/// The locks for a change, held by an operator who still is one.
async fn guard(
    auth: &AuthState,
    pool: &PgPool,
    headers: &HeaderMap,
    operator: Uuid,
) -> Result<AuthorityGuard, Response> {
    let timeout = auth.config().opaque_exchange_timeout_ms();
    let mut guard = AuthorityGuard::acquire(pool, headers, operator, Policy::Full, timeout)
        .await
        .map_err(IntoResponse::into_response)?;
    let locked = async {
        let allowed = lock_operator(&mut guard, operator).await?;
        take_turns(guard.connection()).await?;
        Ok::<_, sqlx::Error>(allowed)
    };
    match locked.await {
        Ok(true) => Ok(guard),
        Ok(false) => Err(StatusCode::FORBIDDEN.into_response()),
        Err(error) => Err(storage("lock", &error)),
    }
}

/// Commits if the operator's sign-in is still recent after all the waiting.
async fn finish(mut guard: AuthorityGuard) -> Result<(), Response> {
    match guard.require_recent_auth(FACTOR_RECENT_AUTH_SECONDS).await {
        Ok(()) => {}
        Err(StatusCode::UNAUTHORIZED) => return Err(admin::reauthenticate()),
        Err(status) => return Err(status.into_response()),
    }
    guard
        .commit()
        .await
        .map_err(|error| storage("commit", &error))
}

/// What the history says about a change.
#[derive(Clone, Copy)]
enum Action {
    Add,
    Change,
    Remove,
}

impl Action {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Change => "change",
            Self::Remove => "remove",
        }
    }
}

/// Copies the row of an added server into the history, before a removal or after any other change.
async fn note(
    connection: &mut PgConnection,
    provider: Provider,
    operator: Uuid,
    (action, secret_replaced): (Action, bool),
) -> Result<(), sqlx::Error> {
    let Some(stored) = Stored::read(&mut *connection, provider).await? else {
        return Err(sqlx::Error::RowNotFound);
    };
    let (Some(added), Some(issuer)) = (&stored.added, &stored.address) else {
        return Err(sqlx::Error::RowNotFound);
    };
    let addresses = Addresses {
        issuer,
        authorization: &added.authorization_endpoint,
        token: &added.token_endpoint,
        jwks: &added.jwks_uri,
        userinfo: added.userinfo_endpoint.as_deref(),
    };
    sqlx::query(
        "INSERT INTO identity_provider_audit_log (provider,client_id,enabled,secret_replaced,actor_id,address,
             new_people,company_hours,name,domains,endpoint_hosts,action)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(provider.id())
    .bind(&stored.client_id)
    .bind(stored.enabled)
    .bind(secret_replaced)
    .bind(operator)
    .bind(issuer)
    .bind(stored.new_people.as_str())
    .bind(stored.company_hours)
    .bind(&added.name)
    .bind(&added.domains)
    .bind(addresses.purposes())
    .bind(action.as_str())
    .execute(connection)
    .await
    .map(|_| ())
}

/// Reads an added server again for the answer.
async fn shown(
    connection: &mut PgConnection,
    (auth, providers): (&AuthState, &Providers),
    provider: Provider,
) -> Result<ProviderSettings, Response> {
    let read = async {
        let stored = Stored::read(&mut *connection, provider).await?;
        let used = uses(connection, Some(provider))
            .await?
            .remove(provider.id());
        Ok::<_, sqlx::Error>((stored, used.unwrap_or_default()))
    };
    let (stored, used) = read.await.map_err(|error| storage("read", &error))?;
    let stored = stored.ok_or_else(|| StatusCode::NOT_FOUND.into_response())?;
    admin::added(providers, auth.config().registration(), &stored, used)
        .ok_or_else(|| storage("read", &"incomplete settings"))
}

/// Adds a server that an operator checked, with its first rules, or nothing at all.
#[utoipa::path(post, path = "/v1/admin/providers",
    request_body = NewProvider,
    responses((status = 201, description = "Stored.", body = ProviderSettings),
        (status = 400, description = "Malformed JSON, or a value that can't be used. The code says which."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 409, description = "The ID, name or server is taken, the server changed since the check, or there are too many."),
        (status = 422, description = "Invalid request, or a server that can't be used. The code says why."),
        (status = 429, description = "Too many checks."),
        (status = 503, description = "OpenBao or the database is unavailable.")),
    tag = "admin")]
pub(crate) async fn add_provider(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(new): Json<NewProvider>,
) -> Response {
    let added = async {
        let (principal, providers) = begin(&headers, &pool, &auth).await?;
        let operator = principal.user_id;
        let wanted = Checked::new(&new)?;
        let source = (new.address.as_str(), new.digest.as_str());
        let found = discover_again(&auth, providers, operator, source).await?;
        // Encrypted before any lock: OpenBao may be slow.
        let binding = Binding::Added {
            client_id: &new.client_id,
            issuer: &found.issuer,
            token_endpoint: &found.token_endpoint,
        };
        let secret = &new.client_secret;
        let sealed = settings::seal(&providers.globals, wanted.provider, binding, secret)
            .await
            .map_err(|error| storage("encrypt the secret of", &error))?;
        let mut guard = guard(&auth, &pool, &headers, operator).await?;
        store_new(guard.connection(), operator, &wanted, &found, sealed)
            .await
            .map_err(|error| storage("add", &error))??;
        let shown = shown(guard.connection(), (&auth, providers), wanted.provider).await?;
        finish(guard).await?;
        Ok::<_, Response>(shown)
    };
    match added.await {
        Ok(settings) => (
            StatusCode::CREATED,
            [(CACHE_CONTROL, "no-store")],
            Json(settings),
        )
            .into_response(),
        Err(response) => response,
    }
}

/// A new server whose values can be stored, whatever its document says.
struct Checked<'a> {
    new: &'a NewProvider,
    provider: Provider,
    domains: Vec<String>,
    rules: Vec<Wanted>,
}

impl<'a> Checked<'a> {
    fn new(new: &'a NewProvider) -> Result<Self, Response> {
        let provider = Provider::stored(&new.provider)
            .filter(|provider| provider.known().is_none())
            .ok_or_else(|| {
                wrong(
                    "invalid_provider_id",
                    "Enter 2 to 27 lowercase letters, digits or underscores behind oidc_.",
                )
            })?;
        checked_name(&new.name)?;
        admin::usable_credentials(&new.client_id, Some(&new.client_secret))?;
        let domains = checked_domains(&new.domains)?;
        checked_entry(&domains, new.entry)?;
        let answers = if domains.is_empty() {
            AnswersFor::Nobody
        } else {
            AnswersFor::Domains {
                domains: &domains,
                proof: Claim::Verified,
                userinfo: None,
            }
        };
        if new.initial_rules.len() > MAX_FIRST_RULES {
            return Err(rules::Refused::TooMany.into_response());
        }
        let rules = new
            .initial_rules
            .iter()
            .map(|text| Wanted::of(provider, &answers, text))
            .collect::<Result<_, _>>()
            .map_err(IntoResponse::into_response)?;
        Ok(Self {
            new,
            provider,
            domains,
            rules,
        })
    }
}

async fn store_new(
    connection: &mut PgConnection,
    operator: Uuid,
    wanted: &Checked<'_>,
    found: &Found,
    sealed: String,
) -> Result<Result<(), Response>, sqlx::Error> {
    let all = Stored::all(&mut *connection).await?;
    if all.iter().any(|stored| stored.provider == wanted.provider) {
        return Ok(Err(conflict(
            "provider_id_taken",
            "There is a server with this ID.",
        )));
    }
    if taken(&all, None, &found.issuer) {
        return Ok(Err(issuer_taken()));
    }
    if name_taken(&all, wanted.provider, &wanted.new.name) {
        return Ok(Err(name_in_use()));
    }
    if all.iter().filter(|stored| stored.added.is_some()).count() >= MAX_SERVERS {
        return Ok(Err(conflict(
            "too_many_providers",
            "There are 16 added servers. Remove one that nobody uses.",
        )));
    }
    let entry = wanted.new.entry.unwrap_or(EntrySettings {
        new_people: NewPeople::Nobody,
        company_hours: DEFAULT_COMPANY_HOURS,
    });
    sqlx::query(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address,new_people,company_hours,
             name,domains,authorization_endpoint,token_endpoint,jwks_uri,userinfo_endpoint,client_auth,names_issuer,
             pairwise,discovered_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,clock_timestamp())",
    )
    .bind(wanted.provider.id())
    .bind(&wanted.new.client_id)
    .bind(sealed)
    .bind(wanted.new.enabled)
    .bind(&found.issuer)
    .bind(entry.new_people.as_str())
    .bind(entry.company_hours)
    .bind(&wanted.new.name)
    .bind(&wanted.domains)
    .bind(&found.authorization_endpoint)
    .bind(&found.token_endpoint)
    .bind(&found.jwks_uri)
    .bind(&found.userinfo_endpoint)
    .bind(found.client_auth.as_str())
    .bind(found.names_issuer)
    .bind(found.subjects == Subjects::Pairwise)
    .execute(&mut *connection)
    .await?;
    for rule in &wanted.rules {
        if let Err(refused) = rules::add(&mut *connection, None, operator, rule).await? {
            return Ok(Err(refused.into_response()));
        }
    }
    note(connection, wanted.provider, operator, (Action::Add, true)).await?;
    Ok(Ok(()))
}

fn name_in_use() -> Response {
    conflict(
        "provider_name_taken",
        "Another provider has this name, or one that people can mistake for it.",
    )
}

/// Changes an added server. [`admin::put_provider_settings`] calls it after authorizing the operator.
pub(super) async fn change(
    (headers, pool, auth, providers): (&HeaderMap, &PgPool, &AuthState, &Providers),
    operator: Uuid,
    provider: Provider,
    change: &ProviderChange,
) -> Result<ProviderSettings, Response> {
    let missing = || StatusCode::NOT_FOUND.into_response();
    let stored = Stored::read(pool, provider)
        .await
        .map_err(|error| storage("read", &error))?
        .ok_or_else(missing)?;
    let (Some(added), Some(issuer)) = (&stored.added, &stored.address) else {
        return Err(missing());
    };
    match &change.revision {
        Some(seen) if *seen == version(&stored) => {}
        Some(_) => return Err(changed_meanwhile()),
        None => {
            return Err(wrong(
                "provider_revision_required",
                "Send the revision of the settings that you change.",
            ));
        }
    }
    admin::usable_credentials(&change.client_id, change.client_secret.as_ref())?;
    if change.address.as_ref().is_some_and(|other| other != issuer) {
        return Err(wrong(
            "provider_address_fixed",
            "The address of an added server can't change. Remove the server and add it again.",
        ));
    }
    // What is stored stays usable when a later version refuses it: the server can still be turned off.
    let name = change.name.as_deref().unwrap_or(&added.name);
    if name != added.name {
        checked_name(name)?;
    }
    let domains = match &change.domains {
        Some(entered) if entered != &added.domains => checked_domains(entered)?,
        _ => added.domains.clone(),
    };
    checked_entry(&domains, change.entry)?;
    let found = match &change.digest {
        Some(digest) => {
            let found = discover_again(auth, providers, operator, (issuer, digest)).await?;
            if &found.issuer != issuer {
                return Err(refusal(Refused::IssuerDiffers));
            }
            found
        }
        None => Found {
            issuer: issuer.clone(),
            authorization_endpoint: added.authorization_endpoint.clone(),
            token_endpoint: added.token_endpoint.clone(),
            jwks_uri: added.jwks_uri.clone(),
            userinfo_endpoint: added.userinfo_endpoint.clone(),
            client_auth: added.client_auth,
            names_issuer: added.names_issuer,
            subjects: if added.pairwise {
                Subjects::Pairwise
            } else {
                Subjects::Public
            },
        },
    };
    let sealed = match &change.client_secret {
        Some(secret) => {
            let binding = Binding::Added {
                client_id: &change.client_id,
                issuer,
                token_endpoint: &found.token_endpoint,
            };
            let sealed = settings::seal(&providers.globals, provider, binding, secret).await;
            Some(sealed.map_err(|error| storage("encrypt the secret of", &error))?)
        }
        None if change.client_id != stored.client_id
            || found.token_endpoint != added.token_endpoint =>
        {
            return Err(secret_required());
        }
        None => None,
    };
    let mut guard = guard(auth, pool, headers, operator).await?;
    let next = Next {
        change,
        name,
        domains: &domains,
        found: &found,
        sealed,
    };
    let entry_changed = store_change(guard.connection(), operator, &stored, next)
        .await
        .map_err(|error| storage("change", &error))??;
    let shown = shown(guard.connection(), (auth, providers), provider).await?;
    finish(guard).await?;
    if entry_changed {
        rules::end_lost_entry(pool).await;
    }
    Ok(shown)
}

/// The complete new state of an added server.
struct Next<'a> {
    change: &'a ProviderChange,
    name: &'a str,
    domains: &'a [String],
    found: &'a Found,
    sealed: Option<String>,
}

/// Writes the change if the server is still the one that `before` describes. Returns whether who may
/// come in, or for how long, changed.
async fn store_change(
    connection: &mut PgConnection,
    operator: Uuid,
    before: &Stored,
    next: Next<'_>,
) -> Result<Result<bool, Response>, sqlx::Error> {
    let provider = before.provider;
    let (change, found) = (next.change, next.found);
    // A connection that is being stored holds the row, and the count below has to see it.
    sqlx::query("SELECT FROM identity_providers WHERE provider=$1 FOR UPDATE")
        .bind(provider.id())
        .execute(&mut *connection)
        .await?;
    let all = Stored::all(&mut *connection).await?;
    let Some(current) = all.iter().find(|stored| stored.provider == provider) else {
        return Ok(Err(StatusCode::NOT_FOUND.into_response()));
    };
    // Everything above was decided for these settings, also where the secret goes.
    if version(current) != version(before) {
        return Ok(Err(changed_meanwhile()));
    }
    let renamed = before
        .added
        .as_ref()
        .is_none_or(|added| added.name != next.name);
    if renamed && name_taken(&all, provider, next.name) {
        return Ok(Err(name_in_use()));
    }
    let pairwise = found.subjects == Subjects::Pairwise;
    let was_pairwise = before.added.as_ref().is_some_and(|added| added.pairwise);
    if change.client_id != before.client_id && (pairwise || was_pairwise) {
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM user_identities WHERE provider=$1)
                 OR EXISTS(SELECT FROM user_origins WHERE provider=$1)",
        )
        .bind(provider.id())
        .fetch_one(&mut *connection)
        .await?;
        if known {
            return Ok(Err(conflict(
                "provider_client_in_use",
                "People use this server, and another client ID would give everybody another identifier there.",
            )));
        }
    }
    let entry = change.entry.unwrap_or(EntrySettings {
        new_people: current.new_people,
        company_hours: current.company_hours,
    });
    let new_people = if next.domains.is_empty() {
        NewPeople::Nobody
    } else {
        entry.new_people
    };
    let domains_changed = before
        .added
        .as_ref()
        .is_none_or(|added| added.domains != next.domains);
    let entry_changed = domains_changed
        || (new_people, entry.company_hours) != (current.new_people, current.company_hours);
    let secret_replaced = next.sealed.is_some();
    // Saving the same settings again doesn't end the sign-ins that are under way.
    sqlx::query(
        "UPDATE identity_providers SET client_id=$2,client_secret=COALESCE($3,client_secret),enabled=$4,
             new_people=$5,company_hours=$6,name=$7,domains=$8,authorization_endpoint=$9,token_endpoint=$10,
             jwks_uri=$11,userinfo_endpoint=$12,client_auth=$13,names_issuer=$14,pairwise=$15,
             discovered_at=CASE WHEN $16 THEN clock_timestamp() ELSE discovered_at END,updated_at=clock_timestamp(),
             revision=CASE WHEN $3 IS NULL AND (client_id,enabled,name,domains,authorization_endpoint,
                 token_endpoint,jwks_uri,userinfo_endpoint,client_auth,names_issuer,pairwise)
                 IS NOT DISTINCT FROM ($2,$4,$7,$8,$9,$10,$11,$12,$13,$14,$15) THEN revision ELSE uuidv4() END
         WHERE provider=$1",
    )
    .bind(provider.id())
    .bind(&change.client_id)
    .bind(next.sealed)
    .bind(change.enabled)
    .bind(new_people.as_str())
    .bind(entry.company_hours)
    .bind(next.name)
    .bind(next.domains)
    .bind(&found.authorization_endpoint)
    .bind(&found.token_endpoint)
    .bind(&found.jwks_uri)
    .bind(&found.userinfo_endpoint)
    .bind(found.client_auth.as_str())
    .bind(found.names_issuer)
    .bind(pairwise)
    .bind(change.digest.is_some())
    .execute(&mut *connection)
    .await?;
    if domains_changed {
        // They would let nobody in any more, and look as if they did.
        rules::remove_outside(&mut *connection, provider, operator, next.domains).await?;
    }
    note(
        connection,
        provider,
        operator,
        (Action::Change, secret_replaced),
    )
    .await?;
    Ok(Ok(entry_changed))
}

/// Removes an added server that is off and that nobody depends on. The history keeps it.
#[utoipa::path(delete, path = "/v1/admin/providers/{provider}",
    params(("provider" = String, Path, description = "The added server.")),
    responses((status = 204, description = "Removed."),
        (status = 400, description = "Unknown or built-in provider."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 404, description = "No such server."),
        (status = 409, description = "It is on, or people or rules depend on it."),
        (status = 503, description = "Database unavailable.")),
    tag = "admin")]
pub(crate) async fn delete_provider(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let removed = async {
        let (principal, _) = begin(&headers, &pool, &auth).await?;
        if provider.known().is_some() {
            return Err(wrong(
                "built_in_provider",
                "A built-in provider can't be removed. Turn it off instead.",
            ));
        }
        let mut guard = guard(&auth, &pool, &headers, principal.user_id).await?;
        remove(guard.connection(), principal.user_id, provider)
            .await
            .unwrap_or_else(|error| {
                let known = error
                    .as_database_error()
                    .and_then(sqlx::error::DatabaseError::code);
                // The database refuses what the look before didn't see.
                Err(if known.is_some_and(|code| code.starts_with("23")) {
                    in_use(None)
                } else {
                    storage("remove", &error)
                })
            })?;
        finish(guard).await
    };
    match removed.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(response) => response,
    }
}

fn in_use(used: Option<&Use>) -> Response {
    let text = match used {
        Some(used) => format!(
            "Still in use: {} connected people, {} accounts that came from it, {} rules here and {} in applications.",
            used.connected, used.accounts, used.rules, used.application_rules
        ),
        None => "People or rules depend on this server.".to_owned(),
    };
    conflict("provider_in_use", &text)
}

async fn remove(
    connection: &mut PgConnection,
    operator: Uuid,
    provider: Provider,
) -> Result<Result<(), Response>, sqlx::Error> {
    // Whoever connects it or adds a rule holds the row, so the counts below are complete.
    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM identity_providers WHERE provider=$1 FOR UPDATE")
            .bind(provider.id())
            .fetch_optional(&mut *connection)
            .await?;
    match enabled {
        None => return Ok(Err(StatusCode::NOT_FOUND.into_response())),
        Some(true) => {
            return Ok(Err(conflict(
                "provider_enabled",
                "Turn this server off first.",
            )));
        }
        Some(false) => {}
    }
    let used = uses(&mut *connection, Some(provider)).await?;
    let used = used.get(provider.id());
    if used.is_some_and(|used| {
        used.connected + used.accounts + used.rules + used.application_rules > 0
    }) {
        return Ok(Err(in_use(used)));
    }
    note(
        &mut *connection,
        provider,
        operator,
        (Action::Remove, false),
    )
    .await?;
    sqlx::query("DELETE FROM identity_providers WHERE provider=$1")
        .bind(provider.id())
        .execute(connection)
        .await?;
    Ok(Ok(()))
}
