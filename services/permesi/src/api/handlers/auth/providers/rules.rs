//! Addresses and domains that may come in with a provider, for the whole instance or one application.
//!
//! The functions here change rows on the caller's transaction and authorize nothing: the caller has
//! checked an enabled operator with a recent password or passkey there. The routes below do so for
//! the rules of the instance, [`crate::oauth::application::rules`] for those of an application.
//!
//! Security boundary: a rule names an address or a company, never an account. It is matched against
//! what a host confirms at sign-in (see [`super::entry`]). Both routes reject providers that
//! only verified an address. A rule for an address without
//! an account says nothing about whether there is one, except to an operator.

use super::{
    super::{
        AuthState,
        authority_guard::{AuthorityGuard, FACTOR_RECENT_AUTH_SECONDS, Policy},
        operations,
        principal::{Permission, require_auth},
        registration::parse_domain,
        utils::{normalize_email, valid_email},
    },
    Provider,
    admin::{lock_operator, reauthenticate, storage},
    catalog::AnswersFor,
    lost,
    settings::Stored,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use service_utils::api_error::ApiError;
use sqlx::{FromRow, PgConnection, PgExecutor, PgPool, Row as _, postgres::PgRow};
use std::{sync::Arc, time::Duration};
use utoipa::ToSchema;
use uuid::Uuid;

/// Enough for single guests; a whole company is one domain.
const MAX_RULES: i64 = 1000;
/// Matches the database constraint.
const MAX_VALUE_BYTES: usize = 255;

/// What a rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    /// One person: the first who signs in with this address.
    Address,
    /// Everybody whose account the company with this domain manages.
    Domain,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Address => "address",
            Self::Domain => "domain",
        }
    }
}

/// A rule as operators see it.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct EntryRule {
    #[schema(value_type = String)]
    pub(crate) id: Uuid,
    /// The provider that has to confirm it.
    pub(crate) provider: String,
    pub(crate) kind: Kind,
    /// The address, or the domain without an `@`.
    pub(crate) value: String,
    /// Whether somebody signed in with this address. The rule belongs to them from then on.
    pub(crate) used: bool,
    #[serde(serialize_with = "timestamp")]
    #[schema(value_type = String, format = DateTime)]
    pub(crate) created_at: jiff_sqlx::Timestamp,
}

impl FromRow<'_, PgRow> for EntryRule {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            provider: row.try_get("provider")?,
            kind: match row.try_get("kind")? {
                "address" => Kind::Address,
                "domain" => Kind::Domain,
                _ => return Err(sqlx::Error::Decode("unknown kind of rule".into())),
            },
            value: row.try_get("value")?,
            used: row.try_get("used")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

pub(super) fn timestamp<S: serde::Serializer>(
    at: &jiff_sqlx::Timestamp,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&at.to_jiff())
}

/// Why a rule was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// This provider cannot authorize an address or company list.
    Provider,
    /// The added server doesn't answer for this domain.
    Domain,
    /// Not an address or a domain.
    Value,
    /// Everybody can get an address of this domain.
    PublicDomain,
    /// Operators have not entered the provider yet.
    NotSetUp,
    /// There is an account with this address, which the rule would never apply to.
    HasAccount,
    TooMany,
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        let (status, code, text) = match self {
            Self::Provider => (
                StatusCode::BAD_REQUEST,
                "provider_confirms_no_addresses",
                "This provider does not support lists of addresses or companies.",
            ),
            Self::Domain => (
                StatusCode::BAD_REQUEST,
                "domain_not_confirmed",
                "This server is not set up to confirm addresses of this domain. Add the domain to it first.",
            ),
            Self::Value => (
                StatusCode::BAD_REQUEST,
                "invalid_entry_rule",
                "Enter an address such as alice@example.com, or a domain such as @example.com.",
            ),
            Self::PublicDomain => (
                StatusCode::BAD_REQUEST,
                "public_domain",
                "Everybody can get an address of this domain. Enter single addresses, or let in anyone.",
            ),
            Self::NotSetUp => (
                StatusCode::CONFLICT,
                "provider_not_set_up",
                "Set up this provider first.",
            ),
            Self::HasAccount => (
                StatusCode::CONFLICT,
                "account_exists",
                "There is an account with this address. Allow the person instead.",
            ),
            Self::TooMany => (
                StatusCode::CONFLICT,
                "too_many_entry_rules",
                "There are too many entries. Remove some, or enter a domain.",
            ),
        };
        ApiError::new(status, code, text).into_response()
    }
}

/// A checked address or domain.
pub(crate) struct Wanted {
    provider: Provider,
    kind: Kind,
    value: String,
}

impl Wanted {
    /// Reads a rule of an instance or an application, with what the provider answers for now. Only a
    /// built-in host or an added server can authorize one. Whether a built-in provider is set up is
    /// checked when the rule is stored.
    pub(crate) async fn read(
        executor: impl PgExecutor<'_>,
        provider: Provider,
        text: &str,
    ) -> Result<Result<Self, Refused>, sqlx::Error> {
        if let Some(known) = provider.known() {
            return Ok(Self::of(provider, &known.answers_for, text));
        }
        let Some(stored) = Stored::read(executor, provider).await? else {
            return Ok(Err(Refused::NotSetUp));
        };
        Ok(stored
            .description()
            .map_or(Err(Refused::Provider), |description| {
                Self::of(provider, &description.answers_for, text)
            }))
    }

    /// Reads `alice@example.com` or `@example.com`. A domain can be written without the `@`. A rule for
    /// an added server has to be inside of the domains that operators entered for it.
    pub(super) fn of(
        provider: Provider,
        answers: &AnswersFor<'_>,
        text: &str,
    ) -> Result<Self, Refused> {
        if !matches!(
            answers,
            AnswersFor::Hosted { .. } | AnswersFor::Domains { .. }
        ) {
            return Err(Refused::Provider);
        }
        let text = normalize_email(text);
        let (kind, value) = match text.rsplit_once('@') {
            Some((name, _)) if !name.is_empty() => {
                if text.len() > MAX_VALUE_BYTES || !valid_email(&text) {
                    return Err(Refused::Value);
                }
                let address: lettre::Address = text.parse().map_err(|_| Refused::Value)?;
                parse_domain(address.domain()).map_err(|_| Refused::Value)?;
                (Kind::Address, text)
            }
            split => {
                let domain = split.map_or(text.as_str(), |(_, domain)| domain);
                let domain = parse_domain(domain).map_err(|_| Refused::Value)?;
                if matches!(answers, AnswersFor::Hosted { own } if own.contains(&domain.as_str())) {
                    return Err(Refused::PublicDomain);
                }
                (Kind::Domain, domain)
            }
        };
        let wanted = Self {
            provider,
            kind,
            value,
        };
        if wanted.fits(answers) {
            Ok(wanted)
        } else {
            Err(Refused::Domain)
        }
    }

    /// Whether the provider answers for the domain of this rule.
    fn fits(&self, answers: &AnswersFor<'_>) -> bool {
        let domain = self.value.rsplit('@').next().unwrap_or_default();
        match answers {
            AnswersFor::Hosted { .. } => true,
            AnswersFor::Domains { domains, .. } => domains.iter().any(|own| own == domain),
            _ => false,
        }
    }
}

/// The rules of one application, or with `None` those of the instance for `provider`.
pub(crate) async fn list(
    executor: impl PgExecutor<'_>,
    application: Option<Uuid>,
    provider: Option<Provider>,
) -> Result<Vec<EntryRule>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id,provider,kind,value,subject IS NOT NULL AS used,created_at FROM entry_rules
         WHERE application_id IS NOT DISTINCT FROM $1 AND ($2::text IS NULL OR provider=$2)
         ORDER BY created_at DESC,id DESC",
    )
    .bind(application)
    .bind(provider.as_ref().map(Provider::id))
    .fetch_all(executor)
    .await
}

/// Locks the settings of the provider. A sign-in that creates an account holds them too, so it
/// either sees the change or is seen by it.
async fn lock_provider(connection: &mut PgConnection, provider: &str) -> Result<bool, sqlx::Error> {
    sqlx::query("SELECT FROM identity_providers WHERE provider=$1 FOR NO KEY UPDATE")
        .bind(provider)
        .execute(connection)
        .await
        .map(|found| found.rows_affected() == 1)
}

/// Stores a rule. One that exists already is returned as it is.
pub(crate) async fn add(
    connection: &mut PgConnection,
    application: Option<Uuid>,
    actor: Uuid,
    wanted: &Wanted,
) -> Result<Result<EntryRule, Refused>, sqlx::Error> {
    let provider = wanted.provider.id();
    if !lock_provider(connection, provider).await? {
        return Ok(Err(Refused::NotSetUp));
    }
    if wanted.provider.known().is_none() {
        // Read under the lock: somebody may have removed the domain meanwhile.
        let stored = Stored::read(&mut *connection, wanted.provider).await?;
        let fits = stored
            .as_ref()
            .and_then(Stored::description)
            .is_some_and(|description| wanted.fits(&description.answers_for));
        if !fits {
            return Ok(Err(Refused::Domain));
        }
    }
    // Rules are for people without an account. Only somebody who came in with this provider can need
    // one later, to stay when the setting for everybody ends.
    let has_account: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM users u WHERE u.email=$1 AND u.status<>'pending_verification'
             AND ($3 OR NOT EXISTS(SELECT FROM user_origins WHERE user_id=u.id AND provider=$2)))",
    )
    .bind(&wanted.value)
    .bind(provider)
    .bind(application.is_some())
    .fetch_one(&mut *connection)
    .await?;
    if wanted.kind == Kind::Address && has_account {
        return Ok(Err(Refused::HasAccount));
    }
    let (existing, count): (Option<Uuid>, i64) = sqlx::query_as(
        "SELECT (array_agg(id) FILTER (WHERE kind=$3 AND value=$4))[1],count(*) FROM entry_rules
         WHERE provider=$1 AND application_id IS NOT DISTINCT FROM $2",
    )
    .bind(provider)
    .bind(application)
    .bind(wanted.kind.as_str())
    .bind(&wanted.value)
    .fetch_one(&mut *connection)
    .await?;
    let id = match existing {
        Some(id) => id,
        None if count >= MAX_RULES => return Ok(Err(Refused::TooMany)),
        None => {
            sqlx::query_scalar(
                "WITH added AS (INSERT INTO entry_rules (provider,application_id,kind,value)
                     VALUES ($1,$2,$3,$4) RETURNING id,provider,application_id,kind,value)
                 , noted AS (INSERT INTO entry_rule_audit_log
                     (provider,application_id,kind,value,action,actor_id)
                     SELECT provider,application_id,kind,value,'add',$5 FROM added)
                 SELECT id FROM added",
            )
            .bind(provider)
            .bind(application)
            .bind(wanted.kind.as_str())
            .bind(&wanted.value)
            .bind(actor)
            .fetch_one(&mut *connection)
            .await?
        }
    };
    sqlx::query_as(
        "SELECT id,provider,kind,value,subject IS NOT NULL AS used,created_at FROM entry_rules
         WHERE id=$1",
    )
    .bind(id)
    .fetch_one(connection)
    .await
    .map(Ok)
}

/// Removes a rule of exactly this application, or of the instance. The caller then ends what
/// people lose with it. Returns whether there was one.
pub(crate) async fn remove(
    connection: &mut PgConnection,
    application: Option<Uuid>,
    actor: Uuid,
    rule: Uuid,
) -> Result<bool, sqlx::Error> {
    let provider: Option<String> = sqlx::query_scalar(
        "SELECT provider FROM entry_rules WHERE id=$1 AND application_id IS NOT DISTINCT FROM $2",
    )
    .bind(rule)
    .bind(application)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(provider) = provider else {
        return Ok(false);
    };
    lock_provider(connection, &provider).await?;
    sqlx::query(
        "WITH removed AS (DELETE FROM entry_rules WHERE id=$1 RETURNING *)
         INSERT INTO entry_rule_audit_log (provider,application_id,kind,value,action,actor_id)
         SELECT provider,application_id,kind,value,'remove',$2 FROM removed",
    )
    .bind(rule)
    .bind(actor)
    .execute(connection)
    .await
    .map(|removed| removed.rows_affected() == 1)
}

/// Removes every rule for a domain that an added server doesn't answer for any more, also those of
/// applications. The caller holds the settings of the provider, and then ends what people lose.
pub(super) async fn remove_outside(
    connection: &mut PgConnection,
    provider: Provider,
    actor: Uuid,
    domains: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH removed AS (DELETE FROM entry_rules
             WHERE provider=$1 AND split_part(value,'@',-1)<>ALL($2) RETURNING *)
         INSERT INTO entry_rule_audit_log (provider,application_id,kind,value,action,actor_id)
         SELECT provider,application_id,kind,value,'remove',$3 FROM removed",
    )
    .bind(provider.id())
    .bind(domains)
    .bind(actor)
    .execute(connection)
    .await
    .map(|_| ())
}

/// For one portion of the accounts.
const CLEANUP_DEADLINE_MS: i64 = 10_000;
/// How often the same portion may fail before the nightly cleanup has to do the rest.
const CLEANUP_TRIES: u32 = 3;
/// Shorter than the deadline of any request, so that its answer still says the change was stored.
const CLEANUP_WAIT: Duration = Duration::from_secs(1);

/// Ends the sessions and the application access of everybody whom nothing lets in any more, in
/// portions that each commit. See [`lost`].
///
/// Call it after committing the change that took it away, holding no lock. It locks accounts, and
/// every sign-in locks its account first and the settings or application after it, so doing both in
/// one transaction could make the two wait for each other.
///
/// Access is over before this runs: every session and every application asks the rules again. This
/// removes what is left, tells applications, and records it. The caller waits for it only briefly, and
/// it goes on without them: a change that is stored must not look like a failure. A portion that fails is
/// tried again, and what earlier ones ended stays ended. If one fails three times in a row, or the service
/// stops in the middle, the nightly cleanup of the database does the rest.
pub(crate) async fn end_lost_entry(pool: &PgPool) {
    let pool = pool.clone();
    let ending = tokio::spawn(async move {
        let people = sign_out_lost(&pool).await;
        if people > 0 {
            tracing::info!(people, "Signed out people whom no rule lets in any more");
        }
    });
    if tokio::time::timeout(CLEANUP_WAIT, ending).await.is_err() {
        tracing::info!("Signing out people whom no rule lets in any more goes on");
    }
}

/// Goes through all accounts once and returns how many people it signed out.
pub(in crate::api::handlers::auth) async fn sign_out_lost(pool: &PgPool) -> u64 {
    let (mut after, mut people, mut failures) = (Uuid::nil(), 0, 0);
    while failures < CLEANUP_TRIES {
        match sign_out_next(pool, after).await {
            Ok(None) => return people,
            Ok(Some(portion)) => {
                after = portion.last;
                people += portion.people;
                failures = 0;
            }
            Err(error) => {
                failures += 1;
                tracing::warn!("Could not end what people lost: {error}");
            }
        }
    }
    tracing::error!("Sessions that no rule allows any more stay stored until the nightly cleanup");
    people
}

async fn sign_out_next(pool: &PgPool, after: Uuid) -> anyhow::Result<Option<lost::Portion>> {
    let mut tx = operations::begin(pool, CLEANUP_DEADLINE_MS).await?;
    let portion = lost::end_next(&mut tx, after).await?;
    tx.commit().await?;
    Ok(portion)
}

/// The wanted address or domain.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewEntryRule {
    /// `alice@example.com`, or `@example.com` for everybody of the company.
    #[schema(max_length = 255)]
    pub(crate) value: String,
}

#[derive(Deserialize)]
pub(crate) struct RulePath {
    provider: Provider,
    rule_id: Uuid,
}

/// Lists who may come in with this provider while its setting is "only these".
#[utoipa::path(get, path = "/v1/admin/providers/{provider}/rules",
    params(("provider" = String, Path, description = "The provider.")),
    responses((status = 200, description = "Every rule of the instance, newest first.", body = [EntryRule]),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 503, description = "Database unavailable.")),
    tag = "admin")]
pub(crate) async fn list_provider_rules(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
) -> Response {
    match require_auth(&headers, &pool).await {
        Ok(principal) if principal.allows(Permission::ManageProviders) => {}
        Ok(_) => return StatusCode::FORBIDDEN.into_response(),
        Err(status) => return status.into_response(),
    }
    match list(&pool, None, Some(provider)).await {
        Ok(rules) => ([(CACHE_CONTROL, "no-store")], Json(rules)).into_response(),
        Err(error) => storage("read the rules of", &error),
    }
}

/// Lets an address or a company in with this provider.
#[utoipa::path(post, path = "/v1/admin/providers/{provider}/rules",
    params(("provider" = String, Path, description = "The provider.")),
    request_body = NewEntryRule,
    responses((status = 200, description = "The stored rule, also if it existed.", body = EntryRule),
        (status = 400, description = "Malformed JSON, not an address or domain, a domain where everybody can get an address or that this server does not confirm, or a provider that does not support lists."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 404, description = "No such added server."),
        (status = 409, description = "The provider is not set up, the address has an account, or there are too many rules."),
        (status = 422, description = "Invalid request."),
        (status = 503, description = "Database unavailable.")),
    tag = "admin")]
pub(crate) async fn add_provider_rule(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(rule): Json<NewEntryRule>,
) -> Response {
    let (actor, mut guard) = match begin(&headers, &pool, &auth).await {
        Ok(begun) => begun,
        Err(response) => return response,
    };
    let wanted = match Wanted::read(guard.connection(), provider, &rule.value).await {
        Ok(Ok(wanted)) => wanted,
        // Of an added server this means that there is none. A built-in one is looked up below.
        Ok(Err(Refused::NotSetUp)) => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(refused)) => return refused.into_response(),
        Err(error) => return storage("read", &error),
    };
    let rule = match add(guard.connection(), None, actor, &wanted).await {
        Ok(Ok(rule)) => rule,
        Ok(Err(refused)) => return refused.into_response(),
        Err(error) => return storage("add a rule for", &error),
    };
    match finish(guard).await {
        Ok(()) => ([(CACHE_CONTROL, "no-store")], Json(rule)).into_response(),
        Err(response) => response,
    }
}

/// Removes a rule. Whoever has no other way in is signed out at once.
#[utoipa::path(delete, path = "/v1/admin/providers/{provider}/rules/{rule_id}",
    params(("provider" = String, Path, description = "The provider."),
        ("rule_id" = String, Path, description = "UUID")),
    responses((status = 204, description = "Removed."),
        (status = 400, description = "Invalid ID."),
        (status = 401, description = "No session, or no recent password or passkey."),
        (status = 403, description = "Not an enabled platform operator."),
        (status = 404, description = "No such rule."),
        (status = 503, description = "Database unavailable.")),
    tag = "admin")]
pub(crate) async fn delete_provider_rule(
    Path(path): Path<RulePath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let (actor, mut guard) = match begin(&headers, &pool, &auth).await {
        Ok(begun) => begun,
        Err(response) => return response,
    };
    let removed = async {
        let connection = guard.connection();
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM entry_rules WHERE id=$1 AND provider=$2)",
        )
        .bind(path.rule_id)
        .bind(path.provider.id())
        .fetch_one(&mut *connection)
        .await?;
        Ok::<_, sqlx::Error>(known && remove(connection, None, actor, path.rule_id).await?)
    };
    match removed.await {
        Ok(true) => {}
        Ok(false) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return storage("remove a rule for", &error),
    }
    match finish(guard).await {
        Ok(()) => {
            end_lost_entry(&pool).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(response) => response,
    }
}

/// Authorizes an enabled operator with a recent password or passkey and leaves both locked.
async fn begin(
    headers: &HeaderMap,
    pool: &PgPool,
    auth: &AuthState,
) -> Result<(Uuid, AuthorityGuard), Response> {
    let principal = require_auth(headers, pool)
        .await
        .map_err(IntoResponse::into_response)?;
    if !principal.allows(Permission::ManageProviders) {
        return Err(StatusCode::FORBIDDEN.into_response());
    }
    if !principal.recent_auth_ok(FACTOR_RECENT_AUTH_SECONDS) {
        return Err(reauthenticate());
    }
    let actor = principal.user_id;
    let timeout = auth.config().opaque_exchange_timeout_ms();
    let mut guard = AuthorityGuard::acquire(pool, headers, actor, Policy::Full, timeout)
        .await
        .map_err(IntoResponse::into_response)?;
    match lock_operator(&mut guard, actor).await {
        Ok(true) => Ok((actor, guard)),
        Ok(false) => Err(StatusCode::FORBIDDEN.into_response()),
        Err(error) => Err(storage("change the rules of", &error)),
    }
}

/// Commits unless the session ended or grew too old while the change waited for locks.
async fn finish(mut guard: AuthorityGuard) -> Result<(), Response> {
    match guard.require_recent_auth(FACTOR_RECENT_AUTH_SECONDS).await {
        Ok(()) => {}
        Err(StatusCode::UNAUTHORIZED) => return Err(reauthenticate()),
        Err(status) => return Err(status.into_response()),
    }
    guard
        .commit()
        .await
        .map_err(|error| storage("commit a rule for", &error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wanted(provider: Provider, text: &str) -> Result<Wanted, Refused> {
        let known = provider.known().ok_or(Refused::Provider)?;
        Wanted::of(provider, &known.answers_for, text)
    }

    #[test]
    fn rule_is_one_address_or_one_company() {
        let google = Provider::find("google").map(|google| {
            move |text: &str| wanted(google, text).map(|wanted| (wanted.kind, wanted.value))
        });
        let Some(parse) = google else {
            unreachable!("Google is in the catalog");
        };
        for (text, kind, value) in [
            (" Alice@Gmail.com ", Kind::Address, "alice@gmail.com"),
            (
                "alice+x@company.example",
                Kind::Address,
                "alice+x@company.example",
            ),
            ("@Company.example", Kind::Domain, "company.example"),
            ("company.example", Kind::Domain, "company.example"),
        ] {
            assert_eq!(parse(text), Ok((kind, value.to_owned())), "{text}");
        }
        for text in [
            "",
            "@",
            "alice",
            "alice@",
            "a@b@company.example",
            "@a@company.example",
            "*.company.example",
            "company",
            "@company..example",
            "alice@company",
            "a b@company.example",
        ] {
            assert_eq!(parse(text), Err(Refused::Value), "{text}");
        }
        assert_eq!(parse("@gmail.com"), Err(Refused::PublicDomain));
        for provider in Provider::all().filter(|provider| provider.id() != "google") {
            let refused = wanted(provider, "alice@example.com").err();
            assert_eq!(refused, Some(Refused::Provider), "{provider:?}");
        }
    }
}
