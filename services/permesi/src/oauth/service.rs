//! Transactional OAuth registration storage behind an authenticated application context.
//!
//! HTTP adapters resolve the application and an enabled platform operator.
//! This layer accepts only that context, typed configuration, and path-bound client IDs;
//! no body can select another application. Composite foreign keys prevent cross-application
//! scope assignments. Client row locks serialize configuration/lifecycle changes;
//! requested registry rows are locked before changing consent or scope edges to avoid
//! lock-order cycles with scope deletion. Allow-list replacements revoke saved consent.

use sqlx::{PgPool, Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

use super::{
    ValidationError,
    client::{AuthMethod, Client, ClientConfiguration},
    redirect_uri::RedirectUri,
    scope::{ApplicationScope, OAuthScope, PROTOCOL_SCOPES, ScopeRecord},
};
use crate::api::handlers::auth::{activity, authority_guard::FACTOR_RECENT_AUTH_SECONDS};
use crate::api::mutation::{lock_application, lock_operator, record_change};

const CLIENT_PAGE_SIZE: usize = 50;

/// Most scopes an application may define itself. The registry is read whole, by the console's
/// scope picker for example, so it is capped instead of paged.
const MAX_APPLICATION_SCOPES: i64 = 100;

/// Trusted application boundary, resolved for an operator's session.
pub(crate) struct ApplicationContext {
    pub(crate) application_id: Uuid,
    pub(crate) user_id: Uuid,
    recent_session: Option<Uuid>,
}

impl ApplicationContext {
    /// Constructs a context ONLY after verifying session, operator designation and application.
    /// This is not proof of an OAuth resource owner's delegated authority.
    pub(crate) fn resolved(application_id: Uuid, user_id: Uuid) -> Self {
        Self {
            application_id,
            user_id,
            recent_session: None,
        }
    }

    /// Lets this context write only while the full session `id` lives and its sign-in is recent.
    pub(crate) fn requiring_recent_session(self, id: Uuid) -> Self {
        Self {
            recent_session: Some(id),
            ..self
        }
    }

    /// Rechecks a required session in the writing transaction. Call it after every lock wait and
    /// after locking the user: the request saw the session earlier, and since then it can have
    /// ended or grown too old. The row stays locked, so signing out waits for the commit.
    pub(super) async fn recent_session_holds(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<bool, sqlx::Error> {
        let Some(session) = self.recent_session else {
            return Ok(true);
        };
        let live: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM user_sessions WHERE id=$1 AND user_id=$2 FOR SHARE")
                .bind(session)
                .bind(self.user_id)
                .fetch_optional(&mut **tx)
                .await?;
        if live.is_none() {
            return Ok(false);
        }
        let recent: Option<bool> = sqlx::query_scalar(
            "SELECT expires_at>clock_timestamp() AND session_allowed(user_id)
                 AND COALESCE(local_auth_at>=clock_timestamp()-$2*INTERVAL '1 second',false)
             FROM user_sessions WHERE id=$1",
        )
        .bind(session)
        .bind(FACTOR_RECENT_AUTH_SECONDS)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(recent == Some(true))
    }
}

#[derive(Debug)]
pub(crate) enum Error {
    NotFound,
    /// The account is no longer an enabled platform operator.
    Forbidden,
    /// The session that asked has ended, or its sign-in is no longer recent.
    StaleSession,
    Invalid(ValidationError),
    Conflict,
    /// The client has other scopes than the operator saw.
    ScopesChanged,
    Unavailable,
    Database(sqlx::Error),
}

impl From<ValidationError> for Error {
    fn from(error: ValidationError) -> Self {
        Self::Invalid(error)
    }
}

impl From<super::credentials::CredentialError> for Error {
    /// Only failures of storing a prepared secret occur on this path.
    fn from(error: super::credentials::CredentialError) -> Self {
        match error {
            super::credentials::CredentialError::Database(error) => error.into(),
            _ => Self::Unavailable,
        }
    }
}

impl From<sqlx::Error> for Error {
    /// Maps integrity failures without exposing database detail or configured values. Bounded
    /// waits, deadlocks and a full pool become a generic 503.
    fn from(error: sqlx::Error) -> Self {
        match error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref()
        {
            Some("23505") => Self::Conflict,
            Some(code @ ("55P03" | "57014" | "40P01")) => {
                tracing::warn!(code, "OAuth client database deadline exceeded");
                Self::Unavailable
            }
            Some("23503" | "23514") => {
                Self::Invalid(ValidationError("Invalid OAuth configuration."))
            }
            _ if matches!(error, sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed) => {
                Self::Unavailable
            }
            _ => Self::Database(error),
        }
    }
}

/// Creates a registration and both allow-lists atomically under the resolved application.
pub(crate) async fn create_client(
    pool: &PgPool,
    context: &ApplicationContext,
    config: ClientConfiguration,
) -> Result<Client, Error> {
    let mut tx = service_utils::database::begin(pool).await?;
    authorize(&mut tx, context).await?;
    let client = insert_client(&mut tx, context, config).await?;
    // The writes above can have waited for other locks since the first check.
    if !context.recent_session_holds(&mut tx).await? {
        return Err(Error::StaleSession);
    }
    tx.commit().await?;
    Ok(client)
}

/// Writes a client with its allow-lists and history. The caller has authorized the change and
/// holds the application.
pub(super) async fn insert_client(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    config: ClientConfiguration,
) -> Result<Client, Error> {
    let scope_ids = resolve_scope_ids(tx, context, &config.scopes).await?;
    let client = sqlx::query_as::<_, Client>(
        "INSERT INTO oauth_clients (application_id, name, client_type, auth_method) VALUES ($1, $2, $3, $4) RETURNING *",
    )
    .bind(context.application_id).bind(config.name).bind(config.client_type.as_str())
    .bind(AuthMethod::of(config.client_type).as_str())
    .fetch_one(&mut **tx).await?;
    write_redirects(tx, client.id, &config.redirects).await?;
    write_scopes(tx, context, client.id, &scope_ids).await?;
    record_change(
        tx,
        context.application_id,
        context.user_id,
        "client_create",
        client.id,
    )
    .await?;
    Ok(client)
}

/// Holds the application and rechecks the operator and a required session, for a change that
/// touches no existing client. Resolved HTTP context grants no permission after its application
/// or the designation is gone.
async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
) -> Result<(), Error> {
    if !lock_application(tx, context.application_id).await? {
        return Err(Error::NotFound);
    }
    authorize_operator(tx, context).await
}

/// The second half of [`authorize`], for callers that already hold the application and lock a
/// client in between.
pub(super) async fn authorize_operator(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
) -> Result<(), Error> {
    if !lock_operator(tx, context.user_id).await? {
        return Err(Error::Forbidden);
    }
    if !context.recent_session_holds(tx).await? {
        return Err(Error::StaleSession);
    }
    Ok(())
}

/// Lists up to [`CLIENT_PAGE_SIZE`] registrations, newest first, including disabled clients
/// and excluding soft-deleted rows. `after` is a public client ID and counts only inside this
/// application; the second value is the one to continue from.
pub(crate) async fn list_clients(
    pool: &PgPool,
    context: &ApplicationContext,
    after: Option<Uuid>,
) -> Result<(Vec<Client>, Option<Uuid>), Error> {
    let anchor: Option<(jiff_sqlx::Timestamp, Uuid)> = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_as("SELECT created_at, id FROM oauth_clients WHERE application_id = $1 AND client_id = $2 AND deleted_at IS NULL")
                .bind(context.application_id).bind(after).fetch_optional(pool).await?
                .ok_or(ValidationError("Invalid cursor."))?,
        ),
    };
    let (created, id) = anchor.unzip();
    let mut clients: Vec<Client> = sqlx::query_as("SELECT * FROM oauth_clients WHERE application_id = $1 AND deleted_at IS NULL AND ($3::uuid IS NULL OR (created_at, id) < ($2, $3)) ORDER BY created_at DESC, id DESC LIMIT $4")
        .bind(context.application_id).bind(created).bind(id)
        .bind(i64::try_from(CLIENT_PAGE_SIZE + 1).unwrap_or(i64::MAX))
        .fetch_all(pool).await?;
    let more = clients.len() > CLIENT_PAGE_SIZE;
    clients.truncate(CLIENT_PAGE_SIZE);
    let next = clients
        .last()
        .filter(|_| more)
        .map(|client| client.client_id);
    Ok((clients, next))
}

/// Resolves a public identifier exclusively within the authenticated application.
pub(crate) async fn get_client(
    pool: &PgPool,
    context: &ApplicationContext,
    client_id: Uuid,
) -> Result<Client, Error> {
    sqlx::query_as("SELECT * FROM oauth_clients WHERE application_id = $1 AND client_id = $2 AND deleted_at IS NULL")
        .bind(context.application_id).bind(client_id).fetch_optional(pool).await?
        .ok_or(Error::NotFound)
}

/// Checks immutable ownership before advisory coordination, then locks the application and the
/// client, in that order, and rechecks the operator.
/// Operator deadlines bound advisory/row coordination. Afterwards the database's previous
/// statement policy is restored for bulk consent work; individual lock waits stay bounded.
async fn lock_client(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    client_id: Uuid,
    lock_timeout_ms: i64,
) -> Result<Client, Error> {
    let statement_policy: String =
        sqlx::query_scalar("SELECT current_setting('statement_timeout')")
            .fetch_one(&mut **tx)
            .await?;
    super::locking::deadline(tx, lock_timeout_ms).await?;
    if !super::locking::lock_owned_client(tx, context.application_id, client_id).await? {
        return Err(Error::NotFound);
    }
    if !lock_application(tx, context.application_id).await? {
        return Err(Error::NotFound);
    }
    let client = sqlx::query_as("SELECT * FROM oauth_clients WHERE application_id = $1 AND client_id = $2 AND deleted_at IS NULL FOR UPDATE")
        .bind(context.application_id).bind(client_id).fetch_optional(&mut **tx).await?
        .ok_or(Error::NotFound)?;
    authorize_operator(tx, context).await?;
    sqlx::query("SELECT set_config('statement_timeout',$1,true)")
        .bind(statement_policy)
        .execute(&mut **tx)
        .await?;
    Ok(client)
}

/// Fields that keep their value when they are `None`. An empty sign-out address removes it.
#[derive(Default)]
pub(crate) struct ClientChange {
    pub name: Option<String>,
    pub disabled: Option<bool>,
    pub backchannel_logout_uri: Option<String>,
}

/// Updates display/lifecycle fields and the sign-out address after ownership lookup and bounded exclusive coordination.
/// Client type and identifiers cannot be changed.
/// Disabling irreversibly revokes credentials and saved grants; re-enabling does not restore them
/// and needs a recent sign-in, which the context carries.
pub(crate) async fn patch_client(
    pool: &PgPool,
    context: &ApplicationContext,
    client_id: Uuid,
    config: &super::config::OAuthConfig,
    change: ClientChange,
) -> Result<Client, Error> {
    let ClientChange {
        name,
        disabled,
        backchannel_logout_uri: address,
    } = change;
    if name.is_none() && disabled.is_none() && address.is_none() {
        return Err(ValidationError("At least one client field is required.").into());
    }
    let address = match address {
        Some(value) if !value.is_empty() => Some(super::logout::validate_uri(
            value,
            config.logout_private_addresses,
        )?),
        other => other,
    };
    let name = name
        .as_deref()
        .map(super::client::validate_name)
        .transpose()?;
    let mut tx = service_utils::database::begin(pool).await?;
    let client = lock_client(&mut tx, context, client_id, config.lock_timeout_ms).await?;
    if disabled == Some(true) {
        revoke_grants(&mut tx, client.id).await?;
        sqlx::query("UPDATE oauth_client_secrets SET revoked_at = NOW() WHERE client_id = $1 AND revoked_at IS NULL")
            .bind(client.id).execute(&mut *tx).await?;
    }
    let updated: Client = sqlx::query_as(
        "UPDATE oauth_clients SET name = COALESCE($2, name), disabled_at = CASE
         WHEN $3 = TRUE THEN COALESCE(disabled_at, NOW()) WHEN $3 = FALSE THEN NULL ELSE disabled_at END,
         backchannel_logout_uri = CASE WHEN $4::text IS NULL THEN backchannel_logout_uri ELSE NULLIF($4, '') END
         WHERE id = $1 RETURNING *",
    ).bind(client.id).bind(name).bind(disabled).bind(address).fetch_one(&mut *tx).await?;
    if updated.backchannel_logout_uri.is_none() {
        // Whoever removes the address wants no more messages, also not after adding another one.
        sqlx::query("DELETE FROM oauth_logout_messages WHERE client_id = $1")
            .bind(client.id)
            .execute(&mut *tx)
            .await?;
    }
    let action = match disabled {
        Some(true) => "client_disable",
        Some(false) => "client_enable",
        None => "client_update",
    };
    record_change(
        &mut tx,
        context.application_id,
        context.user_id,
        action,
        client.id,
    )
    .await?;
    if !context.recent_session_holds(&mut tx).await? {
        return Err(Error::StaleSession);
    }
    tx.commit().await?;
    Ok(updated)
}

/// Soft-deletes after ownership lookup and bounded coordination, retaining its reserved public ID.
/// Revokes consent and credentials in the same transaction.
pub(crate) async fn delete_client(
    pool: &PgPool,
    context: &ApplicationContext,
    client_id: Uuid,
    lock_timeout_ms: i64,
) -> Result<(), Error> {
    let mut tx = service_utils::database::begin(pool).await?;
    let client = lock_client(&mut tx, context, client_id, lock_timeout_ms).await?;
    revoke_grants(&mut tx, client.id).await?;
    sqlx::query("UPDATE oauth_client_secrets SET revoked_at = NOW() WHERE client_id = $1 AND revoked_at IS NULL")
        .bind(client.id).execute(&mut *tx).await?;
    sqlx::query("UPDATE oauth_clients SET disabled_at = COALESCE(disabled_at, NOW()), deleted_at = NOW() WHERE id = $1")
        .bind(client.id).execute(&mut *tx).await?;
    record_change(
        &mut tx,
        context.application_id,
        context.user_id,
        "client_delete",
        client.id,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Reads exact registered redirect strings only after application-scoped client resolution.
pub(crate) async fn get_redirects(
    pool: &PgPool,
    context: &ApplicationContext,
    client_id: Uuid,
) -> Result<Vec<String>, Error> {
    let client = get_client(pool, context, client_id).await?;
    Ok(sqlx::query_scalar("SELECT redirect_uri FROM oauth_client_redirect_uris WHERE client_id = $1 ORDER BY redirect_uri")
        .bind(client.id).fetch_all(pool).await?)
}

/// Replaces redirects under bounded application/client locks; validation failures roll back all changes.
pub(crate) async fn replace_redirects(
    pool: &PgPool,
    context: &ApplicationContext,
    client_id: Uuid,
    lock_timeout_ms: i64,
    values: Vec<String>,
) -> Result<Vec<String>, Error> {
    let mut tx = service_utils::database::begin(pool).await?;
    let client = lock_client(&mut tx, context, client_id, lock_timeout_ms).await?;
    let redirects = RedirectUri::validate_list(values, client.client_type)?;
    revoke_grants(&mut tx, client.id).await?;
    sqlx::query("DELETE FROM oauth_client_redirect_uris WHERE client_id = $1")
        .bind(client.id)
        .execute(&mut *tx)
        .await?;
    write_redirects(&mut tx, client.id, &redirects).await?;
    touch_client(&mut tx, client.id).await?;
    record_change(
        &mut tx,
        context.application_id,
        context.user_id,
        "client_redirects",
        client.id,
    )
    .await?;
    // The writes above can have waited for other locks since the first check.
    if !context.recent_session_holds(&mut tx).await? {
        return Err(Error::StaleSession);
    }
    tx.commit().await?;
    Ok(redirects
        .iter()
        .map(|uri| uri.as_str().to_owned())
        .collect())
}

/// Inserts validated original URI strings, relying on a primary key to reject duplicates.
async fn write_redirects(
    tx: &mut Transaction<'_, Postgres>,
    client_id: Uuid,
    redirects: &[RedirectUri],
) -> Result<(), Error> {
    for redirect in redirects {
        sqlx::query(
            "INSERT INTO oauth_client_redirect_uris (client_id, redirect_uri) VALUES ($1, $2)",
        )
        .bind(client_id)
        .bind(redirect.as_str())
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Reads the explicit configured allow-list, never Principal.scopes or request claims.
pub(crate) async fn get_client_scopes(
    pool: &PgPool,
    context: &ApplicationContext,
    client_id: Uuid,
) -> Result<Vec<String>, Error> {
    let client = get_client(pool, context, client_id).await?;
    Ok(sqlx::query_scalar(
        "SELECT s.name FROM oauth_scopes s JOIN oauth_client_scopes cs ON cs.scope_id = s.id
         WHERE cs.client_id = $1 AND cs.application_id = $2 ORDER BY s.name",
    )
    .bind(client.id)
    .bind(context.application_id)
    .fetch_all(pool)
    .await?)
}

/// Replaces the allow-list under bounded application/client locks, rejecting unknown/cross-application names.
/// Removing scope edges cascades to saved grant scopes and all saved consent is revoked.
/// `expected` are the scopes that the operator saw: a list made from older ones could give back
/// what somebody else took away, so it changes nothing.
pub(crate) async fn replace_client_scopes(
    pool: &PgPool,
    context: &ApplicationContext,
    client_id: Uuid,
    lock_timeout_ms: i64,
    expected: Vec<String>,
    values: Vec<String>,
) -> Result<Vec<String>, Error> {
    let scopes = OAuthScope::validate_list(values)?;
    let mut tx = service_utils::database::begin(pool).await?;
    let client = lock_client(&mut tx, context, client_id, lock_timeout_ms).await?;
    // Locked as in `resolve_scope_ids`, so that each name still means the same scope there. Otherwise
    // one that is deleted and made again in between would be assigned.
    let present: Vec<String> = sqlx::query_scalar(
        "SELECT s.name FROM oauth_scopes s JOIN oauth_client_scopes cs ON cs.scope_id = s.id
         WHERE cs.client_id = $1 AND cs.application_id = $2 ORDER BY s.id FOR KEY SHARE OF s",
    )
    .bind(client.id)
    .bind(context.application_id)
    .fetch_all(&mut *tx)
    .await?;
    if BTreeSet::from_iter(present) != BTreeSet::from_iter(expected) {
        return Err(Error::ScopesChanged);
    }
    let scope_ids = resolve_scope_ids(&mut tx, context, &scopes).await?;
    revoke_grants(&mut tx, client.id).await?;
    sqlx::query("DELETE FROM oauth_client_scopes WHERE client_id = $1")
        .bind(client.id)
        .execute(&mut *tx)
        .await?;
    write_scopes(&mut tx, context, client.id, &scope_ids).await?;
    touch_client(&mut tx, client.id).await?;
    record_change(
        &mut tx,
        context.application_id,
        context.user_id,
        "client_scopes",
        client.id,
    )
    .await?;
    tx.commit().await?;
    Ok(scopes
        .iter()
        .map(|scope| scope.as_str().to_owned())
        .collect())
}

/// Resolves and key-share-locks the entire requested registry set before acquiring
/// grant/edge locks. A concurrent scope deletion either completes first (unknown scope)
/// or waits for this transaction, without a scope/edge lock-order cycle.
async fn resolve_scope_ids(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    scopes: &[OAuthScope],
) -> Result<Vec<Uuid>, Error> {
    for scope in scopes {
        if !PROTOCOL_SCOPES.contains(&scope.as_str()) {
            ApplicationScope::parse(scope.as_str().to_owned())?;
        }
    }
    let names: Vec<&str> = scopes.iter().map(OAuthScope::as_str).collect();
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM oauth_scopes WHERE application_id = $1 AND name = ANY($2)
         ORDER BY id FOR KEY SHARE",
    )
    .bind(context.application_id)
    .bind(names)
    .fetch_all(&mut **tx)
    .await?;
    if ids.len() != scopes.len() {
        return Err(ValidationError("Unknown application OAuth scope.").into());
    }
    Ok(ids)
}

/// Inserts application-constrained edges only after all registry rows have been locked.
async fn write_scopes(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    client_id: Uuid,
    scope_ids: &[Uuid],
) -> Result<(), Error> {
    sqlx::query("INSERT INTO oauth_client_scopes (client_id, application_id, scope_id) SELECT $1, $2, scope FROM unnest($3::uuid[]) scope ORDER BY scope")
        .bind(client_id).bind(context.application_id).bind(scope_ids).execute(&mut **tx).await?;
    Ok(())
}

/// Ends refresh families and saved consent of a client under its lock, without exposing user or
/// grant metadata. Each account that had consented gets an activity record. Rows are locked in
/// the order every other writer uses: families, then grants, each by ID.
async fn revoke_grants(tx: &mut Transaction<'_, Postgres>, client_id: Uuid) -> Result<(), Error> {
    sqlx::query(
        "WITH live AS MATERIALIZED (SELECT id FROM oauth_refresh_families
             WHERE client_id = $1 AND revoked_at IS NULL
                 -- Implied by the client; the index starts with the application.
                 AND application_id = (SELECT application_id FROM oauth_clients WHERE id = $1)
             ORDER BY id LIMIT $2 FOR UPDATE)
         UPDATE oauth_refresh_families SET revoked_at = clock_timestamp(),
             revocation_reason = 'authority' WHERE id IN (SELECT id FROM live)",
    )
    .bind(client_id)
    .bind(super::tokens::MARKED_FAMILIES)
    .execute(&mut **tx)
    .await?;
    let revoked: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "WITH live AS MATERIALIZED (SELECT id FROM oauth_grants
             WHERE client_id = $1 AND revoked_at IS NULL ORDER BY id FOR UPDATE)
         UPDATE oauth_grants SET revoked_at = clock_timestamp()
         WHERE id IN (SELECT id FROM live) RETURNING user_id,application_id",
    )
    .bind(client_id)
    .fetch_all(&mut **tx)
    .await?;
    if let Some(&(_, application)) = revoked.first() {
        let users: Vec<Uuid> = revoked.iter().map(|(user, _)| *user).collect();
        activity::client_access_revoked(tx, &users, application).await;
    }
    Ok(())
}

/// Advances client configuration time when child allow-lists change; a trigger sets the time.
async fn touch_client(tx: &mut Transaction<'_, Postgres>, client_id: Uuid) -> Result<(), Error> {
    sqlx::query("UPDATE oauth_clients SET name = name WHERE id = $1")
        .bind(client_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Puts the columns of a [`ScopeRecord`] between two parts of a statement about `oauth_scopes` of
/// the application `$1`. Who has a scope is read once for the whole list: an application can have
/// thousands of machines, and looking through them for each scope took seconds.
/// `DISTINCT` keeps the result small enough for the database to do that.
macro_rules! with_scope_columns {
    ($before:literal, $after:literal) => {
        concat!(
            $before,
            " oauth_scopes.*,
             id IN (SELECT DISTINCT cs.scope_id FROM oauth_client_scopes cs
                 JOIN oauth_clients c ON c.id = cs.client_id
                 WHERE c.application_id = $1 AND c.deleted_at IS NULL) AS used_by_clients,
             id IN (SELECT DISTINCT ms.scope_id FROM application_machine_scopes ms
                 JOIN application_machines m ON m.id = ms.machine_id
                 WHERE ms.application_id = $1 AND m.deleted_at IS NULL) AS used_by_machines ",
            $after
        )
    };
}

/// Lists both immutable protocol entries and mutable application scope records.
pub(crate) async fn list_scopes(
    pool: &PgPool,
    context: &ApplicationContext,
) -> Result<Vec<ScopeRecord>, Error> {
    Ok(sqlx::query_as(with_scope_columns!(
        "SELECT",
        "FROM oauth_scopes WHERE application_id = $1 ORDER BY name"
    ))
    .bind(context.application_id)
    .fetch_all(pool)
    .await?)
}

/// Validates and bounds scope descriptions without changing the scope name's case.
fn validate_description(value: &str) -> Result<(), ValidationError> {
    if value.chars().count() > 2048 || value.chars().any(|ch| ch.is_control() && ch != '\n') {
        return Err(ValidationError("Invalid OAuth scope description."));
    }
    Ok(())
}

/// Creates application API authority; reserved protocol/internal names cannot be defined.
/// The application lock is shared, so counting takes its own lock per application.
pub(crate) async fn create_scope(
    pool: &PgPool,
    context: &ApplicationContext,
    name: String,
    description: String,
) -> Result<ScopeRecord, Error> {
    let name = ApplicationScope::parse(name)?;
    validate_description(&description)?;
    let mut tx = service_utils::database::begin(pool).await?;
    authorize(&mut tx, context).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('oauth-scopes/' || $1::text, 0))")
        .bind(context.application_id)
        .execute(&mut *tx)
        .await?;
    let defined: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_scopes WHERE application_id = $1 AND kind = 'application'",
    )
    .bind(context.application_id)
    .fetch_one(&mut *tx)
    .await?;
    if defined >= MAX_APPLICATION_SCOPES {
        return Err(ValidationError("An application can define at most 100 scopes.").into());
    }
    let scope: ScopeRecord = sqlx::query_as(with_scope_columns!("INSERT INTO oauth_scopes (application_id, name, description, kind) VALUES ($1, $2, $3, 'application') RETURNING", ""))
        .bind(context.application_id).bind(name.as_str()).bind(description).fetch_one(&mut *tx).await?;
    record_change(
        &mut tx,
        context.application_id,
        context.user_id,
        "scope_create",
        scope.id,
    )
    .await?;
    tx.commit().await?;
    Ok(scope)
}

/// Updates descriptive text only; renaming delegated authority requires a new scope.
/// Protocol entries are not mutable through management APIs and resolve as 404.
pub(crate) async fn patch_scope(
    pool: &PgPool,
    context: &ApplicationContext,
    scope_id: Uuid,
    description: String,
) -> Result<ScopeRecord, Error> {
    validate_description(&description)?;
    let mut tx = service_utils::database::begin(pool).await?;
    authorize(&mut tx, context).await?;
    let scope: ScopeRecord = sqlx::query_as(with_scope_columns!("UPDATE oauth_scopes SET description = $3 WHERE application_id = $1 AND id = $2 AND kind = 'application' RETURNING", ""))
        .bind(context.application_id).bind(scope_id).bind(description).fetch_optional(&mut *tx).await?
        .ok_or(Error::NotFound)?;
    record_change(
        &mut tx,
        context.application_id,
        context.user_id,
        "scope_update",
        scope.id,
    )
    .await?;
    tx.commit().await?;
    Ok(scope)
}

/// Deletes API authority and cascades its allow-list/grant edges. Recreating the name
/// produces a new ID, so existing clients and consent cannot regain it implicitly.
pub(crate) async fn delete_scope(
    pool: &PgPool,
    context: &ApplicationContext,
    scope_id: Uuid,
) -> Result<(), Error> {
    let mut tx = service_utils::database::begin(pool).await?;
    authorize(&mut tx, context).await?;
    let deleted = sqlx::query(
        "DELETE FROM oauth_scopes WHERE application_id = $1 AND id = $2 AND kind = 'application'",
    )
    .bind(context.application_id)
    .bind(scope_id)
    .execute(&mut *tx)
    .await?;
    if deleted.rows_affected() == 0 {
        return Err(Error::NotFound);
    }
    record_change(
        &mut tx,
        context.application_id,
        context.user_id,
        "scope_delete",
        scope_id,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
