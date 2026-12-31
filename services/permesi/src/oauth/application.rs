//! Applications of this instance and the decision who may sign in to them.
//!
//! An application has a name, an access rule and an audience for its access tokens. Platform
//! operators manage all of them; ordinary accounts never see this registry. The rule is either
//! `everyone` or `assigned`, and [`PersonStatus`] entries are the exceptions to it: `blocked`
//! wins over `everyone`, and `assigned` lets in only people marked `allowed`.
//!
//! Flow Overview:
//! 1) A change takes the application row exclusively. Consent, code redemption, refresh and
//!    `UserInfo` read the rule under a shared lock, or in one statement, so they see the state
//!    before or after a change and never a mixture.
//! 2) The operator, and for sensitive changes the session's recent sign-in, are checked again
//!    inside the transaction.
//! 3) Whoever may no longer sign in loses open requests, refresh families and saved consent of
//!    every client of this application, in the same transaction. Other applications are not
//!    touched, and restored access needs new consent.
//!
//! An access token that was already issued stays valid until it expires, for resource servers
//! that check only its signature. `UserInfo` refuses it at once.

pub(crate) mod rules;

use jiff_sqlx::Timestamp;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    ValidationError,
    client::{Client, ClientConfiguration, validate_name},
    credentials::{IssuedSecret, PreparedSecret},
    service::{ApplicationContext, Error, authorize_operator, insert_client},
};
use crate::api::{
    handlers::auth::{activity, providers::rules::end_lost_entry},
    mutation::{MutationPolicy, record_change, record_transition},
};

const PAGE_SIZE: usize = 50;

/// Who may sign in unless [`PersonStatus`] says otherwise for one person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// Every active account of this instance.
    Everyone,
    /// Only people an operator allowed.
    Assigned,
}

impl Access {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Everyone => "everyone",
            Self::Assigned => "assigned",
        }
    }
}

/// Exception to the access rule for one person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PersonStatus {
    /// May sign in, also after the rule changes to `assigned`.
    Allowed,
    /// May not sign in, whatever the rule says.
    Blocked,
}

impl PersonStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
        }
    }
}

fn unknown(column: &str) -> sqlx::Error {
    sqlx::Error::ColumnDecode {
        index: column.into(),
        source: Box::new(ValidationError("Unknown application value.")),
    }
}

/// A registered application; none of it is secret.
#[derive(Debug)]
pub(crate) struct Application {
    pub id: Uuid,
    pub name: String,
    pub access: Access,
    pub audience: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub disabled_at: Option<Timestamp>,
}

impl FromRow<'_, sqlx::postgres::PgRow> for Application {
    fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            access: match row.try_get("access")? {
                "everyone" => Access::Everyone,
                "assigned" => Access::Assigned,
                _ => return Err(unknown("access")),
            },
            audience: row.try_get("audience")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            disabled_at: row.try_get("disabled_at")?,
        })
    }
}

/// One exception to the access rule, with the account it is about.
#[derive(Debug)]
pub(crate) struct Person {
    pub user_id: Uuid,
    pub email: String,
    pub status: PersonStatus,
    pub created_at: Timestamp,
}

impl FromRow<'_, sqlx::postgres::PgRow> for Person {
    fn from_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            user_id: row.try_get("user_id")?,
            email: row.try_get("email")?,
            status: match row.try_get("status")? {
                "allowed" => PersonStatus::Allowed,
                "blocked" => PersonStatus::Blocked,
                _ => return Err(unknown("status")),
            },
            created_at: row.try_get("created_at")?,
        })
    }
}

/// Requested changes; absent fields stay as they are.
#[derive(Debug, Default)]
pub(crate) struct Change {
    pub name: Option<String>,
    pub access: Option<Access>,
    pub disabled: Option<bool>,
}

/// What a new application starts with. Its secret is shown once and never again.
pub(crate) struct Created {
    pub application: Application,
    pub client: Client,
    pub secret: Option<IssuedSecret>,
}

/// Creates an application, its first client and, when prepared, that client's secret. All of it
/// or nothing is saved. `actor` carries the operator and the recent session, not an application.
pub(crate) async fn create(
    pool: &PgPool,
    policy: MutationPolicy,
    actor: Actor,
    issuer: &str,
    (name, access): (&str, Access),
    client: ClientConfiguration,
    secret: Option<PreparedSecret>,
) -> Result<Created, Error> {
    let name = validate_name(name)?;
    let mut tx = policy.begin(pool).await?;
    let authority = actor.on(Uuid::nil());
    authorize_operator(&mut tx, &authority).await?;
    let application: Application = sqlx::query_as(
        "INSERT INTO applications (name, access, issuer, created_by) VALUES ($1, $2, $3, $4)
         RETURNING *",
    )
    .bind(name)
    .bind(access.as_str())
    .bind(issuer)
    .bind(actor.user)
    .fetch_one(&mut *tx)
    .await?;
    let context = actor.on(application.id);
    record_change(
        &mut tx,
        application.id,
        actor.user,
        "application_create",
        application.id,
    )
    .await?;
    let client = insert_client(&mut tx, &context, client).await?;
    let secret = match secret {
        Some(secret) => {
            let credential = secret.store(&mut tx, client.id).await?;
            record_change(
                &mut tx,
                application.id,
                actor.user,
                "secret_create",
                client.id,
            )
            .await?;
            Some(credential)
        }
        None => None,
    };
    finish(tx, &context).await?;
    Ok(Created {
        application,
        client,
        secret,
    })
}

/// The operator behind a request and the session it needs to be recent, if any.
#[derive(Clone, Copy)]
pub(crate) struct Actor {
    pub user: Uuid,
    pub recent_session: Option<Uuid>,
}

impl Actor {
    /// The same authority, applied to one application.
    pub(crate) fn on(self, application: Uuid) -> ApplicationContext {
        let context = ApplicationContext::resolved(application, self.user);
        match self.recent_session {
            Some(session) => context.requiring_recent_session(session),
            None => context,
        }
    }
}

/// Takes the application exclusively, then checks the operator again. Every change to who may
/// sign in starts here.
async fn hold(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
) -> Result<Application, Error> {
    let application = sqlx::query_as(
        "SELECT * FROM applications WHERE id=$1 AND deleted_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(context.application_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    authorize_operator(tx, context).await?;
    Ok(application)
}

/// Commits unless the required session ended or grew too old while this change waited for locks.
pub(super) async fn finish(
    mut tx: Transaction<'_, Postgres>,
    context: &ApplicationContext,
) -> Result<(), Error> {
    if !context.recent_session_holds(&mut tx).await? {
        return Err(Error::StaleSession);
    }
    tx.commit().await?;
    Ok(())
}

/// As [`finish`], and then signs out people who came in only for this application and lost it.
async fn finish_and_sign_out(
    pool: &PgPool,
    tx: Transaction<'_, Postgres>,
    context: &ApplicationContext,
) -> Result<(), Error> {
    finish(tx, context).await?;
    end_lost_entry(pool).await;
    Ok(())
}

/// Lists live applications, newest first; the second value continues the list.
pub(crate) async fn list(
    pool: &PgPool,
    after: Option<Uuid>,
) -> Result<(Vec<Application>, Option<Uuid>), Error> {
    let anchor: Option<(Timestamp, Uuid)> = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_as(
                "SELECT created_at, id FROM applications WHERE id=$1 AND deleted_at IS NULL",
            )
            .bind(after)
            .fetch_optional(pool)
            .await?
            .ok_or(ValidationError("Invalid cursor."))?,
        ),
    };
    let (created, id) = anchor.unzip();
    let rows = sqlx::query_as(
        "SELECT * FROM applications WHERE deleted_at IS NULL
             AND ($2::uuid IS NULL OR (created_at, id) < ($1, $2))
         ORDER BY created_at DESC, id DESC LIMIT $3",
    )
    .bind(created)
    .bind(id)
    .bind(limit())
    .fetch_all(pool)
    .await?;
    Ok(page(rows, |row: &Application| row.id))
}

pub(super) fn limit() -> i64 {
    i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX)
}

/// Cuts the extra row that says there is another page.
pub(super) fn page<T>(mut rows: Vec<T>, id: impl Fn(&T) -> Uuid) -> (Vec<T>, Option<Uuid>) {
    let more = rows.len() > PAGE_SIZE;
    rows.truncate(PAGE_SIZE);
    let next = rows.last().filter(|_| more).map(id);
    (rows, next)
}

/// Reads one live application, also while it is disabled.
pub(crate) async fn get(pool: &PgPool, id: Uuid) -> Result<Application, Error> {
    sqlx::query_as("SELECT * FROM applications WHERE id=$1 AND deleted_at IS NULL")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(Error::NotFound)
}

/// Renames, changes the access rule, disables or enables. Asking for the present state changes
/// and records nothing.
pub(crate) async fn update(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    change: Change,
) -> Result<Application, Error> {
    if change.name.is_none() && change.access.is_none() && change.disabled.is_none() {
        return Err(ValidationError("At least one application field is required.").into());
    }
    let name = change.name.as_deref().map(validate_name).transpose()?;
    let mut tx = policy.begin(pool).await?;
    let before = hold(&mut tx, context).await?;
    if name.as_ref().is_none_or(|name| *name == before.name)
        && change.access.is_none_or(|access| access == before.access)
        && change
            .disabled
            .is_none_or(|disabled| disabled == before.disabled_at.is_some())
    {
        finish(tx, context).await?;
        return Ok(before);
    }
    let after: Application = sqlx::query_as(
        "UPDATE applications SET name = COALESCE($2, name), access = COALESCE($3, access),
             disabled_at = CASE WHEN $4 = TRUE THEN COALESCE(disabled_at, clock_timestamp())
                 WHEN $4 = FALSE THEN NULL ELSE disabled_at END
         WHERE id = $1 RETURNING *",
    )
    .bind(context.application_id)
    .bind(name)
    .bind(change.access.map(Access::as_str))
    .bind(change.disabled)
    .fetch_one(&mut *tx)
    .await?;
    if after.name != before.name {
        transition(&mut tx, context, "application_rename", before.id).await?;
    }
    if after.access != before.access {
        let action = match after.access {
            Access::Everyone => "access_everyone",
            Access::Assigned => "access_assigned",
        };
        transition(&mut tx, context, action, before.id).await?;
    }
    if after.disabled_at.is_some() != before.disabled_at.is_some() {
        let action = if after.disabled_at.is_some() {
            "application_disable"
        } else {
            "application_enable"
        };
        transition(&mut tx, context, action, before.id).await?;
    }
    end_lost_access(&mut tx, context.application_id, None).await?;
    finish_and_sign_out(pool, tx, context).await?;
    Ok(after)
}

/// Deletes an application with its clients, machines, secrets and everybody's access. The rows stay, so
/// that its ID, audience and client IDs are never used again; its name becomes free.
pub(crate) async fn delete(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
) -> Result<(), Error> {
    let mut tx = policy.begin(pool).await?;
    hold(&mut tx, context).await?;
    for statement in [
        "UPDATE applications SET disabled_at = COALESCE(disabled_at, clock_timestamp()),
             deleted_at = clock_timestamp() WHERE id = $1",
        "WITH live AS MATERIALIZED (SELECT id FROM oauth_clients
             WHERE application_id = $1 AND deleted_at IS NULL ORDER BY id FOR UPDATE)
         UPDATE oauth_clients SET disabled_at = COALESCE(disabled_at, NOW()), deleted_at = NOW()
         WHERE id IN (SELECT id FROM live)",
        "WITH live AS MATERIALIZED (SELECT s.id FROM oauth_client_secrets s
             JOIN oauth_clients c ON c.id = s.client_id
             WHERE c.application_id = $1 AND s.revoked_at IS NULL ORDER BY s.id FOR UPDATE OF s)
         UPDATE oauth_client_secrets SET revoked_at = NOW() WHERE id IN (SELECT id FROM live)",
        "WITH live AS MATERIALIZED (SELECT id FROM application_machines
             WHERE application_id = $1 AND deleted_at IS NULL ORDER BY id FOR UPDATE)
         UPDATE application_machines SET disabled_at = COALESCE(disabled_at, clock_timestamp()),
             deleted_at = clock_timestamp() WHERE id IN (SELECT id FROM live)",
        "WITH live AS MATERIALIZED (SELECT s.id FROM application_machine_secrets s
             JOIN application_machines m ON m.id = s.machine_id
             WHERE m.application_id = $1 AND s.revoked_at IS NULL ORDER BY s.id FOR UPDATE OF s)
         UPDATE application_machine_secrets SET revoked_at = clock_timestamp()
         WHERE id IN (SELECT id FROM live)",
    ] {
        sqlx::query(statement)
            .bind(context.application_id)
            .execute(&mut *tx)
            .await?;
    }
    transition(
        &mut tx,
        context,
        "application_delete",
        context.application_id,
    )
    .await?;
    end_lost_access(&mut tx, context.application_id, None).await?;
    finish_and_sign_out(pool, tx, context).await
}

/// Lists the exceptions to the access rule, newest first.
pub(crate) async fn list_people(
    pool: &PgPool,
    application: Uuid,
    after: Option<Uuid>,
) -> Result<(Vec<Person>, Option<Uuid>), Error> {
    get(pool, application).await?;
    let anchor: Option<(Timestamp, Uuid)> = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_as(
                "SELECT created_at, user_id FROM application_users
                 WHERE application_id=$1 AND user_id=$2",
            )
            .bind(application)
            .bind(after)
            .fetch_optional(pool)
            .await?
            .ok_or(ValidationError("Invalid cursor."))?,
        ),
    };
    let (created, id) = anchor.unzip();
    let rows = sqlx::query_as(
        "SELECT x.user_id, u.email, x.status, x.created_at
         FROM application_users x JOIN users u ON u.id = x.user_id
         WHERE x.application_id = $1
             AND ($3::uuid IS NULL OR (x.created_at, x.user_id) < ($2, $3))
         ORDER BY x.created_at DESC, x.user_id DESC LIMIT $4",
    )
    .bind(application)
    .bind(created)
    .bind(id)
    .bind(limit())
    .fetch_all(pool)
    .await?;
    Ok(page(rows, |row: &Person| row.user_id))
}

/// The account with this e-mail address, spelled as sign-up stores it. The caller must already
/// have checked that the actor is an operator.
pub(crate) async fn find_person(pool: &PgPool, email: &str) -> Result<Uuid, Error> {
    sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(email.trim().to_lowercase())
        .fetch_optional(pool)
        .await?
        .ok_or(Error::NotFound)
}

/// Allows or blocks one person. An account that does not exist is `NotFound`.
pub(crate) async fn put_person(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    person: Uuid,
    status: PersonStatus,
) -> Result<Person, Error> {
    let mut tx = policy.begin(pool).await?;
    hold_with_person(&mut tx, context, person).await?;
    // An unchanged entry returns no row here and so leaves no history.
    let changed = sqlx::query(
        "INSERT INTO application_users AS x (application_id, user_id, status, assigned_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (application_id, user_id) DO UPDATE
             SET status = EXCLUDED.status, assigned_by = EXCLUDED.assigned_by
             WHERE x.status <> EXCLUDED.status",
    )
    .bind(context.application_id)
    .bind(person)
    .bind(status.as_str())
    .bind(context.user_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed > 0 {
        let action = match status {
            PersonStatus::Allowed => "user_allow",
            PersonStatus::Blocked => "user_block",
        };
        transition(&mut tx, context, action, person).await?;
        end_lost_access(&mut tx, context.application_id, Some(person)).await?;
    }
    let row = sqlx::query_as(
        "SELECT x.user_id, u.email, x.status, x.created_at
         FROM application_users x JOIN users u ON u.id = x.user_id
         WHERE x.application_id = $1 AND x.user_id = $2",
    )
    .bind(context.application_id)
    .bind(person)
    .fetch_one(&mut *tx)
    .await?;
    finish_and_sign_out(pool, tx, context).await?;
    Ok(row)
}

/// Removes an exception, so that the access rule decides about this person again. Removing a
/// block therefore lets them in where everyone may sign in.
pub(crate) async fn remove_person(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    person: Uuid,
) -> Result<(), Error> {
    let mut tx = policy.begin(pool).await?;
    hold_with_person(&mut tx, context, person).await?;
    let removed =
        sqlx::query("DELETE FROM application_users WHERE application_id = $1 AND user_id = $2")
            .bind(context.application_id)
            .bind(person)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if removed == 0 {
        return Err(Error::NotFound);
    }
    transition(&mut tx, context, "user_reset", person).await?;
    end_lost_access(&mut tx, context.application_id, Some(person)).await?;
    finish_and_sign_out(pool, tx, context).await
}

/// As [`hold`], with the operator and the person locked in ID order in between.
async fn hold_with_person(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    person: Uuid,
) -> Result<(), Error> {
    let application: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM applications WHERE id=$1 AND deleted_at IS NULL FOR NO KEY UPDATE",
    )
    .bind(context.application_id)
    .fetch_optional(&mut **tx)
    .await?;
    let accounts: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE id IN ($1, $2) ORDER BY id FOR SHARE")
            .bind(context.user_id)
            .bind(person)
            .fetch_all(&mut **tx)
            .await?;
    authorize_operator(tx, context).await?;
    if application.is_none() || !accounts.contains(&person) {
        return Err(Error::NotFound);
    }
    Ok(())
}

/// Records one change that really happened. Unlike configuration edits these are never merged,
/// so the history shows every time somebody gained or lost access.
async fn transition(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    action: &'static str,
    target: Uuid,
) -> Result<(), Error> {
    record_transition(tx, context.application_id, context.user_id, action, target).await?;
    Ok(())
}

/// Ends what people who may no longer sign in still hold in this application: open requests,
/// refresh families and saved consent. Consent decides; see [`super::tokens::MARKED_FAMILIES`].
///
/// Must follow the change in the same transaction, which holds the application exclusively.
/// `person` limits the work to one account. Each account that lost consent gets an activity
/// record.
async fn end_lost_access(
    tx: &mut Transaction<'_, Postgres>,
    application: Uuid,
    person: Option<Uuid>,
) -> Result<(), Error> {
    sqlx::query(
        "WITH lost AS MATERIALIZED (SELECT id FROM oauth_authorization_requests
             WHERE application_id = $1 AND completed_at IS NULL AND user_id IS NOT NULL
                 AND ($2::uuid IS NULL OR user_id = $2)
                 AND NOT application_permits($1, user_id) ORDER BY id FOR UPDATE)
         UPDATE oauth_authorization_requests SET completed_at = clock_timestamp()
         WHERE id IN (SELECT id FROM lost)",
    )
    .bind(application)
    .bind(person)
    .execute(&mut **tx)
    .await?;
    // Asks once per account, not once per family.
    sqlx::query(
        "WITH people AS MATERIALIZED (SELECT user_id FROM (SELECT DISTINCT user_id FROM oauth_grants
                 WHERE application_id = $1 AND revoked_at IS NULL
                     AND ($2::uuid IS NULL OR user_id = $2)) held
             WHERE NOT application_permits($1, user_id)),
         lost AS MATERIALIZED (SELECT id FROM oauth_refresh_families
             WHERE application_id = $1 AND revoked_at IS NULL
                 AND user_id IN (SELECT user_id FROM people) ORDER BY id LIMIT $3 FOR UPDATE)
         UPDATE oauth_refresh_families SET revoked_at = clock_timestamp(),
             revocation_reason = 'authority' WHERE id IN (SELECT id FROM lost)",
    )
    .bind(application)
    .bind(person)
    .bind(super::tokens::MARKED_FAMILIES)
    .execute(&mut **tx)
    .await?;
    let mut users: Vec<Uuid> = sqlx::query_scalar(
        "WITH lost AS MATERIALIZED (SELECT id FROM oauth_grants
             WHERE application_id = $1 AND revoked_at IS NULL
                 AND ($2::uuid IS NULL OR user_id = $2)
                 AND NOT application_permits($1, user_id) ORDER BY id FOR UPDATE)
         UPDATE oauth_grants SET revoked_at = clock_timestamp()
         WHERE id IN (SELECT id FROM lost) RETURNING user_id",
    )
    .bind(application)
    .bind(person)
    .fetch_all(&mut **tx)
    .await?;
    // Somebody who uses two clients of the application has two grants, but lost one access.
    users.sort_unstable();
    users.dedup();
    if !users.is_empty() {
        activity::client_access_revoked(tx, &users, application).await;
    }
    Ok(())
}

/// Refuses to start with an issuer other than the one the applications were created for: their
/// audiences contain it, and every resource server checks both.
///
/// # Errors
/// Names the mismatch, or reports a database failure.
pub(crate) async fn verify_issuer(pool: &PgPool, issuer: &str) -> anyhow::Result<()> {
    let other: Option<String> = sqlx::query_scalar(
        "SELECT issuer FROM applications
         WHERE deleted_at IS NULL AND issuer IS DISTINCT FROM $1 LIMIT 1",
    )
    .bind(issuer)
    .fetch_optional(pool)
    .await?;
    if let Some(other) = other {
        anyhow::bail!(
            "this database has applications for the issuer {other}, but --oidc-issuer is {issuer}: start with the original issuer, or delete these applications first"
        );
    }
    Ok(())
}
