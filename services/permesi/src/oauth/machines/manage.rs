//! Adding, changing, stopping and listing machines for operators.
//!
//! Every change takes the locks in the order of the parent module, checks the operator after them
//! and writes its audit rows in the same transaction. A request that changes nothing writes
//! nothing. What gives a machine more needs a recent sign-in, checked again before the commit.

use sqlx::{PgPool, Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

use super::{
    Error, Machine, MaxMachines, NewSecret, SecretRecord, SeenFrom,
    secret::{generate, holds_secret},
};
use crate::{
    api::mutation::{MutationPolicy, lock_application, record_change, record_transition},
    oauth::{
        ValidationError,
        application::{Actor, finish, limit, page},
        client::validate_name,
        locking,
        scope::{ApplicationScope, OAuthScope},
        service::{self, ApplicationContext, authorize_operator},
    },
};

/// How long the old secret goes on working when nothing else is asked for.
const KEEP_OLD_DEFAULT: i64 = 24 * 60 * 60;
/// From a quarter of an hour, enough to change one program, to a week for many.
const KEEP_OLD_SECONDS: std::ops::RangeInclusive<i64> = 15 * 60..=7 * 24 * 60 * 60;

/// Selects living machines of application `$1` with their scopes and last use; more conditions follow.
macro_rules! machines_where {
    ($conditions:literal) => {
        concat!(
            "SELECT m.id, m.name, m.created_at, m.updated_at, m.disabled_at,
                 ARRAY(SELECT s.name FROM application_machine_scopes ms
                     JOIN oauth_scopes s ON s.id = ms.scope_id
                     WHERE ms.machine_id = m.id ORDER BY s.name) AS scopes,
                 (SELECT max(u.last_seen) FROM application_machine_use u
                     WHERE u.machine_id = m.id) AS last_used_at
             FROM application_machines m
             WHERE m.application_id = $1 AND m.deleted_at IS NULL ",
            $conditions
        )
    };
}

/// Scopes for a machine. `shared_with_people` confirms scopes that people can get too.
pub(crate) struct Scopes {
    pub names: Vec<String>,
    pub shared_with_people: bool,
}

/// Requested changes; absent fields stay as they are.
#[derive(Default)]
pub(crate) struct Change {
    pub name: Option<String>,
    pub disabled: Option<bool>,
}

/// Lists living machines of an application, newest first. `query` is a part of the name or the
/// whole ID of a machine or of one of its secrets. A secret itself is refused.
/// `stopped` leaves only stopped machines, or only active ones.
pub(crate) async fn list(
    pool: &PgPool,
    context: &ApplicationContext,
    after: Option<Uuid>,
    query: Option<&str>,
    stopped: Option<bool>,
) -> Result<(Vec<Machine>, Option<Uuid>), Error> {
    let query = query.map(str::trim).filter(|query| !query.is_empty());
    if let Some(query) = query {
        if holds_secret(query) {
            return Err(ValidationError(
                "Search for the ID in the middle of the secret, never for the secret itself.",
            )
            .into());
        }
        if query.chars().count() > 255 || query.chars().any(char::is_control) {
            return Err(ValidationError("Invalid search.").into());
        }
    }
    let anchor: Option<(jiff_sqlx::Timestamp, Uuid)> = match after {
        None => None,
        Some(after) => Some(
            sqlx::query_as(
                "SELECT created_at, id FROM application_machines
                 WHERE application_id = $1 AND id = $2 AND deleted_at IS NULL",
            )
            .bind(context.application_id)
            .bind(after)
            .fetch_optional(pool)
            .await?
            .ok_or(ValidationError("Invalid cursor."))?,
        ),
    };
    let (created, id) = anchor.unzip();
    let rows = sqlx::query_as(machines_where!(
        "AND ($3::uuid IS NULL OR (m.created_at, m.id) < ($2, $3))
             AND ($4::text IS NULL OR strpos(lower(m.name), lower($4)) > 0 OR m.id = $5
                 OR EXISTS (SELECT 1 FROM application_machine_secrets s
                     WHERE s.id = $5 AND s.machine_id = m.id))
             AND ($7::boolean IS NULL OR (m.disabled_at IS NOT NULL) = $7)
         ORDER BY m.created_at DESC, m.id DESC LIMIT $6"
    ))
    .bind(context.application_id)
    .bind(created)
    .bind(id)
    .bind(query)
    .bind(query.and_then(|query| Uuid::parse_str(query).ok()))
    .bind(limit())
    .bind(stopped)
    .fetch_all(pool)
    .await?;
    Ok(page(rows, |row: &Machine| row.id))
}

/// Refuses an ID that is no living machine of this application.
pub(crate) async fn require(
    pool: &PgPool,
    context: &ApplicationContext,
    id: Uuid,
) -> Result<(), Error> {
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM application_machines
             WHERE application_id = $1 AND id = $2 AND deleted_at IS NULL)",
    )
    .bind(context.application_id)
    .bind(id)
    .fetch_one(pool)
    .await?;
    if known {
        Ok(())
    } else {
        Err(service::Error::NotFound.into())
    }
}

/// A machine with its latest 50 secrets, valid ones first, and the networks that used them.
pub(crate) async fn get(
    pool: &PgPool,
    context: &ApplicationContext,
    id: Uuid,
) -> Result<(Machine, Vec<SecretRecord>, Vec<SeenFrom>), Error> {
    let mut tx = service_utils::database::begin(pool).await?;
    let machine = read(&mut tx, context, id).await?;
    let secrets = sqlx::query_as(
        "SELECT s.id, s.created_at, s.expires_at, s.revoked_at,
             (SELECT max(u.last_seen) FROM application_machine_use u WHERE u.secret_id = s.id) AS last_used_at
         FROM application_machine_secrets s WHERE s.machine_id = $1
         ORDER BY s.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > clock_timestamp()) DESC,
             s.created_at DESC, s.id LIMIT 50",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let networks = sqlx::query_as(
        "SELECT secret_id, CASE WHEN family(network) = 4 THEN host(network) ELSE text(network) END AS network,
             first_seen, last_seen, times
         FROM application_machine_use WHERE machine_id = $1 ORDER BY last_seen DESC, id DESC LIMIT 50",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((machine, secrets, networks))
}

/// Adds a machine with its first secret. The context has to require a recent sign-in.
pub(crate) async fn create(
    pool: &PgPool,
    policy: MutationPolicy,
    limit: MaxMachines,
    context: &ApplicationContext,
    name: &str,
    scopes: Scopes,
) -> Result<(Machine, NewSecret), Error> {
    let name = validate_name(name)?;
    let names = validate_scopes(scopes.names)?;
    let mut tx = policy.begin(pool).await?;
    locking::adding_machine(&mut tx, context.application_id).await?;
    if !lock_application(&mut tx, context.application_id).await? {
        return Err(service::Error::NotFound.into());
    }
    authorize_operator(&mut tx, context).await?;
    let machines: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM application_machines WHERE application_id = $1 AND deleted_at IS NULL",
    )
    .bind(context.application_id)
    .fetch_one(&mut *tx)
    .await?;
    if !limit.allows_one_more(machines) {
        return Err(Error::Limit);
    }
    let chosen = choose_scopes(&mut tx, context, &names).await?;
    if !scopes.shared_with_people {
        refuse_shared(&mut tx, &chosen).await?;
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO application_machines (application_id, name, created_by)
         VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(context.application_id)
    .bind(name)
    .bind(context.user_id)
    .fetch_one(&mut *tx)
    .await?;
    add_scopes(&mut tx, context, id, &chosen).await?;
    audit(&mut tx, context, "machine_create", id).await?;
    let secret = add_secret(&mut tx, context, id).await?;
    let machine = read(&mut tx, context, id).await?;
    finish(tx, context).await?;
    Ok((machine, secret))
}

/// Renames, stops or starts a machine. Stopping ends every secret that was not ended yet, also
/// one whose time ran out: a token made with it would count again after the next start.
/// Starting needs a context that requires a recent sign-in.
pub(crate) async fn update(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    id: Uuid,
    change: Change,
) -> Result<Machine, Error> {
    if change.name.is_none() && change.disabled.is_none() {
        return Err(ValidationError("At least one machine field is required.").into());
    }
    let name = change.name.as_deref().map(validate_name).transpose()?;
    let mut tx = policy.begin(pool).await?;
    let before = lock(&mut tx, context, id).await?;
    if let Some(name) = name.filter(|name| *name != before.name) {
        sqlx::query("UPDATE application_machines SET name = $2 WHERE id = $1")
            .bind(id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        // A rename gives nothing and needs no recent sign-in, so repeats don't fill the log.
        record_change(
            &mut tx,
            context.application_id,
            context.user_id,
            "machine_rename",
            id,
        )
        .await?;
    }
    match change.disabled {
        Some(true) if !before.stopped => {
            sqlx::query(
                "UPDATE application_machines SET disabled_at = clock_timestamp() WHERE id = $1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            end_secrets(&mut tx, id).await?;
            audit(&mut tx, context, "machine_stop", id).await?;
        }
        Some(false) if before.stopped => {
            sqlx::query("UPDATE application_machines SET disabled_at = NULL WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            audit(&mut tx, context, "machine_start", id).await?;
        }
        _ => {}
    }
    let machine = read(&mut tx, context, id).await?;
    finish(tx, context).await?;
    Ok(machine)
}

/// Deletes a machine for good and ends its secrets. The row stays, so nobody gets its ID again.
pub(crate) async fn delete(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    id: Uuid,
) -> Result<(), Error> {
    let mut tx = policy.begin(pool).await?;
    lock(&mut tx, context, id).await?;
    sqlx::query(
        "UPDATE application_machines SET disabled_at = COALESCE(disabled_at, clock_timestamp()),
             deleted_at = clock_timestamp() WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    end_secrets(&mut tx, id).await?;
    audit(&mut tx, context, "machine_delete", id).await?;
    finish(tx, context).await?;
    Ok(())
}

/// Replaces the scopes of a machine. Only an added one needs the recent sign-in of `actor`'s
/// session, or the confirmation that people can get it too. Taking one away never does. `expected`
/// are the scopes that the operator saw: a list made from older ones could give back what
/// somebody else took away, so it changes nothing.
pub(crate) async fn replace_scopes(
    pool: &PgPool,
    policy: MutationPolicy,
    actor: Actor,
    application: Uuid,
    id: Uuid,
    expected: Vec<String>,
    scopes: Scopes,
) -> Result<Machine, Error> {
    let names = validate_scopes(scopes.names)?;
    let sensitive = actor.on(application);
    let plain = Actor {
        recent_session: None,
        ..actor
    }
    .on(application);
    let mut tx = policy.begin(pool).await?;
    lock(&mut tx, &plain, id).await?;
    // Locked as in `choose_scopes`, so that each name still means the same scope there. Otherwise one
    // that is deleted and made again in between would be assigned.
    let present: Vec<String> = sqlx::query_scalar(
        "SELECT s.name FROM oauth_scopes s JOIN application_machine_scopes ms ON ms.scope_id = s.id
         WHERE ms.machine_id = $1 ORDER BY s.id FOR KEY SHARE OF s",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    if BTreeSet::from_iter(present) != BTreeSet::from_iter(expected) {
        return Err(Error::ScopesChanged);
    }
    let chosen = choose_scopes(&mut tx, &plain, &names).await?;
    let current: Vec<Uuid> =
        sqlx::query_scalar("SELECT scope_id FROM application_machine_scopes WHERE machine_id = $1")
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
    let added: Vec<Uuid> = chosen
        .iter()
        .filter(|scope| !current.contains(scope))
        .copied()
        .collect();
    if !added.is_empty() {
        if !sensitive.recent_session_holds(&mut tx).await? {
            return Err(service::Error::StaleSession.into());
        }
        if !scopes.shared_with_people {
            refuse_shared(&mut tx, &added).await?;
        }
    }
    if !added.is_empty() || current.len() != chosen.len() {
        sqlx::query(
            "DELETE FROM application_machine_scopes WHERE machine_id = $1 AND scope_id <> ALL($2)",
        )
        .bind(id)
        .bind(&chosen)
        .execute(&mut *tx)
        .await?;
        add_scopes(&mut tx, &plain, id, &added).await?;
        // A trigger sets the time of the change.
        sqlx::query("UPDATE application_machines SET name = name WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        audit(&mut tx, &plain, "machine_scopes", id).await?;
    }
    let machine = read(&mut tx, &plain, id).await?;
    let context = if added.is_empty() { plain } else { sensitive };
    finish(tx, &context).await?;
    Ok(machine)
}

/// Makes a new secret and gives the current one an end. `expected_current` is the current secret
/// that the operator saw, so two at the same time can't replace each other's. The context has to
/// require a recent sign-in.
pub(crate) async fn issue_secret(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    id: Uuid,
    expected_current: Option<Uuid>,
    keep_old_seconds: Option<i64>,
) -> Result<(NewSecret, Option<SecretRecord>), Error> {
    let keep = keep_old_seconds.unwrap_or(KEEP_OLD_DEFAULT);
    if !KEEP_OLD_SECONDS.contains(&keep) {
        return Err(ValidationError(
            "The old secret can stay valid for 900 to 604800 seconds. End it afterwards to stop it at once.",
        )
        .into());
    }
    let mut tx = policy.begin(pool).await?;
    if lock(&mut tx, context, id).await?.stopped {
        return Err(Error::Stopped);
    }
    let valid: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, expires_at IS NULL FROM application_machine_secrets
         WHERE machine_id = $1 AND revoked_at IS NULL
             AND (expires_at IS NULL OR expires_at > clock_timestamp()) ORDER BY id FOR UPDATE",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let current = valid
        .iter()
        .find(|(_, current)| *current)
        .map(|(id, _)| *id);
    if current != expected_current {
        return Err(Error::SecretChanged);
    }
    if valid.len() > 1 {
        return Err(Error::TwoValidSecrets);
    }
    let previous = match current {
        None => None,
        Some(current) => Some(
            sqlx::query_as(
                "UPDATE application_machine_secrets s
                 SET expires_at = clock_timestamp() + $2 * INTERVAL '1 second' WHERE s.id = $1
                 RETURNING s.id, s.created_at, s.expires_at, s.revoked_at,
                     (SELECT max(u.last_seen) FROM application_machine_use u WHERE u.secret_id = s.id)
                         AS last_used_at",
            )
            .bind(current)
            .bind(keep)
            .fetch_one(&mut *tx)
            .await?,
        ),
    };
    let secret = add_secret(&mut tx, context, id).await?;
    finish(tx, context).await?;
    Ok((secret, previous))
}

/// Ends a secret at once, also one whose time already ran out. Repeating it changes nothing.
pub(crate) async fn end_secret(
    pool: &PgPool,
    policy: MutationPolicy,
    context: &ApplicationContext,
    id: Uuid,
    secret: Uuid,
) -> Result<(), Error> {
    let mut tx = policy.begin(pool).await?;
    lock(&mut tx, context, id).await?;
    let ended: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM application_machine_secrets
         WHERE id = $1 AND machine_id = $2 FOR UPDATE",
    )
    .bind(secret)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(service::Error::NotFound)?;
    if !ended {
        sqlx::query(
            "UPDATE application_machine_secrets SET revoked_at = clock_timestamp() WHERE id = $1",
        )
        .bind(secret)
        .execute(&mut *tx)
        .await?;
        audit(&mut tx, context, "machine_secret_revoke", secret).await?;
    }
    finish(tx, context).await?;
    Ok(())
}

/// What a change has to know about the locked machine.
struct Locked {
    name: String,
    stopped: bool,
}

/// Takes the locks of a change and then checks the operator. The machine has to belong to the
/// application of the context, so an ID of another one is `NotFound` and waits for nothing.
async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    id: Uuid,
) -> Result<Locked, Error> {
    if !locking::lock_owned_machine(tx, context.application_id, id).await?
        || !lock_application(tx, context.application_id).await?
    {
        return Err(service::Error::NotFound.into());
    }
    let (name, stopped) = sqlx::query_as(
        "SELECT name, disabled_at IS NOT NULL FROM application_machines
         WHERE application_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(context.application_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(service::Error::NotFound)?;
    authorize_operator(tx, context).await?;
    Ok(Locked { name, stopped })
}

async fn read(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    id: Uuid,
) -> Result<Machine, Error> {
    Ok(sqlx::query_as(machines_where!("AND m.id = $2"))
        .bind(context.application_id)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(service::Error::NotFound)?)
}

/// Accepts only scopes that an application defines itself, each one once.
fn validate_scopes(names: Vec<String>) -> Result<Vec<String>, ValidationError> {
    OAuthScope::validate_list(names)?
        .into_iter()
        .map(|scope| {
            Ok(ApplicationScope::parse(scope.as_str().to_owned())?
                .as_str()
                .to_owned())
        })
        .collect()
}

/// Finds the scopes in the application and keeps them from being deleted until the commit. They
/// are locked by ID before anything that hangs on them, as for clients.
async fn choose_scopes(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    names: &[String],
) -> Result<Vec<Uuid>, Error> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM oauth_scopes
         WHERE application_id = $1 AND kind = 'application' AND name = ANY($2)
         ORDER BY id FOR KEY SHARE",
    )
    .bind(context.application_id)
    .bind(names)
    .fetch_all(&mut **tx)
    .await?;
    if ids.len() != names.len() {
        return Err(ValidationError("Unknown application OAuth scope.").into());
    }
    Ok(ids)
}

/// Guards against a mistake: an API that looks only at the scope takes the machine for a person.
/// It is not a security boundary, because a client can get the scope later.
async fn refuse_shared(tx: &mut Transaction<'_, Postgres>, scopes: &[Uuid]) -> Result<(), Error> {
    let shared: Vec<String> = sqlx::query_scalar(
        "SELECT s.name FROM oauth_scopes s WHERE s.id = ANY($1) AND EXISTS (
             SELECT 1 FROM oauth_client_scopes cs JOIN oauth_clients c ON c.id = cs.client_id
             WHERE cs.scope_id = s.id AND c.deleted_at IS NULL) ORDER BY s.name",
    )
    .bind(scopes)
    .fetch_all(&mut **tx)
    .await?;
    if shared.is_empty() {
        Ok(())
    } else {
        Err(Error::SharedWithPeople(shared))
    }
}

async fn add_scopes(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    id: Uuid,
    scopes: &[Uuid],
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO application_machine_scopes (machine_id, application_id, scope_id)
         SELECT $1, $2, scope FROM unnest($3::uuid[]) scope ORDER BY scope",
    )
    .bind(id)
    .bind(context.application_id)
    .bind(scopes)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Stores a fresh secret as the current one. A trigger refuses it for a stopped machine and next
/// to two valid ones.
async fn add_secret(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    id: Uuid,
) -> Result<NewSecret, Error> {
    let secret = generate()?;
    let record = sqlx::query_as(
        "INSERT INTO application_machine_secrets (id, machine_id, secret_hash) VALUES ($1, $2, $3)
         RETURNING id, created_at, expires_at, revoked_at, NULL::timestamptz AS last_used_at",
    )
    .bind(secret.id)
    .bind(id)
    .bind(secret.digest.as_slice())
    .fetch_one(&mut **tx)
    .await?;
    audit(tx, context, "machine_secret_create", secret.id).await?;
    Ok(NewSecret {
        record,
        text: secret.text,
    })
}

async fn end_secrets(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<(), Error> {
    sqlx::query(
        "UPDATE application_machine_secrets SET revoked_at = clock_timestamp()
         WHERE machine_id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Every change that gives or takes access is kept, however quickly they follow each other.
async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    context: &ApplicationContext,
    action: &'static str,
    target: Uuid,
) -> Result<(), Error> {
    record_transition(tx, context.application_id, context.user_id, action, target).await?;
    Ok(())
}
