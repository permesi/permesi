//! Transaction-scoped client coordination shared by authorization and management.
//!
//! Flow Overview: readers acquire a shared PostgreSQL advisory lock before authority
//! row locks; writers check application ownership before acquiring the exclusive lock. Unlike overlapping
//! row-share holders, queued advisory writers prevent later readers from bypassing
//! revocation. Row locks still protect application and client state. The stable
//! domain-separated key of a client or machine works across replicas; collisions only serialize
//! unrelated ones and confer no authority.

use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Key domain of machines, for tokens and for changes.
const MACHINE: &[u8] = b"permesi/oauth/machine-authority/v1\0";

/// Bounds each lock attempt and entire statement, without changing session-wide policy.
pub(crate) async fn deadline(
    tx: &mut Transaction<'_, Postgres>,
    timeout_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT set_config('lock_timeout',$1,true),set_config('statement_timeout',$1,true)",
    )
    .bind(format!("{timeout_ms}ms"))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Checks immutable application ownership before joining a client's exclusive queue.
/// The caller must resolve the operator's permissions and recheck the locked row afterward.
/// Foreign or deleted registrations return false without touching another application's lock.
pub(crate) async fn lock_owned_client(
    tx: &mut Transaction<'_, Postgres>,
    application: Uuid,
    public_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let owned: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM oauth_clients WHERE application_id=$1 AND client_id=$2 AND deleted_at IS NULL)")
        .bind(application).bind(public_id).fetch_one(&mut **tx).await?;
    if owned {
        client(tx, public_id, true).await?;
    }
    Ok(owned)
}

/// As [`lock_owned_client`], for a machine. It has a key domain of its own.
pub(crate) async fn lock_owned_machine(
    tx: &mut Transaction<'_, Postgres>,
    application: Uuid,
    id: Uuid,
) -> Result<bool, sqlx::Error> {
    let owned: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM application_machines WHERE application_id=$1 AND id=$2 AND deleted_at IS NULL)")
        .bind(application).bind(id).fetch_one(&mut **tx).await?;
    if owned {
        advisory(tx, MACHINE, id, true).await?;
    }
    Ok(owned)
}

/// Keeps every change of a machine out until the caller's transaction ends. Tokens of the same machine
/// share it. Like [`client`], it grants nothing; the state has to be read after it.
pub(crate) async fn machine(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<(), sqlx::Error> {
    advisory(tx, MACHINE, id, false).await
}

/// Makes transactions that add a machine to one application wait for each other until they end, so
/// each counts what the one before it added. It comes before every other lock, and nothing that
/// signs people in or issues tokens takes it.
pub(crate) async fn adding_machine(
    tx: &mut Transaction<'_, Postgres>,
    application: Uuid,
) -> Result<(), sqlx::Error> {
    advisory(
        tx,
        b"permesi/oauth/machine-creation/v1\0",
        application,
        true,
    )
    .await
}

/// Coordinates current-client authority until the caller's transaction finishes.
/// This lock grants no permission; all client and application predicates must still be checked.
pub(crate) async fn client(
    tx: &mut Transaction<'_, Postgres>,
    public_id: Uuid,
    exclusive: bool,
) -> Result<(), sqlx::Error> {
    advisory(
        tx,
        b"permesi/oauth/client-authority/v1\0",
        public_id,
        exclusive,
    )
    .await
}

/// Derives the key from the domain and the ID, so a client and a machine never share one.
async fn advisory(
    tx: &mut Transaction<'_, Postgres>,
    domain: &[u8],
    id: Uuid,
    exclusive: bool,
) -> Result<(), sqlx::Error> {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(id.as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0; 8];
    for (target, source) in bytes.iter_mut().zip(digest.iter()) {
        *target = *source;
    }
    let query = if exclusive {
        "SELECT pg_advisory_xact_lock($1)"
    } else {
        "SELECT pg_advisory_xact_lock_shared($1)"
    };
    sqlx::query(query)
        .bind(i64::from_be_bytes(bytes))
        .execute(&mut **tx)
        .await?;
    Ok(())
}
