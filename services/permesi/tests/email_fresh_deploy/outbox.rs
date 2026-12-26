//! Administrator observations of the shared outbox, schema and grants.
//!
//! Flow Overview: capture rows, counts and a catalog digest before and after an
//! operator action, then compare only what the action must preserve. Digests hide
//! addresses and payload bytes, so nothing here can leak a capability into a log.

use anyhow::{Result, ensure};
use sha2::{Digest as _, Sha256};
use sqlx::{Executor, PgConnection, PgPool, Postgres, Row as _};
use std::fmt::Write as _;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Row {
    id: String,
    purpose: String,
    status: String,
    attempts: i64,
    claim: Option<String>,
    live: bool,
    message_id: String,
    deliver_by: String,
    payload: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Rows(Vec<Row>);

impl Rows {
    /// Reads every job in a stable order; the payload is reduced to its digest.
    pub(super) async fn observe(pool: &PgPool) -> Result<Self> {
        let rows = sqlx::query(
            "SELECT id::text AS id, purpose, status::text AS status, attempts, claim_id::text AS claim,
                    COALESCE(claim_expires_at > clock_timestamp(), false) AS live,
                    message_id, deliver_by::text AS deliver_by,
                    encode(sha256(sealed_payload), 'hex') AS payload
             FROM email_outbox ORDER BY id",
        )
        .fetch_all(pool)
        .await
        .map_err(|_| anyhow::anyhow!("Cannot observe owned outbox state"))?;
        rows.iter()
            .map(|row| {
                Ok(Row {
                    id: row.try_get("id")?,
                    purpose: row.try_get("purpose")?,
                    status: row.try_get("status")?,
                    attempts: row.try_get("attempts")?,
                    claim: row.try_get("claim")?,
                    live: row.try_get("live")?,
                    message_id: row.try_get("message_id")?,
                    deliver_by: row.try_get("deliver_by")?,
                    payload: row.try_get("payload")?,
                })
            })
            .collect::<Result<_>>()
            .map(Self)
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    /// Jobs still holding their sealed payload for delivery.
    pub(super) fn pending(&self) -> usize {
        self.0
            .iter()
            .filter(|row| row.status == "pending" && row.payload.is_some())
            .count()
    }

    pub(super) fn sent(&self) -> usize {
        self.0.iter().filter(|row| row.status == "sent").count()
    }

    /// Jobs under an unexpired lease; the lease belongs to a worker mid-attempt.
    pub(super) fn live_leases(&self) -> usize {
        self.0.iter().filter(|row| row.live).count()
    }

    /// A pending job whose real attempt already failed and released its lease.
    pub(super) fn has_failed_attempt(&self) -> bool {
        self.0
            .iter()
            .any(|row| row.status == "pending" && row.attempts > 0 && row.claim.is_none())
    }

    pub(super) fn attempts(&self) -> i64 {
        self.0.iter().map(|row| row.attempts).sum()
    }

    /// Digest of each job's identity: id, purpose, Message-ID and delivery deadline.
    pub(super) fn identity(&self) -> String {
        digest(self.0.iter().map(|row| {
            format!(
                "{}|{}|{}|{}",
                row.id, row.purpose, row.message_id, row.deliver_by
            )
        }))
    }

    /// Digest of the sealed payload of every job that still has one.
    pub(super) fn payloads(&self) -> String {
        digest(self.0.iter().filter_map(|row| {
            row.payload
                .as_ref()
                .map(|payload| format!("{}|{payload}", row.id))
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Counts {
    users: i64,
    jobs: i64,
    verifiers: i64,
    resets: i64,
    policy: i64,
    pub(super) slots: i64,
}

impl Counts {
    pub(super) async fn observe(pool: &PgPool) -> Result<Self> {
        let row = sqlx::query(
            "SELECT (SELECT count(*) FROM users) AS users,
                    (SELECT count(*) FROM email_outbox) AS jobs,
                    (SELECT count(*) FROM email_verification_tokens) AS verifiers,
                    (SELECT count(*) FROM password_reset_tokens) AS resets,
                    (SELECT count(*) FROM email_outbox_policy) AS policy,
                    (SELECT count(*) FROM email_outbox_slot) AS slots",
        )
        .fetch_one(pool)
        .await
        .map_err(|_| anyhow::anyhow!("Cannot count owned rows"))?;
        Ok(Self {
            users: row.try_get("users")?,
            jobs: row.try_get("jobs")?,
            verifiers: row.try_get("verifiers")?,
            resets: row.try_get("resets")?,
            policy: row.try_get("policy")?,
            slots: row.try_get("slots")?,
        })
    }

    /// No account, job, capability or policy exists yet; only the canonical slot table is filled.
    pub(super) fn is_fresh(&self) -> bool {
        self.users + self.jobs + self.verifiers + self.resets + self.policy == 0
    }
}

/// Digest of the public schema's columns, indexes, triggers, routines and every ACL.
pub(super) async fn schema_digest<'e, E>(database: E) -> Result<String>
where
    E: Executor<'e, Database = Postgres>,
{
    let lines: Vec<String> = sqlx::query_scalar(
        "SELECT line FROM (
            SELECT format('col %s.%s %s %s', table_name, column_name, data_type, is_nullable) AS line
              FROM information_schema.columns WHERE table_schema = 'public'
            UNION ALL SELECT 'idx ' || indexdef FROM pg_indexes WHERE schemaname = 'public'
            UNION ALL SELECT 'trg ' || pg_get_triggerdef(t.oid)
              FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
              WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal
            UNION ALL SELECT 'fn ' || pg_get_functiondef(p.oid)
              FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f'
            UNION ALL SELECT format('acl %s %s', c.relname, coalesce(c.relacl::text, ''))
              FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'S')
            UNION ALL SELECT format('col-acl %s.%s %s', c.relname, a.attname, a.attacl::text)
              FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
              WHERE c.relnamespace = 'public'::regnamespace AND a.attacl IS NOT NULL
         ) s ORDER BY line",
    )
    .fetch_all(database)
    .await
    .map_err(|_| anyhow::anyhow!("Cannot read the owned schema catalog"))?;
    Ok(digest(lines))
}

/// Count and content digest of every row in one fixed table of a synthetic schema.
pub(super) async fn rows_of(connection: &mut PgConnection, table: &'static str) -> Result<String> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*)::text || ' ' || md5(coalesce(string_agg(to_jsonb(t)::text, ',' ORDER BY to_jsonb(t)::text), ''))
         FROM {table} t"
    )))
    .fetch_one(connection)
    .await
    .map_err(|_| anyhow::anyhow!("Cannot read a synthetic table"))
}

/// Requires the least-privilege runtime role the canonical SQL defines for the outbox.
pub(super) async fn assert_runtime_grants(pool: &PgPool) -> Result<()> {
    let sound: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('permesi_runtime', 'email_outbox', 'SELECT')
            AND has_table_privilege('permesi_runtime', 'email_outbox', 'INSERT')
            AND has_table_privilege('permesi_runtime', 'email_outbox', 'DELETE')
            AND NOT has_table_privilege('permesi_runtime', 'email_outbox', 'TRUNCATE')
            AND has_table_privilege('permesi_runtime', 'email_outbox_policy', 'INSERT')
            AND NOT has_table_privilege('permesi_runtime', 'email_outbox_policy', 'UPDATE')
            AND has_column_privilege('permesi_runtime', 'email_outbox_slot', 'holder', 'UPDATE')
            AND NOT has_table_privilege('permesi_runtime', 'email_outbox_slot', 'INSERT')
            AND has_table_privilege('permesi_runtime', 'password_reset_tokens', 'INSERT')
            AND has_function_privilege('permesi_runtime', 'reserve_email_slots(boolean)', 'EXECUTE')
            AND NOT has_schema_privilege('permesi_runtime', 'public', 'CREATE')
            AND NOT (SELECT rolcanlogin OR rolsuper OR rolcreaterole
                     FROM pg_roles WHERE rolname = 'permesi_runtime')",
    )
    .fetch_one(pool)
    .await
    .map_err(|_| anyhow::anyhow!("Cannot inspect runtime grants"))?;
    ensure!(
        sound,
        "Runtime grants differ from the canonical least privilege"
    );
    Ok(())
}

/// Hex SHA-256 over the lines, in the order given.
pub(super) fn digest(lines: impl IntoIterator<Item = String>) -> String {
    let mut hash = Sha256::new();
    for line in lines {
        hash.update(line.as_bytes());
        hash.update(b"\n");
    }
    hex(&hash.finalize())
}

/// Lowercase hexadecimal rendering of a digest.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}
