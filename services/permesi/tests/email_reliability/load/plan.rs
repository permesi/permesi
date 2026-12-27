//! Query and index plans of the worker's normal due path on a plausible dataset.
//!
//! Flow Overview: take the claim statement from the product source, so the plan is for
//! the text the worker runs (PostgreSQL's statement counters confirm the same query
//! fingerprint ran under the service roles). In one rolled-back transaction, fill
//! `email_outbox` to the retention limit, run `ANALYZE`, then take the generic plan and one
//! executed plan with buffers. Only node types, relation and index names, row counts
//! and buffer counts leave this module: never a filter, condition, bind value or
//! literal, so a plan cannot leak a recipient or identifier.

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};

const SOURCE: &str = include_str!("../../../src/api/email/storage.rs");
const TERMINAL_ROWS: i64 = 20_000;
const BACKOFF_ROWS: i64 = 5_000;
const LEASED_ROWS: i64 = 50;
const DUE_ROWS: i64 = 100;
/// A single claim must touch only a handful of pages; a scan of this table would read hundreds.
pub(super) const BUFFER_LIMIT: i64 = 100;

const EXPLAIN: &str = "
CREATE FUNCTION pg_temp.explain_json(q text) RETURNS text
LANGUAGE plpgsql AS $$
DECLARE plan json;
BEGIN
    EXECUTE q INTO plan;
    RETURN plan::text;
END $$";
const GENERIC: &str =
    "EXPLAIN (FORMAT JSON) EXECUTE claim_stmt(gen_random_uuid(), 150, 'verify_email')";
const EXECUTED: &str = "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE claim_stmt(gen_random_uuid(), 150, 'verify_email')";

/// The worker's claim statement exactly as written in the product source.
pub(super) fn claim_sql() -> Result<String> {
    let start = SOURCE
        .find("\"WITH candidate AS (")
        .context("Claim statement not found in the product source")?
        + 1;
    let tail = &SOURCE[start..];
    Ok(tail[..tail.find('"').context("Unterminated claim statement")?].to_owned())
}

/// Obtains PostgreSQL's query ID for the worker's SQL with its actual bind types.
/// Runtime role counters for this ID cover claims that finish between session samples.
pub(super) async fn identify_claim(pool: &PgPool, claim: &str) -> Result<i64> {
    sqlx::query("CREATE EXTENSION pg_stat_statements")
        .execute(pool)
        .await?;
    let lines: Vec<String> =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN (VERBOSE) {claim}")))
            .bind(uuid::Uuid::nil())
            .bind(150_i64)
            .bind("verify_email")
            .fetch_all(pool)
            .await?;
    lines
        .iter()
        .find_map(|line| line.strip_prefix("Query Identifier: "))
        .context("PostgreSQL did not fingerprint the worker claim")?
        .parse()
        .context("Invalid PostgreSQL query identifier")
}

pub(super) struct Plans {
    pub(super) generic: Vec<Value>,
    pub(super) executed: Vec<Value>,
    inactive: Vec<Value>,
    rows: i64,
}

impl Plans {
    /// No sequential scan of the outbox, and the due partial index drives the claim.
    fn uses_due_index(plan: &[Value]) -> bool {
        plan.iter().all(|n| {
            !(n["relation"] == "email_outbox"
                && n["node"]
                    .as_str()
                    .is_some_and(|t| t.starts_with("Seq Scan")))
        }) && plan
            .iter()
            .any(|n| n["index"] == "email_outbox_claim_idx" && n["index_condition"] == true)
    }

    /// Bound the full updating statement, including its claim and all index maintenance.
    pub(super) fn bounded(&self) -> bool {
        Self::uses_due_index(&self.generic)
            && Self::uses_due_index(&self.executed)
            && buffers(&self.executed).is_some_and(|n| n <= BUFFER_LIMIT)
    }

    /// An idle poll must find zero rows without walking the entire backed-off or leased queue.
    pub(super) fn inactive_bounded(&self) -> bool {
        Self::uses_due_index(&self.inactive)
            && self
                .inactive
                .first()
                .and_then(|r| r["actual_rows"].as_f64())
                == Some(0.0)
            && buffers(&self.inactive).is_some_and(|n| n <= BUFFER_LIMIT)
    }

    pub(super) fn json(&self) -> Value {
        json!({
            "method": "prepared claim after ANALYZE on the post-drain table; generic then executed with BUFFERS. Independent inactive control after transactional truncation and reseeding. All changes roll back; structure only",
            "dataset": {"rows": self.rows, "terminal_retained": TERMINAL_ROWS, "pending_in_backoff": BACKOFF_ROWS, "live_leases": LEASED_ROWS, "due": DUE_ROWS},
            "generic_plan": self.generic, "executed_plan": self.executed,
            "executed_shared_buffers": buffers(&self.executed),
            "inactive_dataset": {"terminal_retained": TERMINAL_ROWS, "pending_in_backoff": BACKOFF_ROWS, "live_leases": LEASED_ROWS, "due": 0},
            "inactive_executed_plan": self.inactive, "inactive_shared_buffers": buffers(&self.inactive), "buffer_limit": BUFFER_LIMIT,
        })
    }
}

/// Builds the dataset, plans the claim and rolls everything back.
pub(super) async fn capture(pool: &PgPool, claim: &str) -> Result<Plans> {
    let mut tx = pool
        .begin()
        .await
        .context("Cannot open the plan transaction")?;
    seed(&mut tx, DUE_ROWS).await?;
    sqlx::query(EXPLAIN).execute(&mut *tx).await?;
    // The statement is the product's own compile-time literal, never user input.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "PREPARE claim_stmt(uuid, bigint, text) AS {claim}"
    )))
    .execute(&mut *tx)
    .await
    .context("Cannot prepare the claim statement")?;
    sqlx::query("SET LOCAL plan_cache_mode = force_generic_plan")
        .execute(&mut *tx)
        .await?;
    let generic = explain(&mut tx, GENERIC).await?;
    sqlx::query("SET LOCAL plan_cache_mode = force_custom_plan")
        .execute(&mut *tx)
        .await?;
    let executed = explain(&mut tx, EXECUTED).await?;
    // Preserve the first plan's real post-drain heap and index history. The empty-poll
    // control needs independent relation storage; both the queue and its referencing
    // slot table are restored when this fixture-owned transaction rolls back.
    sqlx::query("TRUNCATE email_outbox_slot, email_outbox")
        .execute(&mut *tx)
        .await?;
    seed(&mut tx, 0).await?;
    let inactive = explain(&mut tx, EXECUTED).await?;
    tx.rollback()
        .await
        .context("Cannot discard the plan dataset")?;
    ensure!(!generic.is_empty() && !executed.is_empty(), "Empty plan");
    Ok(Plans {
        generic,
        executed,
        inactive,
        rows: TERMINAL_ROWS + BACKOFF_ROWS + LEASED_ROWS + DUE_ROWS,
    })
}

/// Seed the same retained, deferred and leased rows for both controls, then analyze.
async fn seed(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, due: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO email_outbox(id, to_email, purpose, user_id, user_revision, deliver_by,
                message_id, status, attempts, outcome, created_at, terminal_at)
         SELECT gen_random_uuid(), 'plan-' || n || '@permesi.test', 'verify_email',
                gen_random_uuid(), gen_random_uuid(), now() - interval '1 day',
                '<' || gen_random_uuid() || '@permesi.test>', 'sent', 1, 'smtp_accepted',
                now() - interval '2 days', now() - interval '1 day'
         FROM generate_series(1, $1) n",
    )
    .bind(TERMINAL_ROWS)
    .execute(&mut **tx)
    .await
    .context("Cannot add the retained dataset")?;
    sqlx::query(
        "INSERT INTO email_outbox(id, to_email, purpose, user_id, user_revision, verification_id,
                deliver_by, message_id, sealed_payload, key_id, created_at, next_attempt_at,
                claim_id, claim_expires_at)
         SELECT gen_random_uuid(), 'pend-' || n || '@permesi.test', 'verify_email',
                gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), now() + interval '10 minutes',
                '<' || gen_random_uuid() || '@permesi.test>', decode(repeat('ab', 64), 'hex'),
                'fixture', now() - interval '5 minutes',
                CASE WHEN n <= $1 THEN now() + interval '20 minutes'
                     ELSE now() - interval '1 minute' END,
                CASE WHEN n > $1 AND n <= $1 + $2 THEN gen_random_uuid() END,
                CASE WHEN n > $1 AND n <= $1 + $2 THEN now() + interval '2 minutes' END
         FROM generate_series(1, $1 + $2 + $3) n",
    )
    .bind(BACKOFF_ROWS)
    .bind(LEASED_ROWS)
    .bind(due)
    .execute(&mut **tx)
    .await
    .context("Cannot add the pending dataset")?;
    sqlx::query("ANALYZE email_outbox")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Count shared buffer accesses across the whole executed claim, including heap and indexes.
fn buffers(plan: &[Value]) -> Option<i64> {
    let root = plan.first()?;
    root.get("shared_hit")?
        .as_i64()?
        .checked_add(root.get("shared_read")?.as_i64()?)
}

async fn explain(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    statement: &str,
) -> Result<Vec<Value>> {
    let text: String = sqlx::query("SELECT pg_temp.explain_json($1) AS plan")
        .bind(statement)
        .fetch_one(&mut **tx)
        .await
        .context("Cannot plan the claim statement")?
        .try_get("plan")?;
    let parsed: Value = serde_json::from_str(&text)?;
    let mut nodes = Vec::new();
    let root = parsed
        .get(0)
        .and_then(|plan| plan.get("Plan"))
        .context("Plan has no root node")?;
    flatten(root, &mut nodes);
    Ok(nodes)
}

/// Keeps structure and counters only; filters, conditions and output lists are dropped.
fn flatten(node: &Value, out: &mut Vec<Value>) {
    out.push(json!({
        "node": node["Node Type"], "relation": node["Relation Name"], "index": node["Index Name"],
        "plan_rows": node["Plan Rows"], "actual_rows": node["Actual Rows"],
        "loops": node["Actual Loops"], "index_condition": node.get("Index Cond").is_some(),
        "shared_hit": node["Shared Hit Blocks"], "shared_read": node["Shared Read Blocks"],
    }));
    for child in node["Plans"].as_array().into_iter().flatten() {
        flatten(child, out);
    }
}
