//! Checks at startup that the database has everything of public profiles and avatars: tables,
//! columns, the trigger that queues replaced images for deletion, and the rights of the runtime role.
//!
//! A service that started without one of them would fail at the first request that needs it, or leave
//! removed images in the bucket. So it refuses to start and names the script to apply.

use super::{moderation, switch};
use sqlx::PgPool;
use uuid::Uuid;

/// Refuses to start when the connected role cannot read the switch or the blocks: every image
/// and upload depends on it, and a table check alone misses a lost function or grant.
async fn verify_image_switch(pool: &PgPool) -> anyhow::Result<()> {
    let readable = async {
        switch::user_images_enabled(pool).await?;
        moderation::uploads_allowed(pool, Uuid::nil()).await?;
        moderation::image_blocked(pool, "").await
    };
    readable.await.map_err(|err| {
        anyhow::anyhow!(
            "Cannot read the user image switch or image blocks: {err}. Stop permesi and apply db/sql/upgrade_permesi.sql as openbao_permesi."
        )
    })?;
    Ok(())
}

/// Tables, privileges of the runtime role and later columns this version needs.
const REQUIRED_TABLES: [(&str, &[&str], &[&str]); 9] = [
    (
        "user_public_profiles",
        &["SELECT", "INSERT", "UPDATE"],
        &["ssh_keys_public", "gpg_keys_public"],
    ),
    (
        "username_reservations",
        &["SELECT", "INSERT", "UPDATE", "DELETE"],
        &[],
    ),
    (
        "user_avatars",
        &["SELECT", "INSERT", "UPDATE", "DELETE"],
        &["storage_key_prefix", "width", "height"],
    ),
    (
        "avatar_storage_deletions",
        &["SELECT", "INSERT", "UPDATE", "DELETE"],
        &[
            "storage_key_prefix",
            "next_attempt_at",
            "claim_id",
            "claim_expires_at",
            "attempts",
        ],
    ),
    (
        "user_image_switch_events",
        &["SELECT", "INSERT"],
        &["actor_id", "enabled"],
    ),
    (
        "avatar_moderation_events",
        &["SELECT", "INSERT"],
        &[
            "actor_id",
            "target_id",
            "action",
            "reason",
            "image_sha256",
            "storage_key_prefix",
            "block_image",
            "created_at",
        ],
    ),
    ("user_public_keys", &["SELECT", "INSERT", "DELETE"], &[]),
    (
        "public_key_audit_log",
        &["SELECT", "INSERT"],
        &["action", "kind", "fingerprint", "ip_address"],
    ),
    (
        "username_withdrawal_events",
        &["SELECT", "INSERT"],
        &[
            "actor_id",
            "target_id",
            "username",
            "reason",
            "hold_days",
            "previous_holder_may_reclaim",
            "created_at",
        ],
    ),
];

/// Verifies at startup that the public identity schema is complete and that the connected
/// runtime role holds the required privileges.
pub(crate) async fn verify_schema(pool: &PgPool) -> anyhow::Result<()> {
    let mut missing_tables = Vec::new();
    let mut missing_columns = Vec::new();
    let mut missing_grants = Vec::new();
    for (table, privileges, columns) in REQUIRED_TABLES {
        verify_table_schema(
            pool,
            table,
            privileges,
            columns,
            &mut missing_tables,
            &mut missing_columns,
            &mut missing_grants,
        )
        .await?;
    }
    if !missing_tables.is_empty() {
        anyhow::bail!(
            "Missing required public identity database table(s): {}. Stop permesi and apply db/sql/upgrade_permesi.sql as openbao_permesi.",
            missing_tables.join(", ")
        );
    }
    if !missing_columns.is_empty() {
        anyhow::bail!(
            "Outdated public identity schema; missing column(s): {}. Stop permesi and apply db/sql/upgrade_permesi.sql as openbao_permesi.",
            missing_columns.join(", ")
        );
    }
    if !missing_grants.is_empty() {
        anyhow::bail!(
            "Missing required runtime privilege(s) on public identity tables: {}. Stop permesi and apply db/sql/upgrade_permesi.sql as openbao_permesi.",
            missing_grants.join(", ")
        );
    }
    verify_image_switch(pool).await?;
    verify_deletion_trigger(pool).await
}

/// Without this trigger, replaced and deleted images would stay in the bucket.
async fn verify_deletion_trigger(pool: &PgPool) -> anyhow::Result<()> {
    let trigger_enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM pg_catalog.pg_trigger
            WHERE tgrelid = to_regclass('public.user_avatars')
              AND tgname = 'trg_enqueue_s3_avatar_deletions'
              AND NOT tgisinternal
              AND CASE current_setting('session_replication_role')
                  WHEN 'replica' THEN tgenabled IN ('R', 'A')
                  WHEN 'local' THEN FALSE
                  ELSE tgenabled IN ('O', 'A')
              END
        )",
    )
    .fetch_one(pool)
    .await
    .map_err(|err| anyhow::anyhow!("Failed checking avatar deletion trigger: {err}"))?;
    if !trigger_enabled {
        anyhow::bail!(
            "Missing or inactive trigger trg_enqueue_s3_avatar_deletions on public.user_avatars for the current session replication role. Stop permesi and apply db/sql/upgrade_permesi.sql as openbao_permesi."
        );
    }
    Ok(())
}

async fn verify_table_schema(
    pool: &PgPool,
    table: &'static str,
    privileges: &[&str],
    columns: &[&str],
    missing_tables: &mut Vec<&'static str>,
    missing_columns: &mut Vec<String>,
    missing_grants: &mut Vec<String>,
) -> anyhow::Result<()> {
    let qualified = format!("public.{table}");
    let present: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(&qualified)
        .fetch_one(pool)
        .await
        .map_err(|err| anyhow::anyhow!("Failed checking public identity schema: {err}"))?;
    if !present {
        missing_tables.push(table);
        return Ok(());
    }
    for column in columns {
        let has_col: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM pg_catalog.pg_attribute
                WHERE attrelid = to_regclass($1)
                  AND attname = $2
                  AND attnum > 0
                  AND NOT attisdropped
            )",
        )
        .bind(&qualified)
        .bind(column)
        .fetch_one(pool)
        .await
        .map_err(|err| anyhow::anyhow!("Failed checking {table}.{column}: {err}"))?;
        if !has_col {
            missing_columns.push(format!("{table}.{column}"));
        }
    }
    for priv_name in privileges {
        let allowed: bool = sqlx::query_scalar("SELECT has_table_privilege(current_user, $1, $2)")
            .bind(&qualified)
            .bind(priv_name)
            .fetch_one(pool)
            .await
            .map_err(|err| {
                anyhow::anyhow!("Failed checking {priv_name} privilege on {qualified}: {err}")
            })?;
        if !allowed {
            missing_grants.push(format!("{priv_name} ON {table}"));
        }
    }
    Ok(())
}
