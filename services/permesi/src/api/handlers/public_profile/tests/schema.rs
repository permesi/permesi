//! The service refuses to start on a database that lacks what public profiles need.

use super::{super::schema::verify_schema, *};

pub(super) async fn assert_startup_schema_checks(
    postgres: &test_support::postgres::PostgresContainer,
    pool: &PgPool,
) -> Result<()> {
    // Startup schema verifier rejects replica-only or disabled deletion triggers,
    // missing grants and missing tables.
    sqlx::query("ALTER TABLE user_avatars ENABLE REPLICA TRIGGER trg_enqueue_s3_avatar_deletions")
        .execute(pool)
        .await?;
    let replica_trigger_err = verify_schema(pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject replica-only trigger"))?;
    assert!(
        replica_trigger_err
            .to_string()
            .contains("trg_enqueue_s3_avatar_deletions")
    );
    sqlx::query("ALTER TABLE user_avatars DISABLE TRIGGER trg_enqueue_s3_avatar_deletions")
        .execute(pool)
        .await?;
    let trigger_err = verify_schema(pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject disabled deletion trigger"))?;
    assert!(
        trigger_err
            .to_string()
            .contains("trg_enqueue_s3_avatar_deletions")
    );
    sqlx::query("ALTER TABLE user_avatars ENABLE TRIGGER trg_enqueue_s3_avatar_deletions")
        .execute(pool)
        .await?;

    // Startup schema verifier rejects missing runtime grants and missing tables.
    sqlx::query("CREATE ROLE restricted_runtime LOGIN PASSWORD 'test_pass'")
        .execute(pool)
        .await?;
    let restricted_dsn = postgres
        .admin_dsn()
        .replace("postgres:postgres@", "restricted_runtime:test_pass@");
    let restricted_pool = PgPool::connect(&restricted_dsn).await?;
    let grant_err = verify_schema(&restricted_pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject missing grants"))?;
    assert!(
        grant_err
            .to_string()
            .contains("SELECT ON user_public_profiles")
    );
    restricted_pool.close().await;

    sqlx::query("ALTER FUNCTION user_images_enabled() RENAME TO user_images_lost")
        .execute(pool)
        .await?;
    let switch_err = verify_schema(pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject an unreadable switch"))?;
    assert!(switch_err.to_string().contains("user image switch"));
    sqlx::query("ALTER FUNCTION user_images_lost() RENAME TO user_images_enabled")
        .execute(pool)
        .await?;

    sqlx::query("DROP TABLE avatar_storage_deletions")
        .execute(pool)
        .await?;
    let missing_err = verify_schema(pool)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("verify_schema must reject missing deletion queue"))?;
    assert!(missing_err.to_string().contains("avatar_storage_deletions"));
    Ok(())
}
