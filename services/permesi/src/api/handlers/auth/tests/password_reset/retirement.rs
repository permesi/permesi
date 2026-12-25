//! Account-locked writers retire only their own reset authority. Keep a same-user
//! verification job and another user's reset job in flight as controls.
use super::*;

/// Two finish calls must both reach the held identity before either can commit.
/// The timeout bounds failure; observed database blockers, not elapsed time, release the lock.
pub(super) async fn competing_finishes(
    f: &Fixture,
    body: &Value,
) -> Result<axum::response::Response> {
    let mut hold = f.db.pool.begin().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid() FROM users WHERE id=$1 FOR UPDATE")
        .bind(f.user)
        .fetch_one(&mut *hold)
        .await?;
    let release = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                // A later tuple locker can wait on the first waiter rather than on us directly.
                let count: i64 = sqlx::query_scalar(
                    "WITH RECURSIVE blocked(pid) AS (
                        SELECT $1::int UNION SELECT a.pid FROM pg_stat_activity a
                        JOIN blocked b ON b.pid=ANY(pg_blocking_pids(a.pid))
                     ) SELECT count(*) FROM blocked WHERE pid<>$1",
                )
                .bind(pid)
                .fetch_one(&f.db.pool)
                .await?;
                if count == 2 {
                    return anyhow::Ok(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .context("both reset writers must reach the held identity")??;
        hold.rollback().await?;
        anyhow::Ok(())
    };
    let ((), a, b) = tokio::try_join!(
        release,
        f.call_from(FINISH, body.clone()),
        f.call_from(FINISH, body.clone())
    )?;
    let (winner, loser) = if a.status() == StatusCode::NO_CONTENT {
        (a, b)
    } else {
        (b, a)
    };
    rejection::empty(loser, StatusCode::BAD_REQUEST).await?;
    Ok(winner)
}

/// Read the exact token and pending job as one binding, never a recipient-only count.
async fn pending_reset(f: &Fixture, user: Uuid) -> Result<(Uuid, Uuid)> {
    Ok(sqlx::query_as(
        "SELECT t.id,e.id FROM password_reset_tokens t JOIN email_outbox e
         ON e.user_id=t.user_id AND e.reset_id=t.id AND e.user_revision=t.user_revision
         WHERE t.user_id=$1 AND t.consumed_at IS NULL AND e.status='pending'
         AND e.purpose='password_reset' AND e.sealed_payload IS NOT NULL",
    )
    .bind(user)
    .fetch_one(&f.db.pool)
    .await?)
}

#[tokio::test]
async fn authenticated_rotation_cancels_only_the_targets_pending_reset() -> Result<()> {
    let f = Fixture::new([22; 32]).await?;
    let token = f.token().await?;
    let upload = f.upload(&token, &test_password()).await?;
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO users(email,opaque_registration_record,status,email_verified_at)
         VALUES('other@example.test','fixture','active',now()) RETURNING id",
    )
    .fetch_one(&f.db.pool)
    .await?;
    let verify = issue_verification_token(&f.db.pool, f.user, EMAIL, &auth_config()).await?;
    let verify_hash = hash_verification_token(&verify);
    let verification = || {
        sqlx::query_as::<_, (Uuid, Uuid, Vec<u8>)>(
            "SELECT t.id,e.id,e.sealed_payload FROM email_verification_tokens t JOIN email_outbox e
             ON e.verification_id=t.id AND e.user_id=t.user_id
             WHERE t.token_hash=$1 AND t.consumed_at IS NULL AND e.status='pending'",
        )
        .bind(&verify_hash)
        .fetch_one(&f.db.pool)
    };
    let unchanged = verification().await?;
    sqlx::query(
        "UPDATE password_reset_tokens SET created_at=now()-interval '2 minutes' WHERE user_id=$1",
    )
    .bind(f.user)
    .execute(&f.db.pool)
    .await?;
    for email in [EMAIL, "other@example.test"] {
        rejection::empty(
            f.call(REQUEST, json!({"email":email})).await?,
            StatusCode::NO_CONTENT,
        )
        .await?;
    }
    anyhow::ensure!(
        verification().await? == unchanged,
        "reset request changed pending verification"
    );
    let binding = pending_reset(&f, f.user).await?;
    let other_binding = pending_reset(&f, other).await?;
    let cookie = super::super::super::storage::insert_session(&f.db.pool, f.user, 600).await?;
    let rotation = post(
        &f.router,
        "/v1/auth/opaque/password/finish",
        json!({"registration_record":upload}),
        &f.zero,
        Some(&cookie),
    )
    .await?;
    assert_eq!(rotation.status(), StatusCode::NO_CONTENT);
    crate::api::email::fixtures::assert_reset_retired(&f.db.pool, binding).await?;
    anyhow::ensure!(
        pending_reset(&f, other).await? == other_binding,
        "rotation changed another account's reset"
    );
    anyhow::ensure!(
        verification().await? == unchanged,
        "rotation changed pending verification"
    );
    Ok(())
}
