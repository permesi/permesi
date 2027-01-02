//! Real PostgreSQL contention and cancellation coverage for the deadlines of application changes.

use super::*;
use crate::{
    api::mutation::MutationPolicy,
    oauth::{
        application::{self, Change},
        service::{ApplicationContext, Error},
    },
};
use axum::response::IntoResponse;
use sqlx::postgres::PgPoolOptions;

mod begin;

struct Mutation {
    method: &'static str,
    path: String,
    payload: Option<Value>,
    table: &'static str,
    target: Uuid,
}

/// Every change of an application; lock targets are fixture-owned, never request SQL.
fn mutations(f: &Fixture) -> Vec<Mutation> {
    let person = format!("{}/users/{}", f.base, f.owner);
    let on_application = |method, path: &str, payload| Mutation {
        method,
        path: path.to_owned(),
        payload,
        table: "applications",
        target: f.application,
    };
    vec![
        Mutation {
            method: "POST",
            path: "/v1/applications".into(),
            payload: Some(
                json!({"name":"Blocked","access":"everyone","client":{"client_type":"public"}}),
            ),
            table: "users",
            target: f.owner,
        },
        on_application("PATCH", &f.base, Some(json!({"name":"Blocked rename"}))),
        on_application("PATCH", &f.base, Some(json!({"access":"assigned"}))),
        on_application("DELETE", &f.base, None),
        on_application("PUT", &person, Some(json!({"status":"blocked"}))),
        on_application("DELETE", &person, None),
    ]
}

/// Uses the actual documented routes and served error envelope with an explicit test policy.
fn router(f: &Fixture, policy: MutationPolicy) -> Result<Router> {
    router_with_pool(&f.db.pool, policy)
}

/// Uses a dedicated pool to distinguish its acquire deadline from the outer handler budget.
fn router_with_pool(pool: &PgPool, policy: MutationPolicy) -> Result<Router> {
    let mut state = state(pool)?;
    state.application_changes = policy;
    let (router, _) = crate::api::router().split_for_parts();
    Ok(service_utils::api_error::with_error_envelope(
        router.with_state(state),
    ))
}

/// Captures applications and people, excluding session fields and credentials.
async fn snapshot(pool: &PgPool) -> Result<String> {
    authority::configuration(pool).await
}

fn rename(name: &str) -> Change {
    Change {
        name: Some(name.to_owned()),
        ..Change::default()
    }
}

/// Checks the entire transient envelope, so SQL, names, identifiers and policy details cannot leak.
fn unavailable(response: &(StatusCode, Value)) {
    assert_eq!(response.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.1,
        json!({"error":{"code":"dependency_unavailable","message":"a required service is unavailable"}})
    );
}

/// Every writer rejects contention without a partial change.
#[tokio::test]
async fn application_changes_all_routes_bound_locks_and_leave_state_unchanged() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let router = router(&f, MutationPolicy::new(50, 2000)?)?;
    let before = snapshot(&f.db.pool).await?;
    for mutation in mutations(&f) {
        let sql = match mutation.table {
            "users" => "SELECT id FROM users WHERE id=$1 FOR UPDATE",
            _ => "SELECT id FROM applications WHERE id=$1 FOR UPDATE",
        };
        let mut held = f.db.pool.begin().await?;
        sqlx::query(sql)
            .bind(mutation.target)
            .execute(&mut *held)
            .await?;
        let response = timeout(
            Duration::from_secs(1),
            request(
                &router,
                mutation.method,
                &mutation.path,
                &f.token,
                mutation.payload,
            ),
        )
        .await;
        held.rollback().await?;
        unavailable(&response.context("unbounded mutation handler")??);
        assert_eq!(
            snapshot(&f.db.pool).await?,
            before,
            "{} {}",
            mutation.method,
            mutation.path
        );
    }
    Ok(())
}

/// A direct persistence call must time out in PostgreSQL, independently of the HTTP watchdog.
#[tokio::test]
async fn application_changes_storage_deadline_is_enforced_in_storage() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let before = snapshot(&f.db.pool).await?;
    let mut held = f.db.pool.begin().await?;
    sqlx::query("SELECT id FROM applications WHERE id=$1 FOR UPDATE")
        .bind(f.application)
        .execute(&mut *held)
        .await?;
    let result = timeout(
        Duration::from_secs(2),
        application::update(
            &f.db.pool,
            MutationPolicy::new(50, 1000)?,
            &ApplicationContext::resolved(f.application, f.owner),
            rename("Blocked"),
        ),
    )
    .await;
    held.rollback().await?;
    assert!(matches!(
        result.context("server lock deadline absent")?,
        Err(Error::Unavailable)
    ));
    assert_eq!(snapshot(&f.db.pool).await?, before);
    Ok(())
}

/// A saturated pool cannot bypass the handler budget by stalling before its transaction starts.
#[tokio::test]
async fn application_changes_all_routes_bound_session_lookup_and_pool_waits() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let router = router(&f, MutationPolicy::new(25, 75)?)?;
    let before = snapshot(&f.db.pool).await?;
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(f.db.pool.acquire().await?);
    }
    for mutation in mutations(&f) {
        let response = timeout(
            Duration::from_secs(2),
            request(
                &router,
                mutation.method,
                &mutation.path,
                &f.token,
                mutation.payload,
            ),
        )
        .await
        .context("session/pool wait escaped handler budget")??;
        unavailable(&response);
    }
    drop(held);
    assert_eq!(snapshot(&f.db.pool).await?, before);
    Ok(())
}

/// Short pool-acquisition failures close session and write-storage paths before the handler timer.
#[tokio::test]
async fn application_changes_pool_deadline_precedes_handler_and_recovers() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_millis(100))
        .connect_with(f.db.pool.connect_options().as_ref().clone())
        .await?;
    let policy = MutationPolicy::new(50, 2000)?;
    let router = router_with_pool(&pool, policy)?;
    let held = pool.acquire().await?;
    let before = snapshot(&f.db.pool).await?;
    for mutation in mutations(&f) {
        let response = timeout(
            Duration::from_secs(1),
            request(
                &router,
                mutation.method,
                &mutation.path,
                &f.token,
                mutation.payload,
            ),
        )
        .await
        .context("Pool failure depended on the longer handler timer")??;
        unavailable(&response);
    }
    let write = timeout(
        Duration::from_secs(1),
        application::update(
            &pool,
            policy,
            &ApplicationContext::resolved(f.application, f.owner),
            rename("Pool recovery"),
        ),
    )
    .await
    .context("Write storage escaped pool acquisition deadline")?;
    assert!(matches!(write, Err(Error::Unavailable)));
    drop(held);
    assert_eq!(snapshot(&f.db.pool).await?, before);
    assert_eq!(
        request(
            &router,
            "PATCH",
            &f.base,
            &f.token,
            Some(json!({"name":"Pool recovery"}))
        )
        .await?
        .0,
        StatusCode::OK
    );
    pool.close().await;
    Ok(())
}

/// Explicit future cancellation during live SQL restores GUCs and releases acquired locks.
#[tokio::test]
async fn application_changes_aborted_future_rolls_back_active_query() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(f.db.pool.connect_options().as_ref().clone())
        .await?;
    let settings = "SELECT current_setting('lock_timeout'),current_setting('statement_timeout')";
    let original: (String, String) = sqlx::query_as(settings).fetch_one(&pool).await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&pool)
        .await?;
    let pending_pool = pool.clone();
    let application = f.application;
    let operation = tokio::spawn(async move {
        let mut tx = MutationPolicy::new(50, 2000)?.begin(&pending_pool).await?;
        sqlx::query("SELECT id FROM applications WHERE id=$1 FOR SHARE")
            .bind(application)
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT pg_sleep(60)").execute(&mut *tx).await?;
        Ok::<_, anyhow::Error>(())
    });
    timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
        while !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=$1 AND state='active' AND wait_event='PgSleep')")
            .bind(pid).fetch_one(&f.db.pool).await? {
            sleep(Duration::from_millis(5)).await;
        }
        Ok::<_, anyhow::Error>(())
    }).await??;
    operation.abort();
    assert!(operation.await.is_err_and(|error| error.is_cancelled()));
    let restored: (String, String) = timeout(
        Duration::from_secs(3),
        sqlx::query_as(settings).fetch_one(&pool),
    )
    .await
    .context("Abandoned SQL outlived its server deadline")??;
    assert_eq!(restored, original);
    let mut writer = f.db.pool.begin().await?;
    sqlx::query("SELECT id FROM applications WHERE id=$1 FOR UPDATE NOWAIT")
        .bind(application)
        .execute(&mut *writer)
        .await?;
    writer.rollback().await?;
    pool.close().await;
    Ok(())
}

/// Accounts that are not operators must fail before queuing behind a locked application.
#[tokio::test]
async fn application_changes_requests_without_authority_do_not_join_lock_queues() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let foreign = insert_active_user(&f.db.pool, "foreign-deadline@example.com").await?;
    let member = insert_active_user(&f.db.pool, "member-deadline@example.com").await?;
    let tokens = [
        insert_session(&f.db.pool, foreign).await?,
        insert_session(&f.db.pool, member).await?,
    ];
    let router = router(&f, MutationPolicy::new(50, 2000)?)?;
    let before = snapshot(&f.db.pool).await?;
    let mut held = f.db.pool.begin().await?;
    sqlx::query("SELECT id FROM applications WHERE id=$1 FOR UPDATE")
        .bind(f.application)
        .execute(&mut *held)
        .await?;
    for token in &tokens {
        for mutation in mutations(&f).into_iter().skip(1) {
            let response = timeout(
                Duration::from_secs(3),
                request(
                    &router,
                    mutation.method,
                    &mutation.path,
                    token,
                    mutation.payload,
                ),
            )
            .await
            .context("unauthorized mutation queued")??;
            assert_eq!(response.0, StatusCode::FORBIDDEN);
        }
    }
    held.rollback().await?;
    assert_eq!(snapshot(&f.db.pool).await?, before);
    Ok(())
}

/// Independent pools model three/five replicas holding overlapping readers.
#[tokio::test]
async fn application_changes_overlapping_replica_readers_have_bounded_failure_and_recovery()
-> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let router = router(&f, MutationPolicy::new(50, 2000)?)?;
    for count in [3, 5] {
        let mut pools = Vec::new();
        for _ in 0..count {
            pools.push(
                PgPoolOptions::new()
                    .max_connections(1)
                    .connect_with(f.db.pool.connect_options().as_ref().clone())
                    .await?,
            );
        }
        let mut readers = Vec::new();
        for pool in &pools {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT id FROM applications WHERE id=$1 FOR SHARE")
                .bind(f.application)
                .execute(&mut *tx)
                .await?;
            readers.push(tx);
        }
        let before = snapshot(&f.db.pool).await?;
        let response = timeout(
            Duration::from_secs(3),
            request(
                &router,
                "PATCH",
                &f.base,
                &f.token,
                Some(json!({"name":"After contention"})),
            ),
        )
        .await
        .context("overlapping readers starved writer indefinitely")??;
        unavailable(&response);
        assert_eq!(snapshot(&f.db.pool).await?, before);
        for tx in readers {
            tx.rollback().await?;
        }
        assert_eq!(
            request(
                &router,
                "PATCH",
                &f.base,
                &f.token,
                Some(json!({"name":"After contention"}))
            )
            .await?
            .0,
            StatusCode::OK
        );
        for pool in pools {
            pool.close().await;
        }
    }
    Ok(())
}

/// Commit, rollback and cancellation must restore settings and release partially acquired locks.
#[tokio::test]
async fn application_changes_deadlines_are_local_and_cancellation_releases_locks() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(f.db.pool.connect_options().as_ref().clone())
        .await?;
    let settings = "SELECT current_setting('lock_timeout'),current_setting('statement_timeout')";
    let original: (String, String) = sqlx::query_as(settings).fetch_one(&pool).await?;
    let policy = MutationPolicy::new(50, 500)?;
    for commit in [false, true] {
        let mut tx = policy.begin(&pool).await?;
        let actual: (String, String) = sqlx::query_as(settings).fetch_one(&mut *tx).await?;
        assert_eq!(actual, ("50ms".into(), "500ms".into()));
        if commit {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        assert_eq!(
            sqlx::query_as::<_, (String, String)>(settings)
                .fetch_one(&pool)
                .await?,
            original
        );
    }
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let cancelled_pool = pool.clone();
    let application = f.application;
    let operation = tokio::spawn(async move {
        policy
            .respond(async move {
                let Ok(mut tx) = policy.begin(&cancelled_pool).await else {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                };
                if sqlx::query("SELECT id FROM applications WHERE id=$1 FOR SHARE")
                    .bind(application)
                    .execute(&mut *tx)
                    .await
                    .is_err()
                {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                let _ = started_tx.send(());
                let response = match sqlx::query("SELECT pg_sleep(10)").execute(&mut *tx).await {
                    Ok(_) => StatusCode::NO_CONTENT.into_response(),
                    Err(error) => Error::from(error).into_response(),
                };
                tx.rollback().await.ok();
                response
            })
            .await
    });
    timeout(Duration::from_secs(2), started_rx).await??;
    assert_eq!(
        timeout(Duration::from_secs(2), operation).await??.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Reusing the sole connection flushes SQLx's queued rollback before the assertion.
    assert_eq!(
        sqlx::query_as::<_, (String, String)>(settings)
            .fetch_one(&pool)
            .await?,
        original
    );
    let mut writer = f.db.pool.begin().await?;
    sqlx::query("SELECT id FROM applications WHERE id=$1 FOR UPDATE NOWAIT")
        .bind(f.application)
        .execute(&mut *writer)
        .await?;
    writer.rollback().await?;
    sqlx::query("SELECT set_config('lock_timeout','25ms',false),set_config('statement_timeout','250ms',false)")
        .execute(&pool).await?;
    let mut tx = policy.begin(&pool).await?;
    let stricter: (String, String) = sqlx::query_as(settings).fetch_one(&mut *tx).await?;
    assert_eq!(stricter, ("25ms".into(), "250ms".into()));
    tx.rollback().await?;
    assert_eq!(
        sqlx::query_as::<_, (String, String)>(settings)
            .fetch_one(&pool)
            .await?,
        stricter
    );
    pool.close().await;
    Ok(())
}
