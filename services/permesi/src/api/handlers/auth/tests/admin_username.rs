//! Authorization, holds, audit and races of withdrawing one account's username, on the
//! real routes.

use super::{
    admin_elevation::{Fixture, elevate, operator, send, user},
    *,
};
use crate::api::handlers::auth::storage;
use serde_json::Value;

const PROFILE: &str = "/v1/me/public-profile";

fn path(account: impl std::fmt::Display) -> String {
    format!("/v1/auth/admin/users/{account}/username")
}

async fn call(
    router: &Router,
    method: &str,
    cookie: Option<&str>,
    uri: &str,
    body: Option<&Value>,
) -> Result<(StatusCode, Value)> {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
    }
    let body = match body {
        Some(body) => {
            request = request.header(CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    send(router, request.body(body)?).await
}

/// An account holding this username, at profile version 1.
async fn holder(pool: &PgPool, username: &str) -> Result<Uuid> {
    let account = user(pool).await?;
    sqlx::query("INSERT INTO user_public_profiles(user_id,username) VALUES($1,$2)")
        .bind(account)
        .bind(username)
        .execute(pool)
        .await?;
    Ok(account)
}

async fn username(pool: &PgPool, account: Uuid) -> Result<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT username FROM user_public_profiles WHERE user_id=$1")
            .bind(account)
            .fetch_one(pool)
            .await?,
    )
}

async fn events(pool: &PgPool) -> Result<Vec<(Uuid, Uuid, String, String, i32, bool)>> {
    Ok(sqlx::query_as(
        "SELECT actor_id,target_id,username,reason,hold_days,previous_holder_may_reclaim
         FROM username_withdrawal_events ORDER BY id",
    )
    .fetch_all(pool)
    .await?)
}

async fn holds(pool: &PgPool) -> Result<i64> {
    Ok(
        sqlx::query_scalar("SELECT COUNT(*) FROM username_reservations")
            .fetch_one(pool)
            .await?,
    )
}

fn withdrawal(username: &str, version: i64, days: i64, held_for: &str) -> Value {
    json!({"username":username,"profile_version":version,"reason":"impersonation",
        "hold_days":days,"held_for":held_for})
}

/// The owner's settings save, naming no version, as a client that ignores it would.
async fn claim(router: &Router, session: &str, username: &str) -> Result<StatusCode> {
    let visibility = json!({"display_name":"private","avatar":"private","headline":"private",
        "bio":"private","location":"private","website":"private","links":"private"});
    let body = json!({"username":username,"profile_public":true,"avatar_public":false,
        "links":[],"visibility":visibility});
    let request = Request::builder()
        .method("PUT")
        .uri(PROFILE)
        .header(COOKIE, format!("__Host-permesi_session={session}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))?;
    Ok(router.clone().oneshot(request).await?.status())
}

#[tokio::test]
async fn username_withdrawal_requires_a_live_elevation_and_the_state_that_was_seen() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (actor, cookie) = operator(pool).await?;
    let target = holder(pool, "seen-name").await?;
    let other = holder(pool, "other-name").await?;
    let ordinary = storage::insert_session(pool, other, 3600).await?;
    let uri = path(target);
    let body = withdrawal("seen-name", 1, 90, "nobody");

    for (caller, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(ordinary.as_str()), StatusCode::FORBIDDEN),
        (Some(cookie.as_str()), StatusCode::FORBIDDEN),
    ] {
        // An unknown account looks the same to them.
        for uri in [&uri, &path(Uuid::new_v4())] {
            let read = call(&router, "GET", caller, uri, None).await?;
            assert_eq!(read.0, expected);
            let written = call(&router, "POST", caller, uri, Some(&body)).await?;
            assert_eq!(written.0, expected);
        }
    }

    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    let mut forged = body.clone();
    if let Some(fields) = forged.as_object_mut() {
        fields.insert("actor_id".to_owned(), json!(other));
    }
    let own = path(actor);
    let unknown = path(Uuid::new_v4());
    let malformed = path("not-an-id");
    for (uri, body, expected) in [
        (
            &uri,
            withdrawal("other-name", 1, 90, "nobody"),
            StatusCode::CONFLICT,
        ),
        (
            &uri,
            withdrawal("seen-name", 2, 90, "nobody"),
            StatusCode::CONFLICT,
        ),
        (
            &uri,
            withdrawal("seen-name", 1, 366, "nobody"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            &uri,
            withdrawal("seen-name", 1, -1, "nobody"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            &uri,
            withdrawal("seen-name", 1, 90, "someone"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (&uri, forged, StatusCode::UNPROCESSABLE_ENTITY),
        (&own, body.clone(), StatusCode::CONFLICT),
        (&unknown, body.clone(), StatusCode::NOT_FOUND),
        (&malformed, body.clone(), StatusCode::BAD_REQUEST),
    ] {
        let answer = call(&router, "POST", Some(&cookie), uri, Some(&body)).await?;
        assert_eq!(answer.0, expected, "{uri} {body}");
    }
    assert_eq!(username(pool, target).await?.as_deref(), Some("seen-name"));
    assert_eq!(username(pool, other).await?.as_deref(), Some("other-name"));
    assert_eq!(events(pool).await?, []);
    assert_eq!(holds(pool).await?, 0);

    let (status, state) = call(&router, "GET", Some(&cookie), &uri, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state,
        json!({"username":"seen-name","profile_version":1,"last_withdrawal":null})
    );
    Ok(())
}

#[tokio::test]
async fn username_withdrawal_against_everyone_also_refuses_the_previous_holder() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (actor, cookie) = operator(pool).await?;
    let target = holder(pool, "big-company").await?;
    // A rename a moment ago limits the owner, not the operator.
    sqlx::query("UPDATE user_public_profiles SET username_changed_at=NOW() WHERE user_id=$1")
        .bind(target)
        .execute(pool)
        .await?;
    let session = storage::insert_session(pool, target, 3600).await?;
    let uri = path(target);
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let body = withdrawal("big-company", 1, 30, "nobody");
    let (status, state) = call(&router, "POST", Some(&cookie), &uri, Some(&body)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state.get("username"), Some(&Value::Null));
    assert_eq!(state.get("profile_version"), Some(&json!(2)));
    let last = state.get("last_withdrawal").context("no withdrawal")?;
    assert_eq!(last.get("username"), Some(&json!("big-company")));
    assert_eq!(last.get("held_for"), Some(&json!("nobody")));
    assert!(last.get("held_until").is_some_and(Value::is_string));
    let days: f64 = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM reserved_until-NOW())/86400)::float8 FROM username_reservations",
    )
    .fetch_one(pool)
    .await?;
    assert!((days - 30.0).abs() < 0.01, "{days}");

    // Repeating it is refused, adds no history and does not extend the hold.
    let repeated = call(&router, "POST", Some(&cookie), &uri, Some(&body)).await?;
    assert_eq!(repeated.0, StatusCode::CONFLICT);
    let recorded = (
        actor,
        target,
        "big-company".to_owned(),
        "impersonation".to_owned(),
        30,
        false,
    );
    assert_eq!(events(pool).await?, [recorded]);

    // The session still works and the owner is told what happened.
    let (status, profile) = call(&router, "GET", Some(&session), PROFILE, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        profile.get("username_withdrawn"),
        Some(&json!("big-company"))
    );
    assert!(
        profile
            .get("username_withdrawn_at")
            .is_some_and(Value::is_string)
    );
    assert_eq!(
        claim(&router, &session, "big-company").await?,
        StatusCode::CONFLICT
    );
    assert_eq!(username(pool, target).await?, None);
    // Another name is fine, and the notice is gone with it.
    assert_eq!(claim(&router, &session, "own-name").await?, StatusCode::OK);
    let (_, profile) = call(&router, "GET", Some(&session), PROFILE, None).await?;
    assert_eq!(profile.get("username"), Some(&json!("own-name")));
    assert!(profile.get("username_withdrawn").is_none_or(Value::is_null));

    // History does not keep an account from being deleted, and the hold outlives it.
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(target)
        .execute(pool)
        .await?;
    assert_eq!(events(pool).await?.len(), 1);
    let held: bool = sqlx::query_scalar(
        "SELECT reserved_until > NOW() FROM username_reservations WHERE username='big-company'",
    )
    .fetch_one(pool)
    .await?;
    assert!(held);
    Ok(())
}

#[tokio::test]
async fn username_withdrawal_can_leave_the_name_to_the_previous_holder_or_to_anyone() -> Result<()>
{
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let target = holder(pool, "kept-name").await?;
    let session = storage::insert_session(pool, target, 3600).await?;
    let stranger = user(pool).await?;
    let stranger = storage::insert_session(pool, stranger, 3600).await?;
    let uri = path(target);
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let first = withdrawal("kept-name", 1, 16, "previous_holder");
    let (status, state) = call(&router, "POST", Some(&cookie), &uri, Some(&first)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state.pointer("/last_withdrawal/held_for"),
        Some(&json!("previous_holder"))
    );
    assert_eq!(
        claim(&router, &stranger, "kept-name").await?,
        StatusCode::CONFLICT
    );
    assert_eq!(claim(&router, &session, "kept-name").await?, StatusCode::OK);
    // The first request, sent again late, cannot take the reclaimed name.
    let late = call(&router, "POST", Some(&cookie), &uri, Some(&first)).await?;
    assert_eq!(late.0, StatusCode::CONFLICT);
    assert_eq!(username(pool, target).await?.as_deref(), Some("kept-name"));

    // Without a hold anyone can have it at once.
    let (_, state) = call(&router, "GET", Some(&cookie), &uri, None).await?;
    let version = state
        .get("profile_version")
        .and_then(Value::as_i64)
        .context("missing version")?;
    let free = withdrawal("kept-name", version, 0, "nobody");
    let (status, state) = call(&router, "POST", Some(&cookie), &uri, Some(&free)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        state.pointer("/last_withdrawal/held_until"),
        Some(&Value::Null)
    );
    assert_eq!(holds(pool).await?, 0);
    assert_eq!(
        claim(&router, &stranger, "kept-name").await?,
        StatusCode::OK
    );
    // The old request names the account it was made for, never the new holder.
    let late = call(&router, "POST", Some(&cookie), &uri, Some(&free)).await?;
    assert_eq!(late.0, StatusCode::CONFLICT);
    Ok(())
}

/// Waits until a withdrawal is blocked on the account row that the caller holds.
async fn withdrawal_is_waiting(pool: &PgPool) -> Result<()> {
    for _ in 0..3000 {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
             WHERE datname=current_database() AND wait_event_type='Lock'
               AND query LIKE '%FOR KEY SHARE%')",
        )
        .fetch_one(pool)
        .await?;
        if waiting {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    anyhow::bail!("the withdrawal never waited for the account")
}

/// The owner's save locks the account, then the profile. A withdrawal that took the profile
/// first would deadlock with it when holding the name for the same account.
#[tokio::test]
async fn username_withdrawal_waits_for_the_owners_save_and_is_then_refused() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let target = holder(pool, "busy-name").await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let mut save = pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(target)
        .execute(&mut *save)
        .await?;
    let uri = path(target);
    let body = withdrawal("busy-name", 1, 90, "previous_holder");
    let withdrawing = call(&router, "POST", Some(&cookie), &uri, Some(&body));
    let saving = async {
        withdrawal_is_waiting(pool).await?;
        sqlx::query(
            "UPDATE user_public_profiles SET profile_version=profile_version+1 WHERE user_id=$1",
        )
        .bind(target)
        .execute(&mut *save)
        .await?;
        save.commit().await?;
        anyhow::Ok(())
    };
    let (withdrawn, saved) = tokio::join!(withdrawing, saving);
    saved?;
    assert_eq!(withdrawn?.0, StatusCode::CONFLICT);
    assert_eq!(username(pool, target).await?.as_deref(), Some("busy-name"));
    assert_eq!(events(pool).await?, []);
    Ok(())
}

#[tokio::test]
async fn username_withdrawal_records_nothing_for_an_account_deleted_meanwhile() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let target = holder(pool, "gone-name").await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let mut deletion = pool.begin().await?;
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(target)
        .execute(&mut *deletion)
        .await?;
    let uri = path(target);
    let body = withdrawal("gone-name", 1, 90, "previous_holder");
    let withdrawing = call(&router, "POST", Some(&cookie), &uri, Some(&body));
    let deleting = async {
        withdrawal_is_waiting(pool).await?;
        deletion.commit().await?;
        anyhow::Ok(())
    };
    let (withdrawn, deleted) = tokio::join!(withdrawing, deleting);
    deleted?;
    assert_eq!(withdrawn?.0, StatusCode::NOT_FOUND);
    assert_eq!(events(pool).await?, []);
    Ok(())
}

#[tokio::test]
async fn username_withdrawal_is_refused_when_the_elevation_ends_during_a_lock_wait() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(pool).await?;
    let target = holder(pool, "late-name").await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);

    let mut owner = pool.begin().await?;
    sqlx::query("SELECT 1 FROM users WHERE id=$1 FOR UPDATE")
        .bind(target)
        .execute(&mut *owner)
        .await?;
    let uri = path(target);
    let body = withdrawal("late-name", 1, 90, "nobody");
    let withdrawing = call(&router, "POST", Some(&cookie), &uri, Some(&body));
    let ending = async {
        withdrawal_is_waiting(pool).await?;
        sqlx::query(
            "UPDATE platform_operator_elevations
             SET created_at=clock_timestamp()-INTERVAL '2 hours',
                 expires_at=clock_timestamp()-INTERVAL '1 second'",
        )
        .execute(pool)
        .await?;
        owner.rollback().await?;
        anyhow::Ok(())
    };
    let (withdrawn, ended) = tokio::join!(withdrawing, ending);
    ended?;
    assert_eq!(withdrawn?.0, StatusCode::FORBIDDEN);
    assert_eq!(username(pool, target).await?.as_deref(), Some("late-name"));
    assert_eq!(events(pool).await?, []);
    assert_eq!(holds(pool).await?, 0);
    Ok(())
}
