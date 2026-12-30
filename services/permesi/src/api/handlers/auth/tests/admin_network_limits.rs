//! Blocked networks on the real routes: how they are listed, who may change a limit, and what a
//! raised limit does and does not reach.

use super::{
    admin_elevation::{Fixture, elevate, logout, operator, send, user, waits_for},
    *,
};
use crate::api::handlers::auth::{
    Client, network_limits::RAISABLE, rate_limit::SubjectKey, registration::MailQuota, storage,
};
use axum::response::IntoResponse;
use serde_json::Value;

const LIMITS: &str = "/v1/auth/admin/network-limits";
async fn read(router: &Router, cookie: Option<&str>) -> Result<(StatusCode, Value)> {
    let mut request = Request::builder().uri(LIMITS);
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
    }
    send(router, request.body(Body::empty())?).await
}

async fn change(router: &Router, cookie: Option<&str>, body: Value) -> Result<(StatusCode, Value)> {
    let mut request = Request::builder()
        .method("POST")
        .uri(LIMITS)
        .header(CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("__Host-permesi_session={cookie}"));
    }
    send(router, request.body(Body::from(body.to_string()))?).await
}

/// The limiter of the replicas under test: same key, two attempts per network.
fn limiter(pool: &PgPool) -> Result<RateLimiter> {
    Ok(RateLimiter::postgres(
        pool.clone(),
        RateLimitConfig::new(600, 2, 2).with_longest_block(14_400),
        SubjectKey::derive(&[1; 32])?,
    ))
}

/// Attempts allowed before the first refusal.
async fn allowed(limiter: &RateLimiter, client: &Client, action: RateLimitAction) -> usize {
    for count in 0..60 {
        if limiter.check_client(client, action).await.is_some() {
            return count;
        }
    }
    60
}

async fn count(pool: &PgPool, table: &str) -> Result<i64> {
    Ok(
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(pool)
            .await?,
    )
}

/// Sends the visitor's request from `ip`, with an admission token unless `admitted` is false.
async fn ask(router: &Router, ip: &str, note: &str, admitted: bool) -> Result<StatusCode> {
    let (_, key, kid) = test_admission_context()?;
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/auth/network-limit-requests")
        .header("x-permesi-client-ip", ip)
        .header(CONTENT_TYPE, "application/json");
    if admitted {
        request = request.header(
            "X-Permesi-Zero-Token",
            issue_zero_token(&key, &kid, AdmissionPurpose::Limit)?,
        );
    }
    let body = Body::from(json!({"note": note}).to_string());
    Ok(router.clone().oneshot(request.body(body)?).await?.status())
}

#[tokio::test]
async fn network_limit_changes_require_a_live_elevation() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.limited_replica(limiter(pool)?)?;
    let (_, cookie) = operator(pool).await?;
    let ordinary = user(pool).await?;
    let ordinary = storage::insert_session(pool, ordinary, 3600).await?;
    let blocked = Client::at("192.0.2.10");
    allowed(&limiter(pool)?, &blocked, RateLimitAction::Login).await;
    let raise =
        json!({"change":"raise","target":"192.0.2.10","factor":5,"days":7,"reason":"Office"});
    let unblock = json!({"change":"unblock","network":"192.0.2.10","action":"login"});

    let refused = async |caller: Option<&str>, expected: StatusCode| -> Result<()> {
        let (status, body) = read(&router, caller).await?;
        assert_eq!((status, body.get("blocked")), (expected, None));
        for body in [&raise, &unblock] {
            assert_eq!(change(&router, caller, body.clone()).await?.0, expected);
        }
        assert_eq!(count(pool, "network_limits").await?, 0);
        assert_eq!(count(pool, "network_limit_events").await?, 0);
        assert_eq!(
            allowed(&limiter(pool)?, &blocked, RateLimitAction::Login).await,
            0
        );
        Ok(())
    };
    refused(None, StatusCode::UNAUTHORIZED).await?;
    refused(Some(&ordinary), StatusCode::FORBIDDEN).await?;
    refused(Some(&cookie), StatusCode::FORBIDDEN).await?;
    elevate(&router, &cookie).await?;
    sqlx::query("UPDATE platform_operators SET token_revision=uuidv4()")
        .execute(pool)
        .await?;
    refused(Some(&cookie), StatusCode::FORBIDDEN).await?;
    logout(&router, &cookie).await?;
    refused(Some(&cookie), StatusCode::UNAUTHORIZED).await
}

/// From the block to the visitor's request, the operator's answer and the end of the raise.
#[tokio::test]
async fn an_operator_raises_the_limit_a_blocked_network_asked_for() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.limited_replica(limiter(pool)?)?;
    let (actor, cookie) = operator(pool).await?;
    elevate(&router, &cookie).await?;
    let office = Client::at("192.0.2.10").with_country("ES").with_asn(64500);
    let login = RateLimitAction::Login;

    // Nobody can ask before being blocked, and asking twice changes nothing.
    assert_eq!(
        ask(&router, "192.0.2.10", "early", true).await?,
        StatusCode::NO_CONTENT
    );
    assert_eq!(count(pool, "network_limit_requests").await?, 0);
    assert_eq!(allowed(&limiter(pool)?, &office, login).await, 2);
    assert_eq!(
        ask(&router, "192.0.2.10", "x", false).await?,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(count(pool, "network_limit_requests").await?, 0);
    for note in ["We are\n40 people", "again"] {
        assert_eq!(
            ask(&router, "192.0.2.10", note, true).await?,
            StatusCode::NO_CONTENT
        );
    }
    // Being refused again is no second block.
    assert_eq!(allowed(&limiter(pool)?, &office, login).await, 0);

    let (status, lists) = read(&router, Some(&cookie)).await?;
    assert_eq!(status, StatusCode::OK);
    let listed = lists.pointer("/blocked/0").context("a blocked network")?;
    for (field, expected) in [
        ("network", json!("192.0.2.10")),
        ("country", json!("ES")),
        ("asn", json!(64500)),
        ("action", json!("login")),
        ("times", json!(1)),
        ("blocked", json!(true)),
    ] {
        assert_eq!(listed.get(field), Some(&expected), "{field}");
    }
    assert_eq!(lists.pointer("/blocked/1"), None);
    assert_eq!(
        lists.pointer("/requests/0/note"),
        Some(&json!("We are 40 people"))
    );
    assert_eq!(lists.pointer("/requests/1"), None);

    let raise = json!({
        "change":"raise","target":"192.0.2.0/24","factor":3,"days":7,"reason":"Office of 40"
    });
    let (status, lists) = change(&router, Some(&cookie), raise).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lists.pointer("/blocked/0/blocked"), Some(&json!(false)));
    assert_eq!(lists.pointer("/requests/0"), None);
    assert_eq!(
        lists.pointer("/raised/0/target"),
        Some(&json!("192.0.2.0/24"))
    );
    // Another replica counts with the raised limit at once; neighbours outside don't.
    assert_eq!(allowed(&limiter(pool)?, &office, login).await, 6);
    assert_eq!(
        allowed(&limiter(pool)?, &Client::at("192.0.3.10"), login).await,
        2
    );

    // A raised limit ends by itself, and an operator can end it earlier.
    sqlx::query("DELETE FROM auth_rate_limits")
        .execute(pool)
        .await?;
    sqlx::query("UPDATE network_limits SET created_at=now()-interval '2 days', expires_at=now()")
        .execute(pool)
        .await?;
    assert_eq!(allowed(&limiter(pool)?, &office, login).await, 2);
    let remove = json!({"change":"remove","target":"192.0.2.0/24"});
    assert_eq!(
        change(&router, Some(&cookie), remove.clone()).await?.0,
        StatusCode::OK
    );
    assert_eq!(
        change(&router, Some(&cookie), remove).await?.0,
        StatusCode::NOT_FOUND
    );
    let events: Vec<(Uuid, String, Option<String>)> =
        sqlx::query_as("SELECT actor_id, change, reason FROM network_limit_events ORDER BY id")
            .fetch_all(pool)
            .await?;
    assert_eq!(
        events,
        [
            (actor, "raise".to_owned(), Some("Office of 40".to_owned())),
            (actor, "remove".to_owned(), None)
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_raised_limit_reaches_nothing_but_the_network_counters() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.limited_replica(limiter(pool)?)?;
    let (_, cookie) = operator(pool).await?;
    elevate(&router, &cookie).await?;
    let raise = json!({"change":"raise","target":"AS64500","factor":10,"days":1,"reason":"Event"});
    assert_eq!(
        change(&router, Some(&cookie), raise).await?.0,
        StatusCode::OK
    );
    let limiter = limiter(pool)?;
    let guest = Client::at("192.0.2.10").with_asn(64500);
    let ip = guest.ip();

    assert_eq!(allowed(&limiter, &guest, RateLimitAction::Signup).await, 20);
    // Without the provider's number, or with another one, the normal limit applies.
    assert_eq!(
        allowed(&limiter, &Client::at("192.0.2.11"), RateLimitAction::Signup).await,
        2
    );
    let other = Client::at("192.0.2.12").with_asn(64501);
    assert_eq!(allowed(&limiter, &other, RateLimitAction::Signup).await, 2);
    // OAuth endpoints, accounts and the mails of a day keep their limits.
    assert_eq!(
        allowed(&limiter, &guest, RateLimitAction::TokenExchange).await,
        2
    );
    for expected in [true, true, false] {
        let account = limiter
            .check_email("a@example.com", RateLimitAction::Login)
            .await;
        assert_eq!(account == RateLimitDecision::Allowed, expected);
        let quota = MailQuota {
            network: 2,
            mailbox: 9,
        };
        let mail = limiter.admit_signup_mail(ip, "a@example.com", quota).await;
        assert_eq!(mail == RateLimitDecision::Allowed, expected);
    }
    Ok(())
}

#[tokio::test]
async fn unblocking_frees_one_action_of_one_network() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.limited_replica(limiter(pool)?)?;
    let (_, cookie) = operator(pool).await?;
    elevate(&router, &cookie).await?;
    let limiter = limiter(pool)?;
    let (login, signup) = (RateLimitAction::Login, RateLimitAction::Signup);
    let home = Client::at("2001:db8:1:2::3");
    allowed(&limiter, &home, login).await;
    allowed(&limiter, &home, signup).await;
    // Ten more networks take the whole /48 over its own limit.
    for network in 10..20 {
        allowed(
            &limiter,
            &Client::at(&format!("2001:db8:1:{network}::3")),
            login,
        )
        .await;
    }

    let unblock = |network: &str| json!({"change":"unblock","network":network,"action":"login"});
    for (network, expected) in [
        ("2001:db8:1:2::3/64", StatusCode::UNPROCESSABLE_ENTITY),
        ("2001:db8:1:3::/64", StatusCode::NOT_FOUND),
        ("2001:db8:1:2::/64", StatusCode::OK),
    ] {
        let answer = change(&router, Some(&cookie), unblock(network)).await?;
        assert_eq!(answer.0, expected, "{network}");
    }
    assert_eq!(
        allowed(&limiter, &home, login).await,
        0,
        "the /48 is still blocked"
    );
    let site = change(&router, Some(&cookie), unblock("2001:db8:1::/48")).await?;
    assert_eq!(site.0, StatusCode::OK);
    assert!(allowed(&limiter, &home, login).await > 0);
    assert_eq!(allowed(&limiter, &home, signup).await, 0);

    let dismiss = json!({"change":"dismiss","network":"2001:db8:1:2::/64"});
    ask(&router, "2001:db8:1:2::3", "please", true).await?;
    assert_eq!(
        change(&router, Some(&cookie), dismiss.clone()).await?.0,
        StatusCode::OK
    );
    // A closed request can't be reopened by asking again.
    ask(&router, "2001:db8:1:2::3", "please", true).await?;
    assert_eq!(
        change(&router, Some(&cookie), dismiss).await?.0,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn network_limits_refuse_what_is_not_one_bounded_raise() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.limited_replica(limiter(pool)?)?;
    let (_, cookie) = operator(pool).await?;
    elevate(&router, &cookie).await?;
    let valid = json!({"change":"raise","target":"192.0.2.0/24","factor":2,"days":1,"reason":"x"});
    for (field, value) in [
        ("target", json!("10.0.0.0/8")),
        ("target", json!("AS0")),
        ("factor", json!(1)),
        ("factor", json!(11)),
        ("days", json!(0)),
        ("days", json!(366)),
        ("reason", json!(" \n ")),
        ("actor_id", json!(Uuid::new_v4())),
    ] {
        let mut body = valid.clone();
        body.as_object_mut()
            .context("object")?
            .insert(field.to_owned(), value);
        let answer = change(&router, Some(&cookie), body).await?;
        assert_eq!(answer.0, StatusCode::UNPROCESSABLE_ENTITY, "{field}");
    }
    assert_eq!(count(pool, "network_limits").await?, 0);
    assert_eq!(count(pool, "network_limit_events").await?, 0);
    assert_eq!(
        change(&router, Some(&cookie), valid).await?.0,
        StatusCode::OK
    );
    Ok(())
}

/// The console offers to ask for more only where asking can help.
#[tokio::test]
async fn only_a_blocked_network_is_marked_as_raisable() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let limiter = limiter(pool)?;
    let marked = async |client: &Client, action| {
        allowed(&limiter, client, action).await;
        let refusal = limiter.check_client(client, action).await;
        refusal.is_some_and(|refusal| refusal.into_response().headers().contains_key(RAISABLE))
    };
    let known = Client::at("192.0.2.10");
    assert!(marked(&known, RateLimitAction::Login).await);
    assert!(!marked(&known, RateLimitAction::TokenExchange).await);
    assert!(!marked(&Client::default(), RateLimitAction::Login).await);
    assert_eq!(count(pool, "network_blocks").await?, 1);
    Ok(())
}

#[tokio::test]
async fn cleanup_forgets_readable_networks_after_30_days() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let (actor, _) = operator(pool).await?;
    for (network, age) in [("192.0.2.1", 31), ("192.0.2.2", 29)] {
        for statement in [
            "INSERT INTO network_blocks(network,action,times,blocked_at,blocked_until)
             SELECT $1::inet,'login',1,t,t FROM (SELECT now()-$2*interval '1 day' AS t) x WHERE $3 IS NOT NULL",
            "INSERT INTO network_limit_requests(network,created_at)
             SELECT $1::inet,now()-$2*interval '1 day' WHERE $3 IS NOT NULL",
            "INSERT INTO network_limit_events(network,created_at,actor_id,change)
             VALUES($1::inet,now()-$2*interval '1 day',$3,'unblock')",
            "INSERT INTO network_limit_events(network,created_at,actor_id,change,ends_at)
             VALUES($1::inet,now()-interval '90 days',$3,'raise',now()-$2*interval '1 day')",
        ] {
            sqlx::query(statement).bind(network).bind(age).bind(actor).execute(pool).await?;
        }
    }
    // Raised for a year, but removed 31 days ago: the address goes 30 days after the removal.
    for (change, age, ends) in [("raise", 40, Some(300)), ("remove", 31, None)] {
        sqlx::query(
            "INSERT INTO network_limit_events(network,created_at,actor_id,change,ends_at)
             VALUES('192.0.2.3',now()-$1*interval '1 day',$2,$3,now()+$4*interval '1 day')",
        )
        .bind(age)
        .bind(actor)
        .bind(change)
        .bind(ends)
        .execute(pool)
        .await?;
    }
    // A change that an operator is making holds an old request; cleanup must not wait for it.
    let mut held = pool.begin().await?;
    sqlx::query("UPDATE network_limit_requests SET closed_at=now() WHERE network='192.0.2.1'")
        .execute(&mut *held)
        .await?;
    tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query("SELECT cleanup_expired_tokens()").execute(pool),
    )
    .await??;
    held.commit().await?;
    sqlx::query("SELECT cleanup_expired_tokens()")
        .execute(pool)
        .await?;
    for table in ["network_blocks", "network_limit_requests"] {
        let left: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT host(network) FROM {table}"
        )))
        .fetch_all(pool)
        .await?;
        assert_eq!(left, ["192.0.2.2"], "{table}");
    }
    let events: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT change, host(network) FROM network_limit_events ORDER BY id")
            .fetch_all(pool)
            .await?;
    let kept = Some("192.0.2.2".to_owned());
    assert_eq!(
        events,
        [
            ("unblock".to_owned(), None),
            ("raise".to_owned(), None),
            ("unblock".to_owned(), kept.clone()),
            ("raise".to_owned(), kept),
            ("raise".to_owned(), None),
            ("remove".to_owned(), None),
        ]
    );
    Ok(())
}

/// A count past the normal limit when a raised one ends is a block like any other: listed, so
/// that the people behind it can ask and an operator can lift it.
#[tokio::test]
async fn a_block_after_a_raised_limit_ended_is_listed() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.limited_replica(limiter(pool)?)?;
    let (_, cookie) = operator(pool).await?;
    elevate(&router, &cookie).await?;
    let office = Client::at("192.0.2.10");
    let raise =
        json!({"change":"raise","target":"192.0.2.10","factor":5,"days":7,"reason":"Office"});
    assert_eq!(
        change(&router, Some(&cookie), raise).await?.0,
        StatusCode::OK
    );
    for _ in 0..6 {
        let refused = limiter(pool)?
            .check_client(&office, RateLimitAction::Login)
            .await;
        assert!(refused.is_none());
    }
    let remove = json!({"change":"remove","target":"192.0.2.10"});
    assert_eq!(
        change(&router, Some(&cookie), remove).await?.0,
        StatusCode::OK
    );
    assert_eq!(count(pool, "network_blocks").await?, 0);

    let attempts = "SELECT attempts FROM auth_rate_limits WHERE action='login'";
    for _ in 0..3 {
        let refused = limiter(pool)?
            .check_client(&office, RateLimitAction::Login)
            .await;
        assert!(refused.is_some());
        let (times, running): (i16, bool) =
            sqlx::query_as("SELECT times, blocked_until > now() FROM network_blocks")
                .fetch_one(pool)
                .await?;
        assert_eq!((times, running), (1, true));
        // Only the first of them was written.
        let counted: i64 = sqlx::query_scalar(attempts).fetch_one(pool).await?;
        assert_eq!(counted, 7);
    }
    let unblock = json!({"change":"unblock","network":"192.0.2.10","action":"login"});
    assert_eq!(
        change(&router, Some(&cookie), unblock).await?.0,
        StatusCode::OK
    );
    assert_eq!(
        allowed(&limiter(pool)?, &office, RateLimitAction::Login).await,
        2
    );
    Ok(())
}

#[tokio::test]
async fn a_huge_configured_limit_can_be_raised() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let (actor, _) = operator(pool).await?;
    sqlx::query(
        "INSERT INTO network_limits(network,factor,reason,created_by,expires_at)
         VALUES('192.0.2.0/24',10,'Office',$1,now()+INTERVAL '1 day')",
    )
    .bind(actor)
    .execute(pool)
    .await?;
    let limiter = RateLimiter::postgres(
        pool.clone(),
        RateLimitConfig::new(600, i64::MAX, 2).with_longest_block(14_400),
        SubjectKey::derive(&[1; 32])?,
    );
    let refused = limiter
        .check_client(&Client::at("192.0.2.10"), RateLimitAction::Login)
        .await;
    assert!(refused.is_none());
    Ok(())
}

#[tokio::test]
async fn operators_raising_the_same_limit_at_once_do_not_collide() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.limited_replica(limiter(pool)?)?;
    let (_, first) = operator(pool).await?;
    let (_, second) = operator(pool).await?;
    elevate(&router, &first).await?;
    elevate(&router, &second).await?;
    let raise =
        json!({"change":"raise","target":"192.0.2.10","factor":5,"days":7,"reason":"Office"});
    for round in 1..=10 {
        let (one, other) = tokio::join!(
            change(&router, Some(&first), raise.clone()),
            change(&router, Some(&second), raise.clone()),
        );
        assert_eq!((one?.0, other?.0), (StatusCode::OK, StatusCode::OK));
        assert_eq!(count(pool, "network_limits").await?, 1);
        assert_eq!(count(pool, "network_limit_events").await?, round * 2);
    }
    Ok(())
}

/// Runs `work` while another transaction holds the login counter, as an attempt that goes over
/// the limit does. That one then blocks the network for a minute, first in the counter and next
/// in the list, and commits.
async fn while_a_block_is_decided<T>(pool: &PgPool, work: impl Future<Output = T>) -> Result<T> {
    let mut crossing = pool.begin().await?;
    let pid: i32 = sqlx::query_scalar(
        "WITH held AS (SELECT FROM auth_rate_limits WHERE action='login' FOR UPDATE)
         SELECT pg_backend_pid() FROM held",
    )
    .fetch_one(&mut *crossing)
    .await?;
    let block = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !waits_for(pool, pid).await? {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            anyhow::Ok(())
        })
        .await
        .context("nothing waited for the counter")??;
        for statement in [
            "UPDATE auth_rate_limits SET attempts=3, expires_at=now()+INTERVAL '1 minute',
                blocked_until=now()+INTERVAL '1 minute' WHERE action='login'",
            "UPDATE network_blocks SET times=2, blocked_until=now()+INTERVAL '1 minute'",
        ] {
            sqlx::query(statement).execute(&mut *crossing).await?;
        }
        crossing.commit().await?;
        anyhow::Ok(())
    };
    let (done, blocked) = tokio::join!(work, block);
    blocked?;
    Ok(done)
}

#[tokio::test]
async fn lifting_a_block_does_not_deadlock_with_a_new_one() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.limited_replica(limiter(pool)?)?;
    let (_, cookie) = operator(pool).await?;
    elevate(&router, &cookie).await?;
    let office = Client::at("192.0.2.10");
    for request in [
        json!({"change":"unblock","network":"192.0.2.10","action":"login"}),
        json!({"change":"raise","target":"192.0.2.10","factor":5,"days":7,"reason":"Office"}),
    ] {
        allowed(&limiter(pool)?, &office, RateLimitAction::Login).await;
        let changed =
            while_a_block_is_decided(pool, change(&router, Some(&cookie), request)).await?;
        assert_eq!(changed?.0, StatusCode::OK);
        let free = allowed(&limiter(pool)?, &office, RateLimitAction::Login).await;
        assert!(free >= 2, "still blocked");
    }
    Ok(())
}

#[tokio::test]
async fn an_attempt_that_waited_for_a_block_learns_how_long_it_lasts() -> Result<()> {
    let f = Fixture::new().await?;
    let pool = &f.db.pool;
    let limiter = limiter(pool)?;
    let office = Client::at("192.0.2.10");
    for _ in 0..2 {
        let refused = limiter.check_client(&office, RateLimitAction::Login).await;
        assert!(refused.is_none());
    }
    let attempt = limiter.check_client(&office, RateLimitAction::Login);
    let refusal = while_a_block_is_decided(pool, attempt).await?;
    let response = refusal.context("must be refused")?.into_response();
    let wait: i64 = response
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .context("no Retry-After")?
        .to_str()?
        .parse()?;
    assert!((50..=60).contains(&wait), "{wait}");
    Ok(())
}
