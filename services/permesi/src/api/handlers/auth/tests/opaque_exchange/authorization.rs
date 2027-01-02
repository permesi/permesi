//! A password sign-in that ends every session of the account, while one of them signs in to an
//! application.

use super::*;
use crate::api::{AppState, handlers::authorize::BROWSER_COOKIE};
use axum::http::header::LOCATION;

const REDIRECT: &str = "https://client.test/callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Registers a client and returns the address where its sign-in starts.
async fn client(f: &Fixture) -> Result<String> {
    let client: Uuid = sqlx::query_scalar(
        "WITH app AS (INSERT INTO applications (name,access,issuer,created_by)
             VALUES ('Jobs','everyone','https://issuer.test',$1) RETURNING id)
         INSERT INTO oauth_clients (application_id,client_id,name,client_type)
         SELECT id,uuidv4(),'Website','public' FROM app RETURNING client_id",
    )
    .bind(f.user)
    .fetch_one(&f.db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_client_redirect_uris (client_id,redirect_uri)
         SELECT id,$2 FROM oauth_clients WHERE client_id=$1",
    )
    .bind(client)
    .bind(REDIRECT)
    .execute(&f.db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_client_scopes (client_id,application_id,scope_id)
         SELECT c.id,c.application_id,s.id FROM oauth_clients c
         JOIN oauth_scopes s ON s.application_id=c.application_id AND s.name='openid'
         WHERE c.client_id=$1",
    )
    .bind(client)
    .execute(&f.db.pool)
    .await?;
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.extend_pairs([
        ("client_id", client.to_string().as_str()),
        ("redirect_uri", REDIRECT),
        ("response_type", "code"),
        ("scope", "openid"),
        ("nonce", "nonce"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    Ok(format!("/authorize?{}", query.finish()))
}

/// Waits until `count` connections wait for a lock.
async fn waiting(pool: &PgPool, count: i64) -> Result<()> {
    tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
        while sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname=current_database() AND wait_event_type='Lock'",
        )
        .fetch_one(pool)
        .await?
            != count
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    })
    .await
    .context("no request waited for the lock")?
}

/// The sign-in locks the account before it ends the sessions. An authorization that locked its
/// session first and then waited for the account would be part of a deadlock.
#[tokio::test]
async fn password_login_that_ends_sessions_and_a_resumed_authorization_do_not_deadlock()
-> Result<()> {
    let f = Fixture::new(Duration::from_secs(300), 100)
        .await?
        .context("requires PostgreSQL")?;
    let pool = &f.db.pool;
    // PostgreSQL has to find the deadlock before a lock timeout of the same length hides it.
    sqlx::query("ALTER SYSTEM SET deadlock_timeout='100ms'")
        .execute(pool)
        .await?;
    sqlx::query("SELECT pg_reload_conf()").execute(pool).await?;
    let mut state = AppState::for_tests(pool.clone())?;
    let oauth = &mut Arc::make_mut(&mut state.oauth).config;
    "https://issuer.test".clone_into(&mut oauth.issuer);
    oauth.lock_timeout_ms = 10_000;
    let authorization = crate::api::router().split_for_parts().0.with_state(state);
    let started = authorization
        .clone()
        .oneshot(Request::get(client(&f).await?).body(Body::empty())?)
        .await?;
    let login = started.headers().get(LOCATION).context("login")?.to_str()?;
    let request = url::Url::parse(login)?
        .query_pairs()
        .find_map(|(key, value)| (key == "oauth_request").then(|| value.into_owned()))
        .context("request")?;
    let browser = started.headers().get(SET_COOKIE).context("browser")?;
    let browser = browser.to_str()?.split(';').next().context("cookie")?;
    assert!(browser.starts_with(BROWSER_COOKIE));
    let resume = Request::get(format!("/authorize/resume?request_id={request}"))
        .header(
            COOKIE,
            format!("{browser}; __Host-permesi_session={}", f.first),
        )
        .body(Body::empty())?;

    // Holds the sign-in between the account and the sessions.
    sqlx::query("INSERT INTO user_mfa_state (user_id,state) VALUES ($1,'disabled') ON CONFLICT (user_id) DO NOTHING")
        .bind(f.user)
        .execute(pool)
        .await?;
    let mut gate = pool.begin().await?;
    sqlx::query("SELECT FROM user_mfa_state WHERE user_id=$1 FOR UPDATE")
        .bind(f.user)
        .execute(&mut *gate)
        .await?;
    let proof = f.proof(None).await?;
    let replica = replica_with_mfa(&f, true);
    let path = "/v1/auth/opaque/login/finish";
    let login = async { post(&replica, path, proof.payload(), &f.zero, None).await };
    let resumed = async {
        waiting(pool, 1).await?;
        Ok::<_, anyhow::Error>(authorization.clone().oneshot(resume).await?)
    };
    let open = async {
        waiting(pool, 2).await?;
        Ok(gate.commit().await?)
    };
    let (login, resumed, ()) = tokio::try_join!(login, resumed, open)?;

    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    assert_eq!(resumed.status(), StatusCode::SEE_OTHER);
    let refused = resumed.headers().get(LOCATION).context("client")?;
    assert!(refused.to_str()?.contains("error=access_denied"));
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM user_sessions WHERE user_id=$1")
        .bind(f.user)
        .fetch_one(pool)
        .await?;
    assert_eq!(left, 0, "the sign-in ends every session, as before");
    Ok(())
}
