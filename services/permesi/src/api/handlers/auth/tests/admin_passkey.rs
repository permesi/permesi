//! The one-time link and the trusted passkey, through the real routes, a real database and an
//! authenticator that signs for real.

use super::*;
use super::{
    admin_elevation::{Fixture, elevate, operator, send, settings, user},
    webauthn_exchange::Authenticator,
};
use crate::api::handlers::auth::storage;
use serde_json::Value;
use sha2::{Digest, Sha256};

const START: &str = "/v1/auth/admin/passkey/start";
const ELEVATE: &str = "/v1/auth/admin/passkey/elevate";
const LINK: &str = "/v1/auth/admin/link";
const INFRA: &str = "/v1/auth/admin/infra";
const CODE: &str = "a-code-only-the-link-carries";

/// One account with a confirmed address, a session and a stored passkey.
pub(super) struct Person {
    pub(super) id: Uuid,
    pub(super) cookie: String,
    pub(super) key: Authenticator,
}

pub(super) async fn person(state: &crate::api::AppState) -> Result<Person> {
    let id = user(&state.pool).await?;
    sqlx::query("UPDATE users SET email_verified_at=NOW(),email=id||'@example.com' WHERE id=$1")
        .bind(id)
        .execute(&state.pool)
        .await?;
    let cookie = storage::insert_session(&state.pool, id, 3600).await?;
    let key = passkey(state, id).await?;
    Ok(Person { id, cookie, key })
}

/// Registers one more passkey as the browser would, and stores it untrusted.
pub(super) async fn passkey(state: &crate::api::AppState, user: Uuid) -> Result<Authenticator> {
    let key = Authenticator::for_host("permesi.dev")?;
    let origin = "https://permesi.dev";
    let (id, challenge) = state
        .passkeys
        .register_begin(user, "user@example.com", "User", vec![1; 32], origin)
        .await?;
    let stored = state
        .passkeys
        .register_finish(id, user, &[1; 32], origin, key.register(&challenge)?)
        .await
        .map_err(|_| anyhow!("registration failed"))?;
    sqlx::query("INSERT INTO passkeys(credential_id,user_id,passkey_data) VALUES($1,$2,$3)")
        .bind(&key.id)
        .bind(user)
        .bind(crate::webauthn::serialize_passkey(&stored)?)
        .execute(&state.pool)
        .await?;
    Ok(key)
}

async fn trust(pool: &PgPool, key: &Authenticator) -> Result<()> {
    sqlx::query("UPDATE passkeys SET trusted_at=NOW() WHERE credential_id=$1")
        .bind(&key.id)
        .execute(pool)
        .await?;
    Ok(())
}

pub(super) fn request(path: &str, cookie: &str, body: &Value) -> Result<Request<Body>> {
    Ok(Request::builder()
        .method("POST")
        .uri(path)
        .header(COOKIE, format!("__Host-permesi_session={cookie}"))
        .header("origin", "https://permesi.dev")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))?)
}

/// Asks for a challenge and answers it, as the browser does.
async fn answer(app: &Router, person: &mut Person) -> Result<Value> {
    let (status, start) = send(app, request(START, &person.cookie, &json!({}))?).await?;
    anyhow::ensure!(status == StatusCode::OK, "no challenge: {status}");
    let challenge = start.get("challenge").context("challenge")?;
    let response = person.key.authenticate(challenge, person.id)?;
    Ok(json!({"auth_id": start.get("auth_id"), "response": response}))
}

/// The same answer together with the code of a link.
fn with_code(mut answer: Value, code: &str) -> Value {
    if let Some(answer) = answer.as_object_mut() {
        answer.insert("code".to_owned(), json!(code));
    }
    answer
}

async fn redeem(app: &Router, person: &mut Person, code: &str) -> Result<StatusCode> {
    let body = with_code(answer(app, person).await?, code);
    Ok(send(app, request(LINK, &person.cookie, &body)?).await?.0)
}

pub(super) async fn step_up(app: &Router, person: &mut Person) -> Result<StatusCode> {
    let body = answer(app, person).await?;
    Ok(send(app, request(ELEVATE, &person.cookie, &body)?).await?.0)
}

pub(super) async fn infra(app: &Router, cookie: &str) -> Result<StatusCode> {
    let request = Request::builder()
        .uri(INFRA)
        .header(COOKIE, format!("__Host-permesi_session={cookie}"))
        .body(Body::empty())?;
    Ok(send(app, request).await?.0)
}

/// Makes a link for the address of `person`, as the command does.
async fn link(pool: &PgPool, person: Uuid, code: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT create_operator_link($1,(SELECT email::text FROM users WHERE id=$2),86400)",
    )
    .bind(Sha256::digest(code.as_bytes()).to_vec())
    .bind(person)
    .execute(pool)
    .await?;
    Ok(())
}

/// Operators, open links, trusted passkeys, elevations and history: what a refusal must not change.
async fn facts(pool: &PgPool) -> Result<(i64, i64, i64, i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT (SELECT count(*) FROM platform_operators),(SELECT count(*) FROM operator_link),
                (SELECT count(*) FROM passkeys WHERE trusted_at IS NOT NULL),
                (SELECT count(*) FROM platform_operator_elevations),
                (SELECT count(*) FROM platform_operator_audit_log)",
    )
    .fetch_one(pool)
    .await?)
}

/// The limits have their own tests; here every case shall reach the check it is about.
pub(super) async fn forget_attempts(pool: &PgPool) -> Result<()> {
    sqlx::query("DELETE FROM admin_attempts")
        .execute(pool)
        .await?;
    Ok(())
}

const NOTHING: (i64, i64, i64, i64, i64) = (0, 1, 0, 0, 0);

#[tokio::test]
async fn operator_link_names_the_first_operator_and_the_passkey_opens_the_pages_again() -> Result<()>
{
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    let mut alice = person(&state).await?;
    let spare = passkey(&state, alice.id).await?;
    link(pool, alice.id, CODE).await?;

    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::FORBIDDEN);
    assert_eq!(redeem(&app, &mut alice, CODE).await?, StatusCode::OK);
    assert_eq!(facts(pool).await?, (1, 0, 1, 1, 2));
    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::OK);
    let trusted: Vec<u8> =
        sqlx::query_scalar("SELECT credential_id FROM passkeys WHERE trusted_at IS NOT NULL")
            .fetch_one(pool)
            .await?;
    assert_eq!(trusted, alice.key.id, "exactly the passkey that was proved");
    let methods: Vec<String> = sqlx::query_scalar(
        "SELECT action||':'||method FROM platform_operator_audit_log ORDER BY action",
    )
    .fetch_all(pool)
    .await?;
    assert_eq!(methods, ["bootstrap:operator_link", "elevate:passkey"]);

    // Ten minutes at most, however long an OpenBao token may keep the pages open.
    let short: bool = sqlx::query_scalar(
        "SELECT expires_at<=clock_timestamp()+INTERVAL '10 minutes' FROM platform_operator_elevations",
    )
    .fetch_one(pool)
    .await?;
    assert!(short);
    sqlx::query("DELETE FROM platform_operator_elevations")
        .execute(pool)
        .await?;
    assert_eq!(step_up(&app, &mut alice).await?, StatusCode::OK);
    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::OK);

    // The other passkey of the same account is not offered and would not be accepted.
    let (_, start) = send(&app, request(START, &alice.cookie, &json!({}))?).await?;
    let offered = start
        .pointer("/challenge/publicKey/allowCredentials")
        .and_then(Value::as_array)
        .context("allowed passkeys")?;
    assert_eq!(offered.len(), 1);
    alice.key = spare;
    forget_attempts(pool).await?;
    assert_eq!(step_up(&app, &mut alice).await?, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn operator_link_refuses_everything_that_is_not_its_person_code_and_time() -> Result<()> {
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    let mut alice = person(&state).await?;
    let mut mallory = person(&state).await?;
    link(pool, alice.id, "an-older-link").await?;
    link(pool, alice.id, CODE).await?;

    for code in ["", "wrong", "an-older-link"] {
        assert_eq!(redeem(&app, &mut alice, code).await?, StatusCode::FORBIDDEN);
        assert_eq!(facts(pool).await?, NOTHING, "{code}");
    }
    forget_attempts(pool).await?;
    // The right code with the wrong account.
    assert_eq!(
        redeem(&app, &mut mallory, CODE).await?,
        StatusCode::FORBIDDEN
    );
    assert_eq!(facts(pool).await?, NOTHING);

    let update =
        |sql: &'static str| async move { sqlx::query(sql).execute(pool).await.map(|_| ()) };
    update("UPDATE users SET email_verified_at=NULL").await?;
    assert_eq!(redeem(&app, &mut alice, CODE).await?, StatusCode::FORBIDDEN);
    update("UPDATE users SET email_verified_at=NOW()").await?;
    update("UPDATE operator_link SET created_at=created_at-INTERVAL '2 days',expires_at=expires_at-INTERVAL '2 days'").await?;
    assert_eq!(redeem(&app, &mut alice, CODE).await?, StatusCode::FORBIDDEN);
    assert_eq!(facts(pool).await?, NOTHING);

    // Without the person at the device a passkey is only something somebody has.
    link(pool, alice.id, CODE).await?;
    forget_attempts(pool).await?;
    alice.key.verifies = false;
    assert_eq!(
        redeem(&app, &mut alice, CODE).await?,
        StatusCode::UNAUTHORIZED
    );
    alice.key.verifies = true;
    assert_eq!(facts(pool).await?, NOTHING);

    // A passkey that disappears between the challenge and the answer.
    let body = with_code(answer(&app, &mut alice).await?, CODE);
    update("DELETE FROM passkeys").await?;
    let (status, _) = send(&app, request(LINK, &alice.cookie, &body)?).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(facts(pool).await?, NOTHING);
    let (status, _) = send(&app, request(START, &alice.cookie, &json!({}))?).await?;
    assert_eq!(status, StatusCode::CONFLICT, "an account without a passkey");
    Ok(())
}

/// An answer belongs to one account and one session and counts once.
#[tokio::test]
async fn operator_passkey_answer_is_bound_and_single_use() -> Result<()> {
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    let mut alice = person(&state).await?;
    let bob = person(&state).await?;
    link(pool, alice.id, CODE).await?;
    let other_session = storage::insert_session(pool, alice.id, 3600).await?;

    for cookie in [&other_session, &bob.cookie] {
        let body = with_code(answer(&app, &mut alice).await?, CODE);
        let (status, _) = send(&app, request(LINK, cookie, &body)?).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        // The attempt used the challenge up for its owner as well.
        let (status, _) = send(&app, request(LINK, &alice.cookie, &body)?).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(facts(pool).await?, NOTHING);
        forget_attempts(pool).await?;
    }

    // A passkey sign-in in progress is not an operator's proof.
    let (id, challenge) = state.passkeys.auth_begin("https://permesi.dev").await?;
    let body = json!({"code":CODE,"auth_id":id.to_string(),
        "response":alice.key.authenticate(&challenge, alice.id)?});
    let (status, _) = send(&app, request(LINK, &alice.cookie, &body)?).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(facts(pool).await?, NOTHING);

    let body = answer(&app, &mut alice).await?;
    let foreign = Request::builder()
        .method("POST")
        .uri(START)
        .header(COOKIE, format!("__Host-permesi_session={}", alice.cookie))
        .header("origin", "https://evil.example")
        .body(Body::empty())?;
    let foreign = app.clone().oneshot(foreign).await?;
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let body = with_code(body, CODE);
    forget_attempts(pool).await?;
    let (status, _) = send(&app, request(LINK, &alice.cookie, &body)?).await?;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&app, request(LINK, &alice.cookie, &body)?).await?;
    assert_eq!(status, StatusCode::NOT_FOUND, "the link is used up");
    Ok(())
}

/// The same link twice and an OpenBao token, all at once: one of them names the first operator.
#[tokio::test]
async fn first_operator_is_named_once_by_links_and_tokens_together() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    let mut alice = person(&state).await?;
    let bob = person(&state).await?;
    link(pool, alice.id, CODE).await?;
    let first = answer(&app, &mut alice).await?;
    let second = answer(&app, &mut alice).await?;
    let first = with_code(first, CODE);
    let second = with_code(second, CODE);
    let token = json!({"openbao_token":"s.operator"});
    let (first, second, token) = tokio::join!(
        send(&app, request(LINK, &alice.cookie, &first)?),
        send(&app, request(LINK, &alice.cookie, &second)?),
        send(
            &app,
            request("/v1/auth/admin/bootstrap", &bob.cookie, &token)?
        ),
    );
    let answers = [first?.0, second?.0, token?.0];
    let won = answers.iter().filter(|status| **status == StatusCode::OK);
    assert_eq!(won.count(), 1, "{answers:?}");
    let lost = answers
        .iter()
        .filter(|status| **status == StatusCode::NOT_FOUND);
    assert_eq!(lost.count(), 2, "{answers:?}");
    let (operators, links, ..) = facts(pool).await?;
    assert_eq!((operators, links), (1, 0));
    let bootstraps: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform_operator_audit_log WHERE action='bootstrap'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(bootstraps, 1);
    Ok(())
}

/// Not even the infrastructure operator can make a link once somebody ran the instance.
#[tokio::test]
async fn operator_link_cannot_be_made_after_the_first_operator() -> Result<()> {
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    let mut alice = person(&state).await?;
    let mut bob = person(&state).await?;
    link(pool, alice.id, CODE).await?;
    assert_eq!(redeem(&app, &mut alice, CODE).await?, StatusCode::OK);
    let refused = |result: Result<(), sqlx::Error>| {
        result
            .err()
            .and_then(|err| err.as_database_error()?.code().map(|code| code.to_string()))
    };
    let taken = refused(link(pool, bob.id, "second").await);
    assert_eq!(taken.as_deref(), Some("55000"));
    // The only operator is gone, but the history stays.
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(alice.id)
        .execute(pool)
        .await?;
    let gone = refused(link(pool, bob.id, "third").await);
    assert_eq!(gone.as_deref(), Some("55000"));
    let (status, _) = send(&app, request(START, &bob.cookie, &json!({}))?).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let body = json!({"code":"third","auth_id":Uuid::new_v4().to_string(),
        "response":bob.key.authenticate(&json!({"publicKey":{"challenge":"AAAA"}}), bob.id)?});
    let (status, _) = send(&app, request(LINK, &bob.cookie, &body)?).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

/// What a passkey opened ends with the passkey, with its trust and with the designation.
#[tokio::test]
async fn passkey_elevation_ends_with_passkey_trust_and_designation() -> Result<()> {
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    for (sql, expected) in [
        ("DELETE FROM passkeys", StatusCode::OK),
        ("UPDATE passkeys SET trusted_at=NULL", StatusCode::OK),
        (
            "UPDATE platform_operators SET token_revision=uuidv4()",
            StatusCode::OK,
        ),
        (
            "UPDATE platform_operators SET enabled=FALSE",
            StatusCode::FORBIDDEN,
        ),
    ] {
        let mut alice = person(&state).await?;
        sqlx::query("INSERT INTO platform_operators(user_id) VALUES($1)")
            .bind(alice.id)
            .execute(pool)
            .await?;
        let (status, _) = send(&app, request(START, &alice.cookie, &json!({}))?).await?;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "an untrusted passkey is not enough"
        );
        trust(pool, &alice.key).await?;
        assert_eq!(step_up(&app, &mut alice).await?, StatusCode::OK);
        assert_eq!(settings(&app, &alice.cookie).await?, StatusCode::OK);
        sqlx::query(sql).execute(pool).await?;
        assert_eq!(infra(&app, &alice.cookie).await?, expected, "{sql}");
        assert_eq!(
            settings(&app, &alice.cookie).await?,
            StatusCode::FORBIDDEN,
            "{sql}"
        );
        sqlx::query("DELETE FROM platform_operators")
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// Trust that ends between the challenge and the answer opens nothing.
#[tokio::test]
async fn passkey_elevation_rechecks_trust_and_operator_when_it_is_recorded() -> Result<()> {
    let f = Fixture::new().await?;
    let (state, app) = f.served_state()?;
    let pool = &f.db.pool;
    for (sql, expected) in [
        ("UPDATE passkeys SET trusted_at=NULL", StatusCode::OK),
        (
            "UPDATE platform_operators SET enabled=FALSE",
            StatusCode::FORBIDDEN,
        ),
    ] {
        let mut alice = person(&state).await?;
        sqlx::query("INSERT INTO platform_operators(user_id) VALUES($1)")
            .bind(alice.id)
            .execute(pool)
            .await?;
        trust(pool, &alice.key).await?;
        let body = answer(&app, &mut alice).await?;
        sqlx::query(sql).execute(pool).await?;
        let (status, _) = send(&app, request(ELEVATE, &alice.cookie, &body)?).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{sql}");
        assert_eq!(infra(&app, &alice.cookie).await?, expected, "{sql}");
        assert_eq!(
            settings(&app, &alice.cookie).await?,
            StatusCode::FORBIDDEN,
            "{sql}"
        );
    }
    Ok(())
}

/// The OpenBao token still works for whoever has one, also beside a trusted passkey.
#[tokio::test]
async fn openbao_token_still_opens_the_admin_pages() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let (_, app) = f.served_state()?;
    let (_, cookie) = operator(&f.db.pool).await?;
    assert_eq!(elevate(&app, &cookie).await?.0, StatusCode::OK);
    assert_eq!(infra(&app, &cookie).await?, StatusCode::OK);
    Ok(())
}

/// Opens the link in Chromium with the compiled web app, adds a passkey and runs the instance.
#[tokio::test]
#[ignore = "requires Chromium, Node and built WASM; run just web-test-browser"]
async fn operator_link_browser_real_postgres_and_passkey() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let id = user(pool).await?;
    sqlx::query("UPDATE users SET email_verified_at=NOW() WHERE id=$1")
        .bind(id)
        .execute(pool)
        .await?;
    let session = storage::insert_session(pool, id, 3600).await?;
    link(pool, id, CODE).await?;
    // The passkey belongs to the page's address, so its port must be known before the server starts.
    let web = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let (admission, key, kid) = test_admission_context()?;
    let token = issue_zero_token(&key, &kid, AdmissionPurpose::Account)?;
    let app = f.served_at(&format!("http://localhost:{web}"), admission)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let api = format!("http://{}", listener.local_addr()?);
    let stop = tokio_util::sync::CancellationToken::new();
    let signal = stop.clone();
    let server = tokio::spawn(async move {
        let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
        axum::serve(listener, app)
            .with_graceful_shutdown(signal.cancelled_owned())
            .await
    });
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = tokio::process::Command::new("node")
        .arg(root.join("apps/web/tests/operator_link.mjs"))
        .env("PERMESI_OPERATOR_TEST_API", api)
        .env("PERMESI_OPERATOR_TEST_PORT", web.to_string())
        .env("PERMESI_OPERATOR_TEST_SESSION", session)
        .env("PERMESI_OPERATOR_TEST_CODE", CODE)
        .env("PERMESI_OPERATOR_TEST_ADMISSION", token)
        .kill_on_drop(true)
        .output();
    let result = tokio::time::timeout(Duration::from_secs(100), output).await;
    stop.cancel();
    server.await??;
    let output = result??;
    anyhow::ensure!(
        output.status.success(),
        "Browser test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    anyhow::ensure!(
        String::from_utf8_lossy(&output.stdout).contains("operator link browser passed"),
        "Browser completion marker missing"
    );
    assert_eq!(
        facts(pool).await?,
        (1, 0, 1, 1, 6),
        "named, opened again, trust ended, trusted with a token"
    );
    Ok(())
}

/// A login with a role of its own on the fixture's database, as deployments have them.
async fn login(owner: &PgPool, grant: &str) -> Result<(String, PgPool)> {
    let (name, password) = (Uuid::new_v4().simple(), Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"r{name}\" LOGIN PASSWORD '{password}'; {}",
        grant.replace("$ROLE", &format!("\"r{name}\""))
    )))
    .execute(owner)
    .await?;
    let options = owner.connect_options();
    let dsn = format!(
        "postgres://r{name}:{password}@{}:{}/{}?sslmode=disable",
        options.get_host(),
        options.get_port(),
        options.get_database().context("database name")?
    );
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&dsn)
        .await?;
    Ok((dsn, pool))
}

/// The service can spend a link but not make one; the command's login can make one and nothing else.
#[tokio::test]
async fn operator_link_works_with_the_narrow_database_rights() -> Result<()> {
    let f = Fixture::new().await?;
    let postgres = PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    postgres.bootstrap().await?;
    let owner = &PgPoolOptions::new()
        .max_connections(5)
        .connect(&postgres.admin_dsn_for_db("permesi"))
        .await?;
    let (_, service) = login(owner, "GRANT permesi_runtime TO $ROLE").await?;
    let (dsn, maker) = login(
        owner,
        "GRANT CONNECT ON DATABASE permesi TO $ROLE;
         GRANT USAGE ON SCHEMA public TO $ROLE;
         GRANT EXECUTE ON FUNCTION create_operator_link(BYTEA,TEXT,INTEGER) TO $ROLE",
    )
    .await?;
    // As every start does, with the service's own login.
    sqlx::query("INSERT INTO email_outbox_policy(pending_cap,retained_cap) VALUES(10,20)")
        .execute(&service)
        .await?;
    let (prepared, _) = f.served_as(owner)?;
    let mut alice = person(&prepared).await?;
    let (_, app) = f.served_as(&service)?;

    let denied = |result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>| {
        let err = result.err()?;
        Some(err.as_database_error()?.code()?.to_string())
    };
    let make = "SELECT create_operator_link(sha256('a'),'alice@example.com',3600)";
    let insert = "INSERT INTO operator_link(code_hash,email,expires_at) VALUES (sha256('a'),'alice@example.com',NOW()+INTERVAL '1 hour')";
    for sql in [
        make,
        insert,
        "UPDATE operator_link SET email='a@example.com'",
    ] {
        let code = denied(sqlx::query(sql).execute(&service).await);
        assert_eq!(code.as_deref(), Some("42501"), "service: {sql}");
    }
    for sql in [insert, "SELECT * FROM operator_link", "SELECT * FROM users"] {
        let code = denied(sqlx::query(sql).execute(&maker).await);
        assert_eq!(code.as_deref(), Some("42501"), "command: {sql}");
    }

    // The command itself, as the infrastructure operator runs it.
    let email: String = sqlx::query_scalar("SELECT email::text FROM users WHERE id=$1")
        .bind(alice.id)
        .fetch_one(owner)
        .await?;
    let args = || -> Result<_> {
        Ok(crate::cli::actions::operator_link::Args {
            database: service_utils::database::ConnectionTarget::parse(&dsn, true)?,
            email: email.clone(),
            valid_hours: 24,
            frontend: "https://permesi.dev".to_owned(),
        })
    };
    let mut printed = Vec::new();
    crate::cli::actions::operator_link::write_link(args()?, &mut printed).await?;
    let printed = String::from_utf8(printed)?;
    let code = printed
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("https://permesi.dev/operator#token="))
        .context("the link")?;
    let kept: bool = sqlx::query_scalar("SELECT code_hash=sha256($1::bytea) FROM operator_link")
        .bind(code.as_bytes())
        .fetch_one(owner)
        .await?;
    assert!(kept, "only the hash of the printed code is stored");

    assert_eq!(redeem(&app, &mut alice, code).await?, StatusCode::OK);
    assert_eq!(infra(&app, &alice.cookie).await?, StatusCode::OK);
    assert_eq!(step_up(&app, &mut alice).await?, StatusCode::OK);

    // The same rights are enough to end the trust and to give it again.
    f.openbao_token(3600, Duration::ZERO).await;
    forget_attempts(owner).await?;
    let ended = super::admin_passkey_trust::untrust(&app, &alice.cookie, &alice.key.id).await?;
    assert_eq!(ended.0, StatusCode::NO_CONTENT);
    let again = super::admin_passkey_trust::trust(&app, &mut alice).await?;
    assert_eq!(again, StatusCode::OK);
    let mails: i64 =
        sqlx::query_scalar("SELECT count(*) FROM email_outbox WHERE purpose='security_notice'")
            .fetch_one(owner)
            .await?;
    assert_eq!(mails, 2);

    let mut nothing = Vec::new();
    let refused = crate::cli::actions::operator_link::write_link(args()?, &mut nothing).await;
    assert!(refused.is_err_and(|err| err.to_string().contains("already had an operator")));
    assert!(nothing.is_empty(), "a refused command prints no link");
    Ok(())
}

/// An operator cannot lock themselves out by removing the passkey that opens the admin pages.
#[tokio::test]
async fn last_trusted_passkey_of_an_operator_stays() -> Result<()> {
    let f = Fixture::new().await?;
    let (admission, signing, kid) = test_admission_context()?;
    let zero = issue_zero_token(&signing, &kid, AdmissionPurpose::Account)?;
    let (mut state, _) = f.served_state()?;
    state.admission = admission;
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let pool = &f.db.pool;
    let alice = person(&state).await?;
    let spare = passkey(&state, alice.id).await?;
    sqlx::query("INSERT INTO platform_operators(user_id) VALUES($1)")
        .bind(alice.id)
        .execute(pool)
        .await?;
    trust(pool, &alice.key).await?;
    let remove = |key: &Authenticator| -> Result<Request<Body>> {
        use base64::Engine as _;
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&key.id);
        Ok(Request::builder()
            .method("DELETE")
            .uri(format!("/v1/me/webauthn/credentials/{id}"))
            .header(COOKIE, format!("__Host-permesi_session={}", alice.cookie))
            .header("origin", "https://permesi.dev")
            .header("x-permesi-zero-token", &zero)
            .body(Body::empty())?)
    };
    let last = app.clone().oneshot(remove(&alice.key)?).await?.status();
    assert_eq!(last, StatusCode::CONFLICT);
    trust(pool, &spare).await?;
    let other = app.clone().oneshot(remove(&alice.key)?).await?.status();
    assert_eq!(other, StatusCode::NO_CONTENT);
    let left: Vec<Vec<u8>> = sqlx::query_scalar("SELECT credential_id FROM passkeys")
        .fetch_all(pool)
        .await?;
    assert_eq!(left, [spare.id]);
    Ok(())
}
