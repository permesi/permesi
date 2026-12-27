//! Two fresh replicas share PostgreSQL and one transit authority. Delaying the
//! first datakey response makes the other replica complete bootstrap first.
use super::DekManager;
use crate::{cli::globals::GlobalArgs, totp::TotpService};
use anyhow::{Result, ensure};
use axum::{Json, Router, routing::post};
use base64ct::{Base64, Encoding};
use openbao_client::{OpenBaoTarget, OpenBaoTransport};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::Notify, time::timeout};

const DEADLINE: Duration = Duration::from_secs(15);

/// Returns separate deterministic, test-only key material for two generation calls.
fn material(first: bool) -> Value {
    let byte = if first { 1 } else { 2 };
    json!({"data":{
        "ciphertext": format!("vault:v1:fixture-{byte}"),
        "plaintext": Base64::encode_string(&[byte; 32]),
    }})
}

/// Holds the first transit reply until the competing replica has finished its normal startup.
async fn transit(arrived: Arc<Notify>, release: Arc<Notify>) -> Result<GlobalArgs> {
    let started = Arc::new(AtomicBool::new(false));
    let generate = move || {
        let (started, arrived, release) = (started.clone(), arrived.clone(), release.clone());
        async move {
            let first = !started.swap(true, Ordering::SeqCst);
            if first {
                arrived.notify_one();
                release.notified().await;
            }
            Json(material(first))
        }
    };
    let routes = Router::new()
        .route("/v1/transit/permesi/datakey/plaintext/totp", post(generate))
        .route(
            "/v1/transit/permesi/decrypt/totp",
            post(|Json(request): Json<Value>| async move {
                match request.get("ciphertext").and_then(Value::as_str) {
                    Some("vault:v1:fixture-1") => Ok(Json(material(true))),
                    Some("vault:v1:fixture-2") => Ok(Json(material(false))),
                    _ => Err(http::StatusCode::BAD_REQUEST),
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, routes).await });
    let transport = OpenBaoTransport::from_target("test", OpenBaoTarget::parse(&url)?)?;
    let mut globals = GlobalArgs::new(url, transport);
    globals.openbao_transit_mount = "transit/permesi".to_owned();
    Ok(globals)
}

/// The original owner can confirm on the other replica with the first enrollment code.
async fn cross_replica_confirmation(
    pool: &PgPool,
    first: DekManager,
    second: DekManager,
) -> Result<()> {
    let user = uuid::Uuid::new_v4();
    let email = "bootstrap-owner@example.test";
    sqlx::query(
        "INSERT INTO users (id,email,opaque_registration_record,status) VALUES ($1,$2,$3,'active')",
    )
    .bind(user)
    .bind(email)
    .bind(b"fixture".as_slice())
    .execute(pool)
    .await?;
    let enroll = TotpService::new(first, pool.clone(), "Qualification".to_owned());
    let verify = TotpService::new(second, pool.clone(), "Qualification".to_owned());
    let (secret, _, credential) = enroll.enroll_begin(user, email, None).await?;
    let key = base32::RFC4648_NOPAD
        .decode(&secret)
        .map_err(|_| anyhow::anyhow!("Invalid enrollment encoding"))?;
    let code = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(key)
        .with_account_name(email.to_owned())
        .build()?
        .generate_current()
        .to_string();
    ensure!(
        verify
            .enroll_confirm(user, credential, &code, None, None)
            .await?,
        "Owner's code was refused"
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_initialization_shares_one_key_for_cross_replica_enrollment() -> Result<()> {
    let postgres = test_support::postgres::PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    let pool = PgPool::connect(&postgres.admin_dsn()).await?;
    sqlx::Executor::execute(
        &pool,
        sqlx::AssertSqlSafe(test_support::sql::strip_psql_meta_commands(include_str!(
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../db/sql/02_permesi.sql")
        ))),
    )
    .await?;

    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let globals = transit(arrived.clone(), release.clone()).await?;
    let slow = DekManager::new(globals.clone());
    let fast = DekManager::new(globals);
    let task = tokio::spawn({
        let (replica, db) = (slow.clone(), pool.clone());
        async move { replica.init(&db).await }
    });
    timeout(DEADLINE, arrived.notified()).await?;
    timeout(DEADLINE, fast.init(&pool)).await??;
    release.notify_one();
    timeout(DEADLINE, task).await???;

    let counts: (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status='active'), count(*) FILTER (WHERE status='decrypt_only') FROM totp_deks",
    ).fetch_one(&pool).await?;
    assert_eq!(counts, (1, 0));
    let active = slow.get_active_dek_id(&pool).await?;
    assert!(slow.get_dek(active).is_some() && fast.get_dek(active).is_some());
    cross_replica_confirmation(&pool, slow, fast).await
}
