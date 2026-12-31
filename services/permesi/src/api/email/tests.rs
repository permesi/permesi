//! Real database leases, authority checks, and authenticated delivery. No test assumes SMTP acceptance from a row alone.
use super::*;
use anyhow::Context as _;
use sqlx::Row as _;
use uuid::Uuid;
mod metadata;
mod notice;
mod refusal;
mod smtp;

/// Read a real worker's metrics through the private route, never by inspecting its counters.
async fn metric_samples(metrics: &Arc<EmailMetrics>) -> Result<String> {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt as _;
    let response = metrics
        .router()
        .oneshot(Request::get("/metrics").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    Ok(String::from_utf8(
        to_bytes(response.into_body(), 16 * 1024).await?.to_vec(),
    )?)
}

fn metric_sample<'a>(body: &'a str, name: &str) -> Result<&'a str> {
    body.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .with_context(|| format!("missing metric {name}"))
}
/// Fresh owned database; unavailable dependencies fail these security regressions explicitly.
async fn database() -> Result<(test_support::postgres::PostgresContainer, PgPool)> {
    use sqlx::Connection as _;
    test_support::runtime::ensure_container_runtime()?;
    let postgres = test_support::postgres::PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    let mut connection = sqlx::PgConnection::connect(&postgres.admin_dsn()).await?;
    test_support::sql::execute_script(
        &mut connection,
        "02_permesi.sql",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../db/sql/02_permesi.sql"
        )),
    )
    .await?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&postgres.admin_dsn())
        .await?;
    fixtures::initialize(&pool).await?;
    Ok((postgres, pool))
}

/// Startup refuses a database without the tables this version writes to.
#[tokio::test]
async fn schema_check_refuses_an_older_database() -> Result<()> {
    let (_postgres, pool) = database().await?;
    crate::api::check_schema(&pool).await?;
    for (change, undo) in [
        (
            "ALTER TABLE application_audit_log RENAME TO old_name",
            "ALTER TABLE old_name RENAME TO application_audit_log",
        ),
        (
            "ALTER TABLE user_deletion_audit_log RENAME TO old_name",
            "ALTER TABLE old_name RENAME TO user_deletion_audit_log",
        ),
        (
            "ALTER TABLE user_profile_audit_log RENAME TO old_name",
            "ALTER TABLE old_name RENAME TO user_profile_audit_log",
        ),
        (
            "ALTER TABLE users ALTER COLUMN opaque_registration_record SET NOT NULL",
            "ALTER TABLE users ALTER COLUMN opaque_registration_record DROP NOT NULL",
        ),
        (
            "ALTER TABLE email_outbox DISABLE TRIGGER email_history",
            "ALTER TABLE email_outbox ENABLE TRIGGER email_history",
        ),
        (
            "ALTER TABLE totp_credentials RENAME COLUMN locked_until TO old_name",
            "ALTER TABLE totp_credentials RENAME COLUMN old_name TO locked_until",
        ),
        (
            "ALTER TABLE network_bans RENAME TO old_name",
            "ALTER TABLE old_name RENAME TO network_bans",
        ),
        (
            "ALTER TABLE user_public_keys RENAME TO old_name",
            "ALTER TABLE old_name RENAME TO user_public_keys",
        ),
    ] {
        sqlx::raw_sql(change).execute(&pool).await?;
        assert!(crate::api::check_schema(&pool).await.is_err(), "{change}");
        sqlx::raw_sql(undo).execute(&pool).await?;
    }
    crate::api::check_schema(&pool).await?;
    sqlx::raw_sql("UPDATE schema_revisions SET revision = 1")
        .execute(&pool)
        .await?;
    let refusal = crate::api::check_schema(&pool).await;
    assert!(
        refusal.is_err_and(|error| error.to_string().contains("has revision 1")),
        "an older revision names itself"
    );
    // The schema itself refuses that older database too, before it changes anything.
    let schema = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../db/sql/02_permesi.sql"
    ));
    let mut connection = pool.acquire().await?;
    let refusal =
        test_support::sql::execute_script(&mut connection, "02_permesi.sql", schema).await;
    assert!(
        refusal.is_err_and(|error| format!("{error:#}").contains("belongs to Permesi 0.6")),
        "the schema must refuse an older database"
    );
    sqlx::query("ROLLBACK").execute(&mut *connection).await?;
    sqlx::query("UPDATE schema_revisions SET revision = $1")
        .bind(crate::api::SCHEMA_REVISION)
        .execute(&mut *connection)
        .await?;
    // Applying the current schema again changes nothing.
    test_support::sql::execute_script(&mut connection, "02_permesi.sql", schema).await?;
    Ok(())
}

/// Rows the trigger missed go with the regular maintenance.
#[tokio::test]
async fn maintenance_trims_finished_mail_of_one_account() -> Result<()> {
    let (_postgres, pool) = database().await?;
    for n in 0..7 {
        enqueue_for(&pool, &format!("mail{n}@example.com")).await?;
    }
    sqlx::raw_sql(
        "ALTER TABLE email_outbox DISABLE TRIGGER email_history;
         UPDATE email_outbox SET status='failed',outcome='smtp_rejected';
         UPDATE email_outbox SET user_id=(SELECT user_id FROM email_outbox LIMIT 1);",
    )
    .execute(&pool)
    .await?;
    let held = "SELECT count(*),(SELECT count(*) FROM email_outbox_slot WHERE holder IS NOT NULL)
                FROM email_outbox";
    let before: (i64, i64) = sqlx::query_as(held).fetch_one(&pool).await?;
    assert_eq!(before, (7, 7));
    sqlx::query("SELECT maintain_email_outbox()")
        .execute(&pool)
        .await?;
    let after: (i64, i64) = sqlx::query_as(held).fetch_one(&pool).await?;
    assert_eq!(after, (4, 4));
    Ok(())
}

/// The test writer uses the production slot/AEAD transaction with independent fixture authority.
async fn enqueue(pool: &PgPool) -> Result<Uuid> {
    enqueue_for(pool, "recipient@example.test").await
}

/// Commit an independent synthetic recipient and sealed verification job in a single transaction.
async fn enqueue_for(pool: &PgPool, recipient: &str) -> Result<Uuid> {
    let mut tx = pool.begin().await?;
    let slots = producer::Slots::reserve(&mut tx, payload::Purpose::Verification).await?;
    let user: Uuid = sqlx::query_scalar(
        "INSERT INTO users(email,opaque_registration_record) VALUES($1,'a'::bytea) RETURNING id",
    )
    .bind(recipient)
    .fetch_one(&mut *tx)
    .await?;
    let (id,revision,deadline)=sqlx::query_as("INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) VALUES($1,sha256(uuidv4()::text::bytea),now()+interval '1 hour') RETURNING id,(SELECT authorization_revision FROM users WHERE id=$1),expires_at").bind(user).fetch_one(&mut *tx).await?;
    slots
        .enqueue(
            &mut tx,
            &fixtures::writer(),
            producer::Capability {
                purpose: payload::Purpose::Verification,
                user,
                verifier: Some(id),
                revision,
                deadline,
                recipient,
                link: "https://permesi.test/verify-email#token=private-test-capability",
            },
        )
        .await?;
    tx.commit().await?;
    Ok(id)
}

/// Crashes leave sealed mail and its slots intact; reclaimed mail cannot be acknowledged by a stale worker.
#[tokio::test]
async fn expired_lease_recovers_after_one_hundred_attempts_then_erases_authority() -> Result<()> {
    let (_pg, pool) = database().await?;
    enqueue(&pool).await?;
    let d = fixtures::delivery(1)?;
    let cfg = EmailWorkerConfig::new();
    sqlx::query("UPDATE email_outbox SET attempts=100")
        .execute(&pool)
        .await?;
    let (a, b) = tokio::join!(
        storage::claim(&pool, &d, payload::Purpose::Verification),
        storage::claim(&pool, &d, payload::Purpose::Verification)
    );
    let mut receipts = [a?, b?].into_iter().flatten();
    let old = receipts.next().context("claim")?;
    assert!(receipts.next().is_none());
    assert_eq!(old.attempts, 101);
    let mut unlocked = pool.begin().await?;
    sqlx::query("SELECT id FROM email_outbox FOR UPDATE NOWAIT")
        .execute(&mut *unlocked)
        .await?;
    unlocked.rollback().await?;
    sqlx::query("UPDATE email_outbox SET claim_expires_at=clock_timestamp()-interval '1 second'")
        .execute(&pool)
        .await?;
    assert!(!storage::complete(&pool, &d, &cfg, &old, Ok(())).await?);
    let next = storage::claim(&pool, &d, payload::Purpose::Verification)
        .await?
        .context("replacement")?;
    assert_ne!(old.lease, next.lease);
    assert_eq!(old.identity.message_id, next.identity.message_id);
    let rejected = Err(transport::RelayFailure::Permanent.into());
    assert!(!storage::complete(&pool, &d, &cfg, &old, rejected).await?);
    let transient = Err(transport::RelayFailure::Transient.into());
    assert!(!storage::complete(&pool, &d, &cfg, &old, transient).await?);
    assert_eq!(
        storage::preflight(&pool, &d, &next).await?,
        storage::Preflight::Ready
    );
    assert!(storage::complete(&pool, &d, &cfg, &next, transient).await?);
    let sealed:bool=sqlx::query_scalar("SELECT status='pending' AND attempts=102 AND key_id IS NOT NULL AND next_attempt_at>now() FROM email_outbox").fetch_one(&pool).await?;
    assert!(sealed);
    sqlx::query("UPDATE email_outbox SET next_attempt_at=now()")
        .execute(&pool)
        .await?;
    let last = storage::claim(&pool, &d, payload::Purpose::Verification)
        .await?
        .context("last")?;
    assert!(storage::complete(&pool, &d, &cfg, &last, Ok(())).await?);
    assert!(!storage::complete(&pool, &d, &cfg, &last, Ok(())).await?);
    let r=sqlx::query("SELECT sealed_payload IS NULL AND verification_id IS NULL AND key_id IS NULL AND outcome='smtp_accepted' AS erased,(SELECT count(*) FROM email_outbox_slot WHERE holder IS NOT NULL) AS held FROM email_outbox").fetch_one(&pool).await?;
    assert!(r.get::<bool, _>("erased"));
    assert_eq!(r.get::<i64, _>("held"), 1);
    sqlx::query("UPDATE email_outbox SET created_at=now()-interval '9 days',terminal_at=now()-interval '25 hours'").execute(&pool).await?;
    sqlx::query("SELECT maintain_email_outbox()")
        .execute(&pool)
        .await?;
    let held = "SELECT count(*) FROM email_outbox_slot WHERE holder IS NOT NULL";
    assert_eq!(
        sqlx::query_scalar::<_, i64>(held).fetch_one(&pool).await?,
        0
    );
    // Password-reset mail keeps its place for a week.
    enqueue_for(&pool, "reset@example.com").await?;
    for (age, kept) in [("25 hours", 1), ("8 days", 0)] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "UPDATE email_outbox SET status='failed',outcome='expired' WHERE status='pending';
             UPDATE email_outbox SET purpose='password_reset',created_at=now()-interval '9 days',
                 terminal_at=now()-interval '{age}';
             SELECT maintain_email_outbox()"
        )))
        .execute(&pool)
        .await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>(held).fetch_one(&pool).await?,
            kept,
            "{age}"
        );
    }
    Ok(())
}
/// A fully acknowledged queue can still exhaust admission until retained rows are purged.
#[tokio::test]
async fn queue_metrics_expose_retained_admission_pressure() -> Result<()> {
    let (_pg, pool) = database().await?;
    sqlx::query("UPDATE email_outbox_policy SET pending_cap=2,retained_cap=2")
        .execute(&pool)
        .await?;
    enqueue(&pool).await?;
    sqlx::query("UPDATE email_outbox SET status='sent',outcome='smtp_accepted'")
        .execute(&pool)
        .await?;
    let metrics = Arc::new(EmailMetrics::default());
    let stop = CancellationToken::new();
    let monitor = metrics.monitor(&pool, &stop);
    let inspect = async {
        loop {
            let samples = metric_samples(&metrics).await?;
            if metric_sample(&samples, "permesi_email_queue_snapshot_stale")? == "0" {
                assert_eq!(metric_sample(&samples, "permesi_email_pending_depth")?, "0");
                assert_eq!(
                    metric_sample(&samples, "permesi_email_retained_depth")?,
                    "1"
                );
                assert_eq!(
                    metric_sample(&samples, "permesi_email_retained_capacity")?,
                    "2"
                );
                return anyhow::Ok(());
            }
            tokio::task::yield_now().await;
        }
    };
    let ((), result) = tokio::join!(monitor, async {
        let checked = tokio::time::timeout(Duration::from_secs(3), inspect).await;
        stop.cancel();
        checked
    });
    result??;
    Ok(())
}

/// Lost authority never becomes sendable, even with a valid lease and a different live sibling verifier.
#[tokio::test]
async fn only_exact_live_verifier_and_current_identity_authorize_delivery() -> Result<()> {
    let (_pg, pool) = database().await?;
    let d = fixtures::delivery(1)?;
    for (mutation, preflight, outcome) in [
        (
            "UPDATE email_verification_tokens SET consumed_at=now()",
            storage::Preflight::RetiredCancelled,
            "cancelled",
        ),
        (
            "DELETE FROM email_verification_tokens",
            storage::Preflight::RetiredCancelled,
            "cancelled",
        ),
        (
            "UPDATE users SET authorization_revision=uuidv4()",
            storage::Preflight::RetiredCancelled,
            "cancelled",
        ),
        (
            "UPDATE users SET email='other@example.test'",
            storage::Preflight::RetiredCancelled,
            "cancelled",
        ),
        (
            "UPDATE email_verification_tokens SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour'",
            storage::Preflight::RetiredExpired,
            "expired",
        ),
    ] {
        enqueue(&pool).await?;
        let claim = storage::claim(&pool, &d, payload::Purpose::Verification)
            .await?
            .context("claim")?;
        sqlx::query(sqlx::AssertSqlSafe(mutation))
            .execute(&pool)
            .await?;
        sqlx::query("INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) SELECT id,sha256(uuidv4()::text::bytea),now()+interval '1 hour' FROM users").execute(&pool).await?;
        assert_eq!(storage::preflight(&pool, &d, &claim).await?, preflight);
        let code: String = sqlx::query_scalar("SELECT outcome FROM email_outbox")
            .fetch_one(&pool)
            .await?;
        assert_eq!(code, outcome);
        sqlx::query("DELETE FROM email_outbox")
            .execute(&pool)
            .await?;
        sqlx::query("DELETE FROM users").execute(&pool).await?;
    }
    Ok(())
}
/// In-memory trace capture never writes the synthetic capability to an artifact.
#[derive(Clone)]
struct TraceSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for TraceSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("capture poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Real least-privilege logins claim/complete messages and retain valid leases across schema reapply.
#[tokio::test]
async fn outbox_runtime_login_and_schema_reapplication_preserve_claims() -> Result<()> {
    use sqlx::Connection as _;
    test_support::runtime::ensure_container_runtime()?;
    let postgres = test_support::postgres::PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    postgres.bootstrap().await?;
    let name = format!("outbox_runtime_{}", uuid::Uuid::new_v4().simple());
    let password = uuid::Uuid::new_v4().simple().to_string();
    let mut admin = sqlx::PgConnection::connect(&postgres.admin_dsn_for_db("permesi")).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {name} LOGIN PASSWORD '{password}'; GRANT permesi_runtime TO {name};"
    )))
    .execute(&mut admin)
    .await?;
    let options = sqlx::postgres::PgConnectOptions::new()
        .host("127.0.0.1")
        .port(postgres.host_port())
        .database("permesi")
        .username(&name)
        .password(&password);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_with(options)
        .await?;
    let privileged: bool = sqlx::query_scalar(
        "SELECT rolsuper OR rolcreaterole OR rolbypassrls FROM pg_roles WHERE rolname=current_user",
    )
    .fetch_one(&pool)
    .await?;
    assert!(!privileged);
    fixtures::initialize(&pool).await?;
    enqueue(&pool).await?;
    let delivery = fixtures::delivery(1)?;
    let config = EmailWorkerConfig::new();
    let receipt = storage::claim(&pool, &delivery, payload::Purpose::Verification)
        .await?
        .context("runtime claim")?;
    // The worker refuses a queue without the rule for finished messages.
    sqlx::raw_sql(
        "ALTER TABLE email_outbox RENAME CONSTRAINT email_outbox_disposition_check TO other",
    )
    .execute(&mut admin)
    .await?;
    assert!(delivery.initialize(&pool).await.is_err());
    sqlx::raw_sql(
        "ALTER TABLE email_outbox RENAME CONSTRAINT other TO email_outbox_disposition_check",
    )
    .execute(&mut admin)
    .await?;
    delivery.initialize(&pool).await?;
    let rejection = Err(transport::RelayFailure::Permanent.into());
    assert!(storage::complete(&pool, &delivery, &config, &receipt, rejection).await?);
    enqueue_for(&pool, "another@example.test").await?;
    let next = storage::claim(&pool, &delivery, payload::Purpose::Verification)
        .await?
        .context("next runtime claim")?;
    assert!(storage::complete(&pool, &delivery, &config, &next, Ok(())).await?);
    let outcomes =
        sqlx::query_scalar::<_, String>("SELECT outcome FROM email_outbox ORDER BY outcome")
            .fetch_all(&pool)
            .await?;
    assert_eq!(outcomes, ["smtp_accepted", "smtp_rejected"]);
    Ok(())
}

/// The first failure is a warning and the next one an error. Each says why, and none repeats what
/// the error text holds.
#[tokio::test]
async fn storage_failure_is_logged_with_its_kind_and_without_its_text() -> Result<()> {
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut log = self.0.lock().map_err(|_| std::io::ErrorKind::Other)?;
            log.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let mut config = fixtures::delivery(1)?;
    config.database_timeout_ms = 7;
    let Err(late) = bounded(&config, std::future::pending::<Result<()>>()).await else {
        anyhow::bail!("expected the deadline");
    };
    // This server never answers, so no step gets a connection.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = silent.local_addr()?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy(&format!("postgres://permesi@{address}/permesi"))?;
    let Err(waiting) = crate::api::handlers::auth::operations::begin(&pool, 7).await else {
        anyhow::bail!("expected no connection");
    };
    let Err(step) = storage::maintain(&pool, &config).await else {
        anyhow::bail!("expected no connection for the step");
    };
    tracing::subscriber::with_default(subscriber, || {
        let timed_out = anyhow::Error::new(sqlx::Error::PoolTimedOut).context("alice@example.com");
        report_storage_failure(Purpose::PasswordReset, 1, &timed_out);
        let other = anyhow::anyhow!("no key for alice@example.com");
        report_storage_failure(Purpose::Verification, 2, &other);
        report_storage_failure(
            Purpose::SecurityNotice,
            1,
            &late.context("alice@example.com"),
        );
        let waiting = waiting.context("alice@example.com");
        report_storage_failure(Purpose::Verification, 1, &waiting);
        report_storage_failure(Purpose::SecurityNotice, 1, &step);
    });
    let written = String::from_utf8(log.0.lock().map_err(|_| anyhow::anyhow!("log"))?.clone())?;
    let lines: Vec<&str> = written.lines().collect();
    let [first, second, third, fourth, fifth] = lines[..] else {
        anyhow::bail!("expected five lines: {written}");
    };
    assert!(
        first.contains("WARN") && first.contains("password_reset"),
        "{first}"
    );
    assert!(
        first.contains("timed out waiting for a connection"),
        "{first}"
    );
    assert!(
        second.contains("ERROR") && second.contains("verify_email"),
        "{second}"
    );
    assert!(second.contains("not a database error"), "{second}");
    assert!(
        third.contains("WARN") && third.contains("deadline exceeded after 7 ms"),
        "{third}"
    );
    assert!(
        fourth.contains("deadline exceeded after 7 ms while getting a connection"),
        "{fourth}"
    );
    assert!(fifth.contains("deadline exceeded after 7 ms"), "{fifth}");
    assert!(!written.contains("alice"), "{written}");
    Ok(())
}
