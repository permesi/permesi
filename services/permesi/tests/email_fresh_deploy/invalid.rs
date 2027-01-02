//! Bad configuration, keys or schema stop the candidate before it listens; a valid offline relay does not.
//!
//! Flow Overview: on one fresh canonical deployment, each case changes exactly one input (a CLI
//! value, an OpenBao record or the target database), launches the shipped binary and requires a
//! non-zero exit with the diagnostic of the intended check while its public port never accepts a
//! connection. The canonical database must be byte-for-byte unchanged afterwards. The last launch
//! is valid with an unreachable relay and must reach IAM readiness, so the refusals cannot be
//! explained by the missing relay.

use super::{
    fixture::{Fixture, Launch, Tweak},
    outbox::{Counts, rows_of, schema_digest},
};
use anyhow::{Result, ensure};
use serde_json::json;
use sqlx::{Connection as _, PgConnection};
use std::{cell::Cell, net::SocketAddr};
use test_support::relay::OfflineRelay;
use tokio::time::{Duration, timeout};

const FIXTURE_BUDGET: Duration = Duration::from_secs(150);
const CASE_BUDGET: Duration = Duration::from_secs(300);
// Startup checks the whole schema before it touches the mail policy, so a database with no mail
// tables and one with an unsupported outbox are refused with the message that names the remedy.
const UNSUPPORTED_LAYOUT: &str = "the database schema is older than this version: stop Permesi and apply db/sql/upgrade_permesi.sql";
const CANONICAL_OUTBOX: &str = "id uuid PRIMARY KEY, to_email citext NOT NULL, purpose text, user_id uuid, \
    user_revision uuid, verification_id uuid, reset_id uuid, deliver_by timestamptz, message_id text, \
    {payload}, key_id text, status email_outbox_status NOT NULL DEFAULT 'pending', attempts bigint NOT NULL DEFAULT 0, \
    outcome text, created_at timestamptz NOT NULL DEFAULT now(), next_attempt_at timestamptz, terminal_at timestamptz, \
    claim_id uuid, claim_expires_at timestamptz";

/// Runs every refusal and the valid-offline control, tearing down on every path.
pub(super) async fn run() -> Result<String> {
    let fixture = timeout(FIXTURE_BUDGET, Fixture::start())
        .await
        .map_err(|_| anyhow::anyhow!("Owned fixture startup exceeded its budget"))??;
    let verdict = timeout(CASE_BUDGET, scenario(&fixture))
        .await
        .map_err(|_| anyhow::anyhow!("Invalid input case exceeded its budget"));
    let removed = Box::pin(fixture.close()).await;
    let evidence = verdict??;
    removed?;
    Ok(format!("{evidence} cleanup=true"))
}

/// Launches candidates that must refuse, counting each one that exits for its intended reason.
struct Refusals<'a> {
    fixture: &'a Fixture,
    relay: SocketAddr,
    count: Cell<usize>,
}

impl Refusals<'_> {
    /// A valid configuration against the canonical database and an unreachable relay.
    fn valid(&self) -> Launch {
        Launch::new(self.relay)
    }

    async fn check(&self, launch: Launch, cause: &str) -> Result<()> {
        self.fixture.refuse(&launch).await?.because(cause)?;
        self.count.set(self.count.get() + 1);
        Ok(())
    }

    /// Missing or malformed configuration is rejected by the shipped argument checks.
    async fn configuration(&self) -> Result<()> {
        let cases = [
            (Tweak::Drop("--smtp-host"), "SMTP host required"),
            (Tweak::Drop("--smtp-port"), "SMTP port required"),
            (Tweak::Drop("--smtp-from"), "SMTP sender required"),
            (Tweak::Drop("--smtp-tls"), "invalid SMTP TLS policy"),
            (
                Tweak::Set("--smtp-from", "not a mailbox".into()),
                "invalid SMTP sender",
            ),
            (
                Tweak::Set("--smtp-host", "relay.permesi.test".into()),
                "invalid SMTP TLS policy",
            ),
            (
                Tweak::Set("--smtp-ca-pem-file", "/nonexistent/ca.pem".into()),
                "cannot read SMTP CA",
            ),
            (
                Tweak::Set("--email-lease-seconds", "41".into()),
                "invalid email operation deadlines",
            ),
            (Tweak::Set("--smtp-port", "0".into()), "--smtp-port"),
        ];
        for (tweak, cause) in cases {
            self.check(self.valid().tweak(tweak), cause).await?;
        }
        Ok(())
    }

    /// A missing or malformed key ring or configuration record stops startup after OpenBao login.
    async fn secrets(&self) -> Result<()> {
        let fixture = self.fixture;
        fixture.remove_secret("email-outbox").await?;
        self.check(self.valid(), "outbox key read failed").await?;
        fixture.restore_secrets().await?;
        fixture
            .put_secret(
                "email-outbox",
                json!({"active_kid": "fixture", "keys": {"fixture": "AAAA"}}),
            )
            .await?;
        self.check(self.valid(), "invalid email key length").await?;
        fixture.restore_secrets().await?;
        fixture
            .put_secret("email-outbox", json!({"active_kid": "absent", "keys": {}}))
            .await?;
        self.check(self.valid(), "invalid email key ring size")
            .await?;
        fixture.restore_secrets().await?;
        // Asking for bucket keys from OpenBao without a readable record must not start.
        let bucket = self
            .valid()
            .tweak(Tweak::Set(
                "--avatar-s3-endpoint",
                "https://s3.permesi.test".into(),
            ))
            .tweak(Tweak::Set("--avatar-s3-bucket", "avatars".into()))
            .tweak(Tweak::Set(
                "--avatar-s3-credential-source",
                "openbao".into(),
            ));
        self.check(bucket, "OpenBao avatar S3 credential read failed")
            .await?;
        fixture.remove_secret("config").await?;
        self.check(self.valid(), "bao kv read failed").await?;
        fixture.restore_secrets().await?;
        fixture
            .put_secret(
                "config",
                json!({"opaque_server_seed": "!", "mfa_recovery_pepper": "!"}),
            )
            .await?;
        self.check(self.valid(), "opaque seed is not valid base64")
            .await?;
        fixture.restore_secrets().await
    }

    /// A database with no mail tables is refused and left untouched.
    async fn empty_schema(&self, canonical: &str) -> Result<()> {
        let mut empty = self.fixture.create_database("emptyschema").await?;
        let before = schema_digest(&mut empty).await?;
        ensure!(before != canonical, "The canonical schema digest was empty");
        self.check(self.valid().database("emptyschema"), UNSUPPORTED_LAYOUT)
            .await?;
        ensure!(
            schema_digest(&mut empty).await? == before,
            "The refusal changed an empty database"
        );
        empty.close().await?;
        Ok(())
    }

    /// Half-configured databases keep a valid policy relation and slot table, so only the outbox
    /// layout can explain a refusal. The empty-policy ones would otherwise take the first policy write.
    async fn half_configured(&self) -> Result<usize> {
        let retired = "id uuid PRIMARY KEY, to_email text NOT NULL, payload_json jsonb NOT NULL, \
                       status email_outbox_status NOT NULL DEFAULT 'pending'";
        let wrong_type = CANONICAL_OUTBOX.replace("{payload}", "sealed_payload text");
        let cases = [
            ("retiredempty", retired.to_owned(), None),
            ("retiredcapped", retired.to_owned(), Some((10_000, 20_000))),
            ("wrongtype", wrong_type, None),
        ];
        let total = cases.len();
        for (name, outbox, caps) in cases {
            let mut shaped = self.fixture.create_database(name).await?;
            build_half_configured(&mut shaped, &outbox, caps).await?;
            let before = state(&mut shaped).await?;
            self.check(self.valid().database(name), UNSUPPORTED_LAYOUT)
                .await?;
            ensure!(
                state(&mut shaped).await? == before,
                "The refusal changed a half-configured schema, its rows or its policy"
            );
            shaped.close().await?;
        }
        Ok(total)
    }
}

async fn scenario(fixture: &Fixture) -> Result<String> {
    let pool = &fixture.pool;
    let counts = Counts::observe(pool).await?;
    ensure!(
        counts.is_fresh(),
        "The database was not empty before the first candidate"
    );
    let schema = schema_digest(pool).await?;
    let relay = OfflineRelay::reserve()?;
    let refusals = Refusals {
        fixture,
        relay: relay.address()?,
        count: Cell::new(0),
    };
    refusals.configuration().await?;
    let config = refusals.count.get();
    refusals.secrets().await?;
    let secrets = refusals.count.get() - config;
    refusals.empty_schema(&schema).await?;
    let half = refusals.half_configured().await?;

    // No refusal touched the canonical deployment.
    ensure!(
        Counts::observe(pool).await? == counts && schema_digest(pool).await? == schema,
        "A refused launch changed the canonical database"
    );

    // The same valid inputs with an unreachable relay serve and report ready.
    let app = fixture.serve(&refusals.valid()).await?;
    app.healthy().await?;
    app.halt().await?;
    let refused = refusals.count.get();
    Ok(format!(
        "refused_before_listener={refused} config_refused={config} secret_refused={secrets} \
         candidate_schema_refused={} half_configured_layout_refused={half} nonmutating=true schema_sha256={} valid_offline_ready=true",
        refused - config - secrets,
        &schema[..16]
    ))
}

/// Creates the mail tables around `outbox_columns`, with the runtime role able to write the policy.
async fn build_half_configured(
    connection: &mut PgConnection,
    outbox_columns: &str,
    policy: Option<(i32, i32)>,
) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE EXTENSION citext;
         CREATE TYPE email_outbox_status AS ENUM ('pending', 'sent', 'failed');
         CREATE TABLE email_outbox ({outbox_columns});
         CREATE TABLE email_outbox_policy (singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
             pending_cap integer NOT NULL, retained_cap integer NOT NULL);
         CREATE TABLE email_outbox_slot (kind text NOT NULL, slot_no integer NOT NULL, holder uuid,
             PRIMARY KEY (kind, slot_no));
         GRANT USAGE ON TYPE email_outbox_status TO permesi_runtime;
         GRANT SELECT, INSERT ON email_outbox_policy TO permesi_runtime;
         GRANT SELECT ON email_outbox, email_outbox_slot TO permesi_runtime;"
    )))
    .execute(&mut *connection)
    .await?;
    if outbox_columns.contains("payload_json") {
        sqlx::query("INSERT INTO email_outbox(id, to_email, payload_json) VALUES (uuidv4(), 'a@permesi.test', '{}')")
            .execute(&mut *connection)
            .await?;
    }
    if let Some((pending, retained)) = policy {
        sqlx::query("INSERT INTO email_outbox_policy(pending_cap, retained_cap) VALUES ($1, $2)")
            .bind(pending)
            .bind(retained)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

/// Schema, outbox rows and policy contents of a half-configured database.
async fn state(connection: &mut PgConnection) -> Result<(String, String, String)> {
    Ok((
        schema_digest(&mut *connection).await?,
        rows_of(&mut *connection, "email_outbox").await?,
        rows_of(&mut *connection, "email_outbox_policy").await?,
    ))
}
