//! Owned database, OpenBao and capture dependencies for served reliability cases.
//!
//! Flow Overview: bootstrap canonical SQL, provision a new OpenBao `AppRole` and
//! key material, then launch the candidate with verified HTTPS and an explicit
//! local relay. The assertion pool is not used by the candidate.
//!
//! Set `PERMESI_EMAIL_FIXTURE_RECEIPT` to a fresh absolute file in a mode-0700
//! directory to record exact fixture references for independent post-run verification.

use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use serde_json::json;
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::net::SocketAddr;
use test_support::{
    TestNetwork,
    mailpit::MailpitContainer,
    openbao::{DatabaseConfig, OpenBaoConfig, OpenBaoContainer},
    ownership::record_fixture,
    postgres::{PostgresConfig, PostgresContainer},
};
use tokio::time::Duration;
use uuid::Uuid;

pub(super) const ADMISSION_ISSUER: &str = "https://admission.permesi.test";
#[path = "served.rs"]
mod served;
pub(super) use served::{FRONTEND, SEND_SECONDS, Served};
const OIDC_KEY: &str = "oidc-signing";

/// Overrides only candidate flags required by owned reliability scenarios.
#[derive(Clone, Copy)]
pub(super) struct ServeOptions<'a> {
    pub(super) smtp_tls: SmtpTls<'a>,
    pub(super) send_seconds: u64,
    pub(super) lease_seconds: u64,
    pub(super) backoff_seconds: Option<u64>,
    pub(super) reset_enabled: bool,
    pub(super) rate_limit_attempts: Option<i64>,
    /// Rate and burst of public requests; one client gets an eighth and a quarter of them.
    pub(super) public_requests: Option<u32>,
    pub(super) max_connections: Option<u32>,
    pub(super) capacity: Option<OutboxCapacity>,
    pub(super) https_port: Option<u16>,
    pub(super) verification_ttl_seconds: i64,
    pub(super) email_metrics: bool,
    pub(super) capture_pool_wait: bool,
}

#[derive(Clone, Copy)]
pub(super) enum SmtpTls<'a> {
    LoopbackPlaintext,
    StartTls { ca_pem: &'a std::path::Path },
}

#[derive(Clone, Copy)]
pub(super) struct OutboxCapacity {
    pub(super) pending: u32,
    pub(super) retained: u32,
}

impl Default for ServeOptions<'_> {
    fn default() -> Self {
        Self {
            smtp_tls: SmtpTls::LoopbackPlaintext,
            send_seconds: SEND_SECONDS,
            lease_seconds: 150,
            backoff_seconds: None,
            reset_enabled: false,
            rate_limit_attempts: None,
            public_requests: None,
            max_connections: None,
            capacity: None,
            https_port: None,
            verification_ttl_seconds: 900,
            email_metrics: false,
            capture_pool_wait: false,
        }
    }
}

pub(super) struct Fixture {
    postgres: PostgresContainer,
    bao: OpenBaoContainer,
    role: String,
    pub(super) pool: PgPool,
    pub(super) mail: MailpitContainer,
    pub(super) admission: SigningKey,
}

impl Fixture {
    /// Provisions fresh containers and uses canonical least-privilege SQL and a disposable issuer.
    pub(super) async fn start() -> Result<Self> {
        Self::with_database(PostgresConfig::new()).await
    }

    /// Uses the supplied PostgreSQL instrumentation settings with the ordinary owned fixture.
    pub(super) async fn with_database(config: PostgresConfig) -> Result<Self> {
        let network = TestNetwork::new("email-reliability");
        record_fixture(&network, Self::start_on(&network, config)).await
    }

    /// Provisions one fixture on its generated network with the existing helpers.
    async fn start_on(network: &TestNetwork, config: PostgresConfig) -> Result<Self> {
        let password = Uuid::new_v4().simple().to_string();
        let postgres =
            PostgresContainer::start_with_config(network.name(), config.with_password(password))
                .await
                .map_err(|_| anyhow::anyhow!("Cannot start owned PostgreSQL"))?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(3))
            .connect(&postgres.admin_dsn_for_db("permesi"))
            .await
            .map_err(|_| anyhow::anyhow!("Cannot connect to owned assertion database"))?;
        let bao = OpenBaoContainer::start_with_config(
            network.name(),
            OpenBaoConfig::new().with_root_token(Uuid::new_v4().simple().to_string()),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Cannot start owned OpenBao"))?;
        let admission = SigningKey::from_bytes(&random_key()?);
        let role = provision(&bao, &postgres, &admission)
            .await
            .map_err(|_| anyhow::anyhow!("Cannot provision owned OpenBao AppRole"))?;
        let mail = MailpitContainer::start()
            .await
            .map_err(|_| anyhow::anyhow!("Cannot start owned Mailpit"))?;
        Ok(Self {
            postgres,
            bao,
            role,
            pool,
            mail,
            admission,
        })
    }

    /// Starts a fresh process using this fixture’s dynamic `AppRole` and database.
    pub(super) async fn serve(&self, relay: SocketAddr) -> Result<Served> {
        self.serve_with(relay, ServeOptions::default()).await
    }

    /// Starts one independently reaped candidate against this fixture's shared dependencies.
    pub(super) async fn serve_with(
        &self,
        relay: SocketAddr,
        options: ServeOptions<'_>,
    ) -> Result<Served> {
        Served::start(self, relay, options).await
    }

    /// Successful qualification includes explicit dependency teardown.
    pub(super) async fn close(self) -> Result<()> {
        self.pool.close().await;
        let (mail, bao, postgres) = tokio::join!(
            self.mail.remove(),
            self.bao.remove(),
            self.postgres.remove()
        );
        mail.and(bao).and(postgres)
    }
}

/// Generates independent disposable issuer and workload key material.
fn random_key() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

/// Gives the real workload only the `AppRole` paths used by the served candidate.
async fn provision(
    bao: &OpenBaoContainer,
    pg: &PostgresContainer,
    issuer: &SigningKey,
) -> Result<String> {
    bao.enable_secrets_engine("database", "database").await?;
    bao.enable_secrets_engine("transit/permesi", "transit")
        .await?;
    bao.create_transit_key("transit/permesi", "totp", "chacha20-poly1305")
        .await?;
    bao.create_transit_key("transit/permesi", OIDC_KEY, "rsa-2048")
        .await?;
    bao.write_kv_v2(
        "secret",
        "permesi/config",
        json!({
            "opaque_server_seed": STANDARD.encode(random_key()?),
            "mfa_recovery_pepper": STANDARD.encode(random_key()?),
        }),
    )
    .await?;
    bao.write_kv_v2(
        "secret",
        "email-outbox",
        json!({
            "active_kid": "fixture", "keys": {"fixture": STANDARD.encode(random_key()?)},
        }),
    )
    .await?;
    bao.write_kv_v2(
        "secret",
        "admission-authority",
        json!({
            "minimum_version": 1, "keys": {"1": STANDARD.encode(issuer.verifying_key().to_bytes())},
        }),
    )
    .await?;
    let database = DatabaseConfig::new(
        pg.openbao_connection_url_for_db("permesi"),
        "openbao_permesi",
        pg.bootstrap_owner_passwords().0,
        vec!["permesi".into()],
    );
    bao.configure_database_connection("permesi", &database)
        .await?;
    bao.create_database_role(
        "permesi", "permesi",
        &[
            r#"CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';"#.into(),
            r#"GRANT permesi_runtime TO "{{name}}";"#.into(),
        ],
        "1h", "4h",
    ).await?;
    bao.enable_auth("approle", "approle").await?;
    bao.write_policy(
        "permesi",
        r#"
path "database/creds/permesi" { capabilities = ["read"] }
path "secret/data/permesi/config" { capabilities = ["read"] }
path "secret/data/email-outbox" { capabilities = ["read"] }
path "secret/data/admission-authority" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
path "sys/leases/renew" { capabilities = ["update"] }
path "transit/permesi/keys/oidc-signing" { capabilities = ["read"] }
path "transit/permesi/sign/oidc-signing" { capabilities = ["update"] }
path "transit/permesi/datakey/plaintext/totp" { capabilities = ["update"] }
path "transit/permesi/decrypt/totp" { capabilities = ["update"] }
"#,
    )
    .await?;
    bao.create_approle("approle", "permesi", &["permesi"])
        .await?;
    bao.read_role_id("approle", "permesi").await
}
