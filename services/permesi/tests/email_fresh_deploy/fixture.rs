//! Owned PostgreSQL, OpenBao and Mailpit for the fresh-deployment qualification.
//!
//! Flow Overview: bootstrap the canonical SQL on an empty cluster, mount the shipped
//! least-privilege OpenBao policy over the production KV layout, and issue a new
//! `AppRole`. The candidate then receives only dynamic database credentials. The
//! assertion pool is an administrator connection that the candidate never uses.
//!
//! Set `PERMESI_EMAIL_FIXTURE_RECEIPT` to a fresh absolute file in a mode-0700
//! directory to record fixture resource identities during startup for later
//! teardown verification. The receipt does not prove that teardown happened.

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::{Connection as _, PgConnection, PgPool, postgres::PgPoolOptions};
use test_support::{
    TestNetwork,
    mailpit::MailpitContainer,
    openbao::{DatabaseConfig, OpenBaoConfig, OpenBaoContainer},
    ownership::record_fixture,
    postgres::{PostgresConfig, PostgresContainer},
};
use tokio::time::Duration;
use uuid::Uuid;

#[path = "launch.rs"]
mod launch;
#[path = "served.rs"]
mod served;
pub(super) use launch::{Launch, Tweak};
pub(super) use served::{BINARY, Refusal, Served, loopback_address};

pub(super) const ADMISSION_ISSUER: &str = "https://admission.permesi.test";
pub(super) const FRONTEND: &str = "https://permesi.localhost";
/// The exact policy operators apply; its paths define the KV mount layout provisioned here.
const POLICY: &str =
    include_str!("../../../../openbao/contrib/opentofu/policies/permesi-policy.hcl");
const KV_MOUNT: &str = "secret/permesi";

pub(super) struct Fixture {
    postgres: PostgresContainer,
    bao: OpenBaoContainer,
    role: String,
    root_token: String,
    http: reqwest::Client,
    originals: [(&'static str, Value); 2],
    pub(super) pool: PgPool,
    pub(super) mail: MailpitContainer,
    pub(super) admission: SigningKey,
}

impl Fixture {
    /// Starts a fresh fixture on a generated network, with optional identity recording.
    pub(super) async fn start() -> Result<Self> {
        let network = TestNetwork::new("email-fresh");
        record_fixture(&network, Self::start_on(&network)).await
    }

    /// Provisions empty containers and applies only the shipped bootstrap and policy.
    async fn start_on(network: &TestNetwork) -> Result<Self> {
        let postgres = PostgresContainer::start_with_config(
            network.name(),
            PostgresConfig::new().with_password(Uuid::new_v4().simple().to_string()),
        )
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
        let root_token = Uuid::new_v4().simple().to_string();
        let bao = OpenBaoContainer::start_with_config(
            network.name(),
            OpenBaoConfig::new().with_root_token(&root_token),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Cannot start owned OpenBao"))?;
        let mail = MailpitContainer::start()
            .await
            .map_err(|_| anyhow::anyhow!("Cannot start owned Mailpit"))?;
        let admission = SigningKey::from_bytes(&random_key()?);
        let originals = [
            (
                "config",
                json!({
                    "opaque_server_seed": STANDARD.encode(random_key()?),
                    "mfa_recovery_pepper": STANDARD.encode(random_key()?),
                }),
            ),
            (
                "email-outbox",
                json!({"active_kid": "fixture", "keys": {"fixture": STANDARD.encode(random_key()?)}}),
            ),
        ];
        let mut fixture = Self {
            postgres,
            bao,
            role: String::new(),
            root_token,
            http: reqwest::Client::builder().no_proxy().build()?,
            originals,
            pool,
            mail,
            admission,
        };
        fixture.role = fixture
            .provision()
            .await
            .map_err(|_| anyhow::anyhow!("Cannot provision owned OpenBao AppRole"))?;
        Ok(fixture)
    }

    /// Lays out the production KV mount, transit keys, database role and `AppRole`.
    async fn provision(&self) -> Result<String> {
        let bao = &self.bao;
        // The dev server pre-mounts `secret/`; production nests `secret/permesi` under no mount.
        self.bao_call(Method::DELETE, "sys/mounts/secret", None)
            .await?;
        let mount = json!({"type": "kv", "options": {"version": "2"}});
        self.bao_call(Method::POST, &format!("sys/mounts/{KV_MOUNT}"), Some(mount))
            .await?;
        bao.enable_secrets_engine("database", "database").await?;
        bao.enable_secrets_engine("transit/permesi", "transit")
            .await?;
        bao.create_transit_key("transit/permesi", "totp", "chacha20-poly1305")
            .await?;
        bao.create_transit_key("transit/permesi", launch::OIDC_KEY, "rsa-2048")
            .await?;
        for (path, data) in &self.originals {
            bao.write_kv_v2(KV_MOUNT, path, data.clone()).await?;
        }
        let authority = json!({
            "minimum_version": 1,
            "keys": {"1": STANDARD.encode(self.admission.verifying_key().to_bytes())},
        });
        bao.write_kv_v2(KV_MOUNT, "admission-authority", authority)
            .await?;
        let database = DatabaseConfig::new(
            self.postgres.openbao_connection_url_for_db("permesi"),
            "openbao_permesi",
            self.postgres.bootstrap_owner_passwords().0,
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
        bao.write_policy("permesi", POLICY).await?;
        bao.create_approle("approle", "permesi", &["permesi"])
            .await?;
        bao.read_role_id("approle", "permesi").await
    }

    /// Calls OpenBao with the fixture's own root token for operations the support crate omits.
    async fn bao_call(&self, method: Method, path: &str, body: Option<Value>) -> Result<()> {
        let mut request = self
            .http
            .request(method, format!("{}/v1/{path}", self.bao.base_url()))
            .header("X-Vault-Token", &self.root_token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        ensure!(
            request.send().await?.status().is_success(),
            "OpenBao fixture request failed"
        );
        Ok(())
    }

    /// Replaces a KV record under the shipped mount, to model a bad operator-provided value.
    pub(super) async fn put_secret(&self, path: &str, data: Value) -> Result<()> {
        self.bao.write_kv_v2(KV_MOUNT, path, data).await
    }

    /// Removes every version of a KV record so the next read sees no secret at all.
    pub(super) async fn remove_secret(&self, path: &str) -> Result<()> {
        self.bao_call(Method::DELETE, &format!("{KV_MOUNT}/metadata/{path}"), None)
            .await
    }

    /// Writes back the valid configuration and outbox key ring generated at start.
    pub(super) async fn restore_secrets(&self) -> Result<()> {
        for (path, data) in &self.originals {
            self.put_secret(path, data.clone()).await?;
        }
        Ok(())
    }

    /// Runs the canonical bootstrap again, exactly as an operator re-applying SQL would.
    pub(super) async fn reapply_bootstrap(&self) -> Result<()> {
        self.postgres.bootstrap().await
    }

    /// Creates an empty extra database on the same cluster and returns a connection to it.
    pub(super) async fn create_database(&self, name: &str) -> Result<PgConnection> {
        ensure!(
            name.bytes().all(|byte| byte.is_ascii_lowercase()),
            "Fixture database names are lowercase letters"
        );
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&self.pool)
            .await
            .context("Cannot create fixture database")?;
        PgConnection::connect(&self.postgres.admin_dsn_for_db(name))
            .await
            .context("Cannot connect to fixture database")
    }

    /// Starts a candidate against this fixture's dynamic `AppRole` and database.
    pub(super) async fn serve(&self, launch: &Launch) -> Result<Served> {
        Served::start(self, launch).await
    }

    /// Runs a candidate that must exit before it ever listens.
    pub(super) async fn refuse(&self, launch: &Launch) -> Result<Refusal> {
        served::refuse(self, launch).await
    }

    /// Removes the owned containers; cleanup failure fails the case.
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

/// Generates independent disposable key material.
fn random_key() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}
