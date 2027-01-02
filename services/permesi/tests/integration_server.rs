//! Integration tests for the Permesi IAM service.
//!
//! This suite verifies the full startup and dependency integration of the
//! `permesi` binary by:
//! 1. Orchestrating transient infrastructure (Postgres and OpenBao containers).
//! 2. Publishing approved Ed25519 metadata in core OpenBao.
//! 3. Provisioning OpenBao with required OPAQUE seeds, the database engine and
//!    the RSA-2048 OIDC signing key.
//! 4. Spawning the actual `permesi` binary as a supervised child process.
//! 5. Executing real HTTPS requests against the running service.
//!
//! Missing prerequisites (container runtime, TLS scratch space) fail the test
//! instead of skipping it, so a green run always exercised every case.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rcgen::{CertificateParams, KeyPair};
use reqwest::StatusCode;
use rsa::{PublicKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use std::{
    env, fs,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    time::Duration,
};
use test_support::{
    TestNetwork, openbao::OpenBaoContainer, port::Held, postgres::PostgresContainer, runtime,
};
use tokio::time::sleep;
use uuid::Uuid;

const PERMESI_SCHEMA_SQL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../db/sql/02_permesi.sql"
));

/// Transit key that the runtime `AppRole` identity may read and sign with.
const OIDC_SIGNING_KEY: &str = "oidc-signing";
const FRONTEND_ORIGIN: &str = "https://permesi.localhost";
const API_HOST: &str = "auth.permesi.localhost";

#[path = "integration_server/mail.rs"]
mod mail;
#[path = "integration_server/upgrade.rs"]
mod upgrade;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// HTTPS client that trusts only the test's self-signed certificate and resolves
/// `host` to loopback, so hostname and chain verification stay enabled.
fn test_https_client(ca_path: &str, host: &str, port: u16) -> Result<reqwest::Client> {
    let ca = reqwest::Certificate::from_pem(&fs::read(ca_path).context("Failed to read test CA")?)
        .context("Failed to parse test CA")?;
    reqwest::Client::builder()
        .tls_certs_only([ca])
        .resolve(host, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
        .build()
        .context("Failed to build HTTPS client")
}

/// Owns the scratch directory holding the test certificate; removed on drop.
struct TestTlsPaths {
    dir: PathBuf,
    ca: String,
    bundle: String,
}

impl Drop for TestTlsPaths {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct TestContext {
    postgres: PostgresContainer,
    openbao: OpenBaoContainer,
    tls: TestTlsPaths,
    port: Held,
    openbao_url: String,
    role_id: String,
    secret_id: String,
    dsn: String,
    smtp_port: u16,
    /// Where nobody takes mail, until a test names a server.
    _no_smtp: Held,
    metrics_port: Held,
}

impl TestContext {
    async fn new(tls: TestTlsPaths, provision_oidc_key: bool) -> Result<Self> {
        let network = TestNetwork::new("permesi-it");

        // 1. Setup Postgres
        let postgres = PostgresContainer::start(network.name()).await?;
        postgres.wait_until_ready().await?;
        // Per-run password for OpenBao's root connection role; never a fixed literal.
        let openbao_db_password = Uuid::new_v4().simple().to_string();
        setup_permesi_database(&postgres, &openbao_db_password).await?;
        Self::on(
            network.name(),
            postgres,
            &openbao_db_password,
            tls,
            provision_oidc_key,
        )
        .await
    }

    /// Adds OpenBao to a prepared database whose owner has this password.
    async fn on(
        network: &str,
        postgres: PostgresContainer,
        owner_password: &str,
        tls: TestTlsPaths,
        provision_oidc_key: bool,
    ) -> Result<Self> {
        let (openbao, openbao_url, role_id, secret_id) =
            setup_permesi_openbao(network, &postgres, owner_password, provision_oidc_key).await?;
        let dsn = format!(
            "postgres://127.0.0.1:{}/permesi?sslmode=disable",
            postgres.host_port()
        );

        let no_smtp = Held::reserve()?;
        Ok(Self {
            postgres,
            openbao,
            tls,
            port: Held::reserve()?,
            openbao_url,
            role_id,
            secret_id,
            dsn,
            smtp_port: no_smtp.number(),
            _no_smtp: no_smtp,
            metrics_port: Held::reserve()?,
        })
    }
}

async fn setup_permesi_database(
    postgres: &PostgresContainer,
    openbao_password: &str,
) -> Result<()> {
    let mut admin = PgConnection::connect(&postgres.admin_dsn())
        .await
        .context("Failed to connect to Postgres admin DB")?;

    // `openbao_password` is a hex UUID, so it cannot break out of the SQL literal.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE openbao_permesi WITH LOGIN PASSWORD '{openbao_password}' CREATEROLE"
    )))
    .execute(&mut admin)
    .await?;
    sqlx::query("ALTER ROLE openbao_permesi SET createrole_self_grant = 'inherit'")
        .execute(&mut admin)
        .await?;
    sqlx::query("CREATE DATABASE permesi OWNER openbao_permesi")
        .execute(&mut admin)
        .await?;

    let mut permesi_conn = PgConnection::connect(&postgres.admin_dsn_for_db("permesi"))
        .await
        .context("Failed to connect to permesi DB for schema setup")?;
    apply_schema(&mut permesi_conn, PERMESI_SCHEMA_SQL).await?;
    bootstrap_runtime_role(&mut permesi_conn).await?;
    Ok(())
}

async fn setup_permesi_openbao(
    network_name: &str,
    postgres: &PostgresContainer,
    openbao_db_password: &str,
    provision_oidc_key: bool,
) -> Result<(OpenBaoContainer, String, String, String)> {
    let openbao = OpenBaoContainer::start(network_name).await?;
    openbao
        .enable_secrets_engine("database", "database")
        .await?;

    openbao
        .enable_secrets_engine("transit/permesi", "transit")
        .await?;
    openbao
        .create_transit_key("transit/permesi", "totp", "chacha20-poly1305")
        .await?;
    // Negative startup cases omit this call entirely, so the key is absent rather than unreadable.
    if provision_oidc_key {
        openbao
            .create_transit_key("transit/permesi", OIDC_SIGNING_KEY, "rsa-2048")
            .await?;
    }

    openbao
        .write_kv_v2(
            "secret",
            "permesi/config",
            json!({
                "opaque_server_seed": "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
                "mfa_recovery_pepper": "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI="
            }),
        )
        .await?;

    let mut key = [0u8; 32];
    getrandom::fill(&mut key)?;
    openbao.write_kv_v2("secret","email-outbox",json!({"active_kid":"integration","keys":{"integration":base64::engine::general_purpose::STANDARD.encode(key)}})).await?;
    openbao.write_kv_v2("secret", "admission-authority", json!({"minimum_version":1,"keys":{"1":base64::engine::general_purpose::STANDARD.encode(mail::admission_key().verifying_key().to_bytes())}})).await?;

    let db_config = test_support::openbao::DatabaseConfig::new(
        postgres.openbao_connection_url_for_db("permesi"),
        "openbao_permesi",
        openbao_db_password,
        vec!["permesi".to_string()],
    );
    openbao
        .configure_database_connection("permesi", &db_config)
        .await?;

    let creation = vec![
        r#"CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';"#.to_string(),
        r#"GRANT permesi_runtime TO "{{name}}";"#.to_string(),
    ];
    let revocation = vec![
        r"SELECT pg_terminate_backend(pg_stat_activity.pid) FROM pg_stat_activity WHERE pg_stat_activity.usename = '{{name}}';".to_string(),
        r#"REVOKE permesi_runtime FROM "{{name}}";"#.to_string(),
        r#"DROP ROLE IF EXISTS "{{name}}";"#.to_string(),
    ];
    openbao
        .create_database_role_with_revocation(
            "permesi",
            "permesi",
            &creation,
            &revocation,
            "1h",
            "4h",
        )
        .await?;

    openbao.enable_auth("approle", "approle").await?;
    let policy = r#" 
path "database/creds/permesi" {
  capabilities = ["read"]
}
path "secret/data/email-outbox" { capabilities = ["read"] }
path "secret/data/admission-authority" { capabilities = ["read"] }
path "secret/data/permesi/config" {
  capabilities = ["read"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
path "sys/leases/renew" {
  capabilities = ["update"]
  required_parameters = ["lease_id"]
  allowed_parameters = {
    "lease_id"  = ["database/creds/permesi/*"]
    "increment" = []
  }
}
path "transit/permesi/datakey/plaintext/totp" {
  capabilities = ["update"]
}
path "transit/permesi/decrypt/totp" {
  capabilities = ["update"]
}
path "transit/permesi/keys/oidc-signing" { capabilities = ["read"] }
path "transit/permesi/sign/oidc-signing" { capabilities = ["update"] }
"#;
    openbao.write_policy("permesi-runtime", policy).await?;

    openbao
        .create_approle("approle", "permesi", &["permesi-runtime"])
        .await?;
    let role_id = openbao.read_role_id("approle", "permesi").await?;
    let secret_id = openbao.create_secret_id("approle", "permesi").await?;
    let openbao_url = openbao.login_url("approle");
    Ok((openbao, openbao_url, role_id, secret_id))
}

async fn bootstrap_runtime_role(conn: &mut PgConnection) -> Result<()> {
    sqlx::query("CREATE ROLE permesi_runtime NOLOGIN")
        .execute(&mut *conn)
        .await?;
    sqlx::query("GRANT permesi_runtime TO openbao_permesi WITH ADMIN OPTION")
        .execute(&mut *conn)
        .await?;
    sqlx::query("GRANT CONNECT, TEMPORARY ON DATABASE permesi TO permesi_runtime")
        .execute(&mut *conn)
        .await?;
    sqlx::query("GRANT USAGE ON SCHEMA public TO permesi_runtime")
        .execute(&mut *conn)
        .await?;
    sqlx::query("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO permesi_runtime")
        .execute(&mut *conn)
        .await?;
    sqlx::query("GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO permesi_runtime")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn apply_schema(connection: &mut PgConnection, sql: &str) -> Result<()> {
    test_support::sql::execute_script(&mut *connection, "schema", sql).await?;
    Ok(())
}

fn prepare_tls_assets() -> Result<TestTlsPaths> {
    let dir = env::temp_dir().join(format!("permesi-it-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).context("Failed to create temp TLS directory")?;
    // Built before any fallible write so the scratch directory is removed on every error path.
    let tls = TestTlsPaths {
        ca: dir.join("ca.pem").display().to_string(),
        bundle: dir.join("tls.bundle.pem").display().to_string(),
        dir,
    };

    let key_pair = KeyPair::generate()?;
    let params = CertificateParams::new(vec![API_HOST.to_string()])
        .context("Failed to build certificate params")?;
    let cert = params
        .self_signed(&key_pair)
        .context("Failed to generate self-signed cert")?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    fs::write(&tls.ca, &cert_pem)?;

    let mut bundle_content = String::new();
    bundle_content.push_str(&key_pem);
    bundle_content.push_str(&cert_pem);

    fs::write(&tls.bundle, bundle_content)?;

    Ok(tls)
}

/// Logs in as the runtime `AppRole` identity, the same identity permesi uses, and returns its token.
async fn runtime_token(ctx: &TestContext) -> Result<String> {
    let response = reqwest::Client::new()
        .post(&ctx.openbao_url)
        .json(&json!({ "role_id": ctx.role_id, "secret_id": ctx.secret_id }))
        .send()
        .await
        .context("AppRole login request failed")?
        .error_for_status()
        .context("AppRole login for the runtime identity was rejected")?;
    let body: Value = response
        .json()
        .await
        .context("AppRole login returned no JSON")?;
    body.pointer("/auth/client_token")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .context("AppRole login returned no client token")
}

/// Reads the transit key as the runtime identity and returns OpenBao's status and body.
async fn read_oidc_key(ctx: &TestContext, token: &str) -> Result<(StatusCode, Value)> {
    let response = reqwest::Client::new()
        .get(format!(
            "{}/v1/transit/permesi/keys/{OIDC_SIGNING_KEY}",
            ctx.openbao.base_url()
        ))
        .header("X-Vault-Token", token)
        .send()
        .await
        .context("OpenBao key read request failed")?;
    let status = response.status();
    let body: Value = response
        .json()
        .await
        .context("OpenBao key read returned no JSON")?;
    Ok((status, body))
}

/// Checks that the served JWKS publishes the modulus and exponent of the active provisioned version.
async fn assert_jwks_matches_provisioned_key(
    client: &reqwest::Client,
    base: &str,
    provisioned: &Value,
) -> Result<()> {
    let latest = provisioned
        .pointer("/data/latest_version")
        .and_then(Value::as_u64)
        .context("provisioned key has no latest_version")?;
    let pem = provisioned
        .pointer(&format!("/data/keys/{latest}/public_key"))
        .and_then(Value::as_str)
        .context("provisioned key has no public_key for the active version")?;
    let public_key =
        PublicKey::from_public_key_pem(pem).context("provisioned public key is not an RSA PEM")?;
    let expected_n = URL_SAFE_NO_PAD.encode(public_key.n_bytes());
    let expected_e = URL_SAFE_NO_PAD.encode(public_key.e_bytes());

    let jwks: Value = client
        .get(format!("{base}/.well-known/jwks.json"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let keys = jwks
        .pointer("/keys")
        .and_then(Value::as_array)
        .context("JWKS has no keys array")?;
    let matched = keys.iter().any(|key| {
        let field = |name: &str| key.get(name).and_then(Value::as_str);
        field("kty") == Some("RSA")
            && field("alg") == Some("RS256")
            && field("use") == Some("sig")
            && field("n") == Some(expected_n.as_str())
            && field("e") == Some(expected_e.as_str())
    });
    ensure!(
        matched,
        "served JWKS does not contain the provisioned RSA modulus and exponent"
    );
    Ok(())
}

/// Launches permesi with the shared OIDC fixture arguments. Cases differ only in the
/// signing key name and where stderr goes, so every case exercises the same configuration.
fn spawn_permesi(
    ctx: &TestContext,
    signing_key: &str,
    log_level: &str,
    stderr: Stdio,
) -> Result<ChildGuard> {
    let issuer = format!("https://{API_HOST}:{}", ctx.port.number());
    let mut command = Command::new(env!("CARGO_BIN_EXE_permesi"));
    command.env("PERMESI_LOG_LEVEL", log_level);
    command.env(
        "PERMESI_METRICS_ADDR",
        format!("127.0.0.1:{}", ctx.metrics_port.number()),
    );
    // Clear conflicting env vars that might leak from the host
    command.env_remove("PERMESI_OPENBAO_SECRET_ID");
    command.env_remove("PERMESI_OPENBAO_WRAPPED_TOKEN");

    for (name, _) in env::vars_os() {
        if name.to_str().is_some_and(|s| {
            s.starts_with("PERMESI_SMTP_")
                || s.starts_with("PERMESI_EMAIL_OUTBOX_")
                || s == "PERMESI_SIGNUP_DEVELOPMENT_DOMAINS"
        }) {
            command.env_remove(name);
        }
    }
    let child = command
        .args([
            "--port",
            &ctx.port.number().to_string(),
            "--opaque-server-id=auth.permesi.dev",
            "--dsn",
            &ctx.dsn,
            "--openbao-url",
            &ctx.openbao_url,
            "--openbao-role-id",
            &ctx.role_id,
            "--openbao-secret-id",
            &ctx.secret_id,
            "--tls-pem-bundle",
            &ctx.tls.bundle,
            "--openbao-kv-mount",
            "secret",
            "--openbao-kv-path",
            "permesi/config",
            "--oidc-issuer",
            &issuer,
            "--oidc-signing-key",
            signing_key,
            "--smtp-host",
            "127.0.0.1",
            "--smtp-port",
            &ctx.smtp_port.to_string(),
            "--smtp-from",
            "fixture@permesi.test",
            "--smtp-tls",
            "none",
            "--smtp-allow-local-plaintext",
            "true",
            "--signup-development-domain",
            "permesi.test",
            "--admission-issuer",
            "https://genesis.test",
            "--admission-audience",
            "permesi",
            "--email-outbox-poll-seconds",
            "1",
            "--frontend-base-url",
            FRONTEND_ORIGIN,
        ])
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .context("Failed to spawn permesi binary")?;
    Ok(ChildGuard(child))
}

async fn wait_for_ready(client: &reqwest::Client, base: &str) -> Result<()> {
    for _ in 0..40 {
        match client.get(format!("{base}/health")).send().await {
            Ok(resp) if resp.status().is_success() => {
                if resp
                    .json::<serde_json::Value>()
                    .await?
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    == Some("ok")
                {
                    return Ok(());
                }
                sleep(Duration::from_millis(250)).await;
            }
            _ => sleep(Duration::from_millis(250)).await,
        }
    }
    bail!("permesi did not become ready at {base}");
}

/// Probes `/health` while the child is still starting and returns once the child exits.
/// A 200 at any probe means the service came up despite the missing key.
async fn probe_health_until_exit(
    child: &mut ChildGuard,
    client: &reqwest::Client,
    base: &str,
    timeout: Duration,
) -> Result<ExitStatus> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let health = client.get(format!("{base}/health")).send().await.ok();
        if health.is_some_and(|resp| resp.status() == StatusCode::OK) {
            bail!("/health returned 200 while OIDC startup was failing");
        }
        if let Some(status) = child
            .0
            .try_wait()
            .context("Failed while waiting for child process")?
        {
            return Ok(status);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("permesi did not exit within {timeout:?}");
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_exit(child: &mut ChildGuard, timeout: Duration) -> Result<ExitStatus> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child
            .0
            .try_wait()
            .context("Failed while waiting for child process")?
        {
            return Ok(status);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("permesi process did not exit within {timeout:?}");
        }
        sleep(Duration::from_millis(100)).await;
    }
}

fn read_child_stderr(child: &mut ChildGuard) -> Result<String> {
    let mut output = String::new();
    if let Some(mut stderr) = child.0.stderr.take() {
        stderr
            .read_to_string(&mut output)
            .context("Failed to read permesi stderr output")?;
    }
    Ok(output)
}

/// The metrics have a port of their own, and the alerts find what they look for.
async fn metrics_are_reported(
    ctx: &TestContext,
    client: &reqwest::Client,
    base: &str,
) -> Result<()> {
    let address = format!("http://127.0.0.1:{}/metrics", ctx.metrics_port.number());
    test_support::metrics::expect(
        &address,
        &[
            "permesi_http_requests_total{route=\"/health\",method=\"GET\",status=\"2xx\"}",
            "permesi_db_connections_max",
            "permesi_db_connection_wait_seconds",
            "permesi_openbao_requests_total{result=\"ok\"}",
            "permesi_openbao_credential_expiry_timestamp_seconds{credential=\"token\"}",
            "permesi_openbao_credential_expiry_timestamp_seconds{credential=\"database_login\"}",
            "permesi_task_last_success_timestamp_seconds{task=\"admission_keys\"}",
            "permesi_task_last_success_timestamp_seconds{task=\"network_bans\"}",
            "permesi_task_last_success_timestamp_seconds{task=\"sign_in_activity_cleanup\"}",
            "permesi_task_last_success_timestamp_seconds{task=\"used_admissions_cleanup\"}",
            "permesi_task_last_success_timestamp_seconds{task=\"sign_out_messages\"}",
        ],
    )
    .await?;
    assert_eq!(
        client.get(format!("{base}/metrics")).send().await?.status(),
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn server_starts_and_connects_to_deps() -> Result<()> {
    runtime::ensure_container_runtime()?;
    let tls = prepare_tls_assets()?;

    let ctx = TestContext::new(tls, true).await?;
    let base = format!("https://{API_HOST}:{}", ctx.port.number());
    let issuer = format!("https://{API_HOST}:{}", ctx.port.number());

    let mut child = spawn_permesi(&ctx, OIDC_SIGNING_KEY, "debug", Stdio::inherit())?;

    // 3. Verify connectivity
    let client = test_https_client(&ctx.tls.ca, API_HOST, ctx.port.number())?;

    wait_for_ready(&client, &base).await?;

    let resp = client.get(format!("{base}/health")).send().await?;
    assert_eq!(resp.status(), StatusCode::OK);
    // The web app compares this version with its own.
    let health: Value = resp.json().await?;
    assert_eq!(
        health.get("version").and_then(Value::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );

    // The runtime identity must be able to read the provisioned key the service signs with.
    let token = runtime_token(&ctx).await?;
    let (status, provisioned) = read_oidc_key(&ctx, &token).await?;
    ensure!(
        status == StatusCode::OK,
        "runtime identity could not read the OIDC signing key: {status}"
    );

    let discovery: Value = client
        .get(format!("{base}/.well-known/openid-configuration"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(
        discovery.get("issuer").and_then(Value::as_str),
        Some(issuer.as_str())
    );
    assert_eq!(
        discovery.get("jwks_uri").and_then(Value::as_str),
        Some(format!("{issuer}/.well-known/jwks.json").as_str())
    );
    assert_jwks_matches_provisioned_key(&client, &base, &provisioned).await?;
    let mut published = Vec::new();
    for path in ["/.well-known/jwks.json", "/jwks.json"] {
        let keys: Value = client
            .get(format!("{base}{path}"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        published.push(keys);
    }
    assert!(
        published.windows(2).all(|pair| pair.first() == pair.last()),
        "JWKS alias diverged"
    );
    let authorization_server: Value = client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(authorization_server, discovery);

    // 4. Pool connections are labelled for pg_stat_activity.
    let mut admin = PgConnection::connect(&ctx.postgres.admin_dsn_for_db("permesi")).await?;
    let labelled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'permesi'",
    )
    .fetch_one(&mut admin)
    .await?;
    assert!(
        labelled >= 1,
        "expected pooled connections labelled 'permesi'"
    );

    metrics_are_reported(&ctx, &client, &base).await?;

    // 5. SIGTERM drains and exits cleanly (status 0), unlike a fail-closed stop.
    let pid = child.0.id().to_string();
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()?;
    assert!(status.success(), "failed to send SIGTERM");
    let exit = tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if let Some(exit) = child.0.try_wait()? {
                return Ok::<_, std::io::Error>(exit);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("permesi did not exit after SIGTERM")??;
    assert!(
        exit.success(),
        "SIGTERM must be a clean shutdown, got {exit}"
    );

    Ok(())
}

#[tokio::test]
async fn revoked_db_lease_forces_health_shutdown() -> Result<()> {
    runtime::ensure_container_runtime()?;
    let tls = prepare_tls_assets()?;

    let ctx = TestContext::new(tls, true).await?;
    let base = format!("https://{API_HOST}:{}", ctx.port.number());

    let mut child = spawn_permesi(&ctx, OIDC_SIGNING_KEY, "error", Stdio::piped())?;

    let client = test_https_client(&ctx.tls.ca, API_HOST, ctx.port.number())?;
    wait_for_ready(&client, &base).await?;

    let token = runtime_token(&ctx).await?;
    let (status, provisioned) = read_oidc_key(&ctx, &token).await?;
    ensure!(
        status == StatusCode::OK,
        "runtime identity could not read the OIDC signing key: {status}"
    );
    assert_jwks_matches_provisioned_key(&client, &base, &provisioned).await?;

    ctx.openbao
        .revoke_lease_prefix("database/creds/permesi")
        .await
        .context("Failed to revoke permesi DB lease prefix")?;

    // The monitor looks every 5 seconds and gives each look up to 4. A busy machine can need all of
    // that, and more.
    let mut observed_unhealthy = false;
    let revoked = std::time::Instant::now();
    while revoked.elapsed() < Duration::from_secs(20) {
        match client.get(format!("{base}/health")).send().await {
            Ok(response) if response.status() == StatusCode::SERVICE_UNAVAILABLE => {
                observed_unhealthy = true;
                break;
            }
            Ok(_) => sleep(Duration::from_millis(200)).await,
            Err(_) => {
                observed_unhealthy = true;
                break;
            }
        }
    }
    if !observed_unhealthy {
        bail!("Expected unhealthy health-check response after lease revocation");
    }

    let status = wait_for_exit(&mut child, Duration::from_secs(10)).await?;
    if status.success() {
        bail!("Expected non-zero exit after revoked DB lease, got {status:?}");
    }

    let stderr_output = read_child_stderr(&mut child)?;
    if !stderr_output.contains("database_healthcheck_failed") {
        bail!(
            "Expected shutdown reason in stderr, got: {}",
            stderr_output.trim()
        );
    }

    Ok(())
}

#[tokio::test]
async fn missing_oidc_signing_key_rejects_startup() -> Result<()> {
    runtime::ensure_container_runtime()?;
    let tls = prepare_tls_assets()?;

    // Same role, policy and key name as the positive cases; only the key creation is omitted.
    let ctx = TestContext::new(tls, false).await?;
    let base = format!("https://{API_HOST}:{}", ctx.port.number());

    let token = runtime_token(&ctx).await?;
    let (status, _) = read_oidc_key(&ctx, &token).await?;
    ensure!(
        status == StatusCode::NOT_FOUND,
        "expected OpenBao not-found for the unprovisioned OIDC key, got {status}"
    );

    let mut child = spawn_permesi(&ctx, OIDC_SIGNING_KEY, "error", Stdio::piped())?;
    let client = test_https_client(&ctx.tls.ca, API_HOST, ctx.port.number())?;
    let status =
        probe_health_until_exit(&mut child, &client, &base, Duration::from_secs(30)).await?;
    if status.success() {
        bail!("Expected startup rejection without an OIDC signing key, got {status:?}");
    }

    let stderr_output = read_child_stderr(&mut child)?;
    if !stderr_output.contains("OIDC signing key is unavailable or invalid") {
        bail!(
            "Expected OIDC startup rejection in stderr, got: {}",
            stderr_output.trim()
        );
    }

    Ok(())
}
