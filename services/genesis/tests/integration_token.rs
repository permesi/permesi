//! Integration tests for the Genesis admission token service.
//!
//! This suite verifies the end-to-end flow of the Genesis service by:
//! 1. Orchestrating transient infrastructure (Postgres and OpenBao containers).
//! 2. Provisioning OpenBao with the required Transit keys and `AppRole` configurations.
//! 3. Generating dynamic TLS certificates for the service.
//! 4. Spawning the actual `genesis` binary as a supervised child process.
//! 5. Executing real HTTPS requests against the running service.
//!
//! The primary goal is to ensure that the binary correctly integrates its
//! dependencies (DB, OpenBao, TLS) and adheres to the admission token contract.

use admission_token::{AdmissionPurpose, PaserkKeySet, VerificationOptions, verify_v4_public};
use anyhow::{Context, Result, bail, ensure};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use reqwest::StatusCode;
use serde::Deserialize;
use sqlx::postgres::PgPoolOptions;
use std::{
    env, fs,
    io::{ErrorKind, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use test_support::{
    TestNetwork, genesis as genesis_support, openbao::OpenBaoContainer, port::Held,
    postgres::PostgresContainer, runtime,
};
use tokio::time::sleep;
use uuid::Uuid;

const DEFAULT_CLIENT_ID: &str = "00000000-0000-0000-0000-000000000000";

#[derive(Debug, Deserialize)]
struct TokenResponse {
    token: String,
}

struct TestConfig {
    dsn: String,
    openbao_url: String,
    role_id: String,
    wrapped_token: String,
    client_id: String,
    port: Held,
    metrics_port: Held,
}

struct TestContext {
    postgres: PostgresContainer,
    openbao: OpenBaoContainer,
    tls: TestTlsPaths,
    config: TestConfig,
}

struct ClaimsExpectations {
    issuer: String,
    audience: String,
}

struct ChildGuard(Child);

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

struct TestTlsPaths {
    ca: String,
    bundle: String,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl TestContext {
    async fn new(tls: TestTlsPaths) -> Result<Self> {
        let network = TestNetwork::new("genesis-it");

        let postgres = PostgresContainer::start(network.name()).await?;
        postgres.wait_until_ready().await?;
        genesis_support::apply_genesis_schema(&postgres).await?;

        let openbao = OpenBaoContainer::start(network.name()).await?;
        let openbao_config =
            genesis_support::configure_genesis_openbao(&openbao, &postgres).await?;

        let config = TestConfig {
            dsn: postgres.dsn(),
            openbao_url: openbao_config.login_url,
            role_id: openbao_config.role_id,
            wrapped_token: openbao_config.wrapped_secret_id,
            client_id: DEFAULT_CLIENT_ID.to_string(),
            port: Held::reserve()?,
            metrics_port: Held::reserve()?,
        };

        Ok(Self {
            postgres,
            openbao,
            tls,
            config,
        })
    }
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn claims_expectations() -> ClaimsExpectations {
    let issuer =
        env::var("GENESIS_ADMISSION_ISS").unwrap_or_else(|_| "https://genesis.permesi.dev".into());
    let audience = env::var("GENESIS_ADMISSION_AUD").unwrap_or_else(|_| "permesi".into());
    ClaimsExpectations { issuer, audience }
}

fn spawn_genesis(config: &TestConfig, tls: &TestTlsPaths) -> Result<ChildGuard> {
    let child = genesis_command(config, tls)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .context("Failed to spawn genesis binary")?;
    Ok(ChildGuard(child))
}

fn genesis_command(config: &TestConfig, tls: &TestTlsPaths) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_genesis"));
    // Default to info logs so CI failures include useful context.
    if env::var("GENESIS_LOG_LEVEL").is_err() {
        command.env("GENESIS_LOG_LEVEL", "info");
    }
    // Clear conflicting env vars that might leak from the host
    command.env_remove("GENESIS_OPENBAO_SECRET_ID");
    command.env_remove("GENESIS_OPENBAO_WRAPPED_TOKEN");
    command.env_remove("GENESIS_TRUSTED_PROXIES");
    command.env(
        "GENESIS_METRICS_ADDR",
        format!("127.0.0.1:{}", config.metrics_port.number()),
    );

    command.args([
        "--port",
        &config.port.number().to_string(),
        "--admission-issuer=https://genesis.permesi.dev",
        "--dsn",
        &config.dsn,
        "--tls-pem-bundle",
        &tls.bundle,
        "--openbao-url",
        &config.openbao_url,
        "--openbao-role-id",
        &config.role_id,
        "--openbao-wrapped-token",
        &config.wrapped_token,
    ]);
    command
}

fn prepare_tls_assets() -> Result<Option<TestTlsPaths>> {
    let tls_dir = env::temp_dir().join(format!("genesis-it-{}", Uuid::new_v4()));
    if let Err(err) = fs::create_dir_all(&tls_dir) {
        if err.kind() == ErrorKind::PermissionDenied {
            eprintln!("Skipping integration test: cannot write to temp TLS dir");
            return Ok(None);
        }
        return Err(err).context("Failed to create temp TLS directory");
    }
    let probe_path = tls_dir.join(".perm_check");
    match fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&probe_path)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe_path);
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            eprintln!("Skipping integration test: cannot write to temp TLS dir");
            return Ok(None);
        }
        Err(err) => return Err(err).context("Failed to probe temp TLS write access"),
    }

    let _ca_key = KeyPair::generate()?;

    let leaf_key = KeyPair::generate()?;
    let mut leaf_params = CertificateParams::new(vec!["genesis.permesi.localhost".to_string()])
        .context("Failed to build leaf certificate params")?;
    leaf_params.distinguished_name = DistinguishedName::new();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "genesis.permesi.localhost");
    let leaf_cert = leaf_params
        .self_signed(&leaf_key)
        .context("Failed to build leaf certificate")?;

    let leaf_pem = leaf_cert.pem();
    let leaf_key_pem = leaf_key.serialize_pem();

    let ca_path = tls_dir.join("ca.pem");
    let bundle_path = tls_dir.join("tls.bundle.pem");

    // Use leaf cert as CA too for simplicity in this test
    if let Err(err) = fs::write(&ca_path, &leaf_pem) {
        if err.kind() == ErrorKind::PermissionDenied {
            eprintln!("Skipping integration test: cannot write CA bundle");
            return Ok(None);
        }
        return Err(err).context("Failed to write CA bundle");
    }

    let mut bundle_content = String::new();
    bundle_content.push_str(&leaf_key_pem);
    bundle_content.push_str(&leaf_pem);

    if let Err(err) = fs::write(&bundle_path, bundle_content) {
        if err.kind() == ErrorKind::PermissionDenied {
            eprintln!("Skipping integration test: cannot write TLS bundle");
            return Ok(None);
        }
        return Err(err).context("Failed to write TLS bundle");
    }

    Ok(Some(TestTlsPaths {
        ca: ca_path.display().to_string(),
        bundle: bundle_path.display().to_string(),
    }))
}

async fn wait_for_ready(client: &reqwest::Client, base: &str) -> Result<()> {
    for _ in 0..40 {
        match client.get(format!("{base}/health")).send().await {
            Ok(resp)
                if resp.status().is_success()
                    || resp.status() == StatusCode::SERVICE_UNAVAILABLE =>
            {
                return Ok(());
            }
            _ => sleep(Duration::from_millis(250)).await,
        }
    }
    bail!("genesis did not become ready at {base}");
}

async fn wait_for_healthy(client: &reqwest::Client, base: &str) -> Result<()> {
    for _ in 0..40 {
        match client.get(format!("{base}/health")).send().await {
            Ok(resp) if resp.status() == StatusCode::OK => return Ok(()),
            _ => sleep(Duration::from_millis(250)).await,
        }
    }
    bail!("genesis did not report healthy at {base}");
}

async fn wait_for_exit(
    child: &mut ChildGuard,
    timeout: Duration,
) -> Result<std::process::ExitStatus> {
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
            bail!("genesis process did not exit within {timeout:?}");
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// A token for no known purpose would open nothing, so Genesis issues none.
async fn check_refused_purposes(client: &reqwest::Client, base: &str, id: &str) -> Result<()> {
    for (query, reason) in [
        ("&purpose=admin", "Unknown purpose"),
        ("", "Missing purpose"),
    ] {
        let url = format!("{base}/token?client_id={id}{query}");
        let refused = client.get(url).send().await?;
        ensure!(
            refused.status() == StatusCode::BAD_REQUEST && refused.text().await?.contains(reason),
            "{reason}: refused"
        );
    }
    Ok(())
}

async fn request_token(client: &reqwest::Client, base: &str, client_id: &str) -> Result<String> {
    // What an edge would send. The test client is not a trusted proxy, so neither value
    // may reach the audit record.
    let response = client
        .get(format!("{base}/token?client_id={client_id}&purpose=login"))
        .header("CF-Connecting-IP", "203.0.113.77")
        .header("CF-IPCountry", "ZZ")
        .send()
        .await
        .context("Failed to request /token")?
        .error_for_status()
        .context("Genesis /token returned error")?;
    Ok(response
        .json::<TokenResponse>()
        .await
        .context("Failed to parse /token response")?
        .token)
}

async fn fetch_keyset(client: &reqwest::Client, base: &str) -> Result<PaserkKeySet> {
    let keyset_json = client
        .get(format!("{base}/paserk.json"))
        .send()
        .await
        .context("Failed to fetch /paserk.json")?
        .error_for_status()
        .context("Genesis /paserk.json returned error")?
        .text()
        .await
        .context("Failed to read /paserk.json body")?;
    let keyset = PaserkKeySet::from_json(&keyset_json).context("Invalid PASERK keyset JSON")?;
    keyset.validate().context("Invalid PASERK keyset")?;
    Ok(keyset)
}

fn verification_options(expectations: &ClaimsExpectations) -> VerificationOptions<'_> {
    VerificationOptions {
        expected_issuer: &expectations.issuer,
        expected_audience: &expectations.audience,
        expected_action: "admission",
        now_unix_seconds: now_unix_seconds(),
        min_ttl_seconds: 60,
        max_ttl_seconds: 180,
        iat_leeway_seconds: 0,
    }
}

#[tokio::test]
async fn token_endpoint_mints_and_persists() -> Result<()> {
    if let Err(err) = runtime::ensure_container_runtime() {
        eprintln!("Skipping integration test: {err}");
        return Ok(());
    }

    let Some(tls) = prepare_tls_assets()? else {
        return Ok(());
    };

    let context = TestContext::new(tls).await?;
    let config = &context.config;
    let base = format!("https://genesis.permesi.localhost:{}", config.port.number());

    let admin_dsn = context.postgres.admin_dsn();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_dsn)
        .await
        .context("Failed to connect to Postgres")?;

    let _child = spawn_genesis(config, &context.tls)?;

    let client = test_https_client(
        &context.tls.ca,
        "genesis.permesi.localhost",
        config.port.number(),
    )?;
    wait_for_ready(&client, &base).await?;

    let token = request_token(&client, &base, &config.client_id).await?;
    let keyset = fetch_keyset(&client, &base).await?;
    let expectations = claims_expectations();
    let options = verification_options(&expectations);
    let claims =
        verify_v4_public(&token, &keyset, &options).context("Token verification failed")?;
    ensure!(
        claims.sub.as_deref() == Some(config.client_id.as_str()),
        "Token subject mismatch: expected {}, got {:?}",
        config.client_id,
        claims.sub
    );

    ensure!(
        claims.purpose == Some(AdmissionPurpose::Login),
        "the signed token names what it was requested for"
    );
    check_refused_purposes(&client, &base, &config.client_id).await?;

    // A client that may not have tokens gets none, and leaves no receipt.
    let receipts = "SELECT count(*) FROM tokens";
    let before: i64 = sqlx::query_scalar(receipts).fetch_one(&pool).await?;
    let reserved: Uuid = sqlx::query_scalar(
        "INSERT INTO clients (name, is_reserved) VALUES ('reserved', true) RETURNING uuid",
    )
    .fetch_one(&pool)
    .await?;
    for refused in [reserved, Uuid::new_v4()] {
        let url = format!("{base}/token?client_id={refused}&purpose=login");
        let answer = client.get(url).send().await?;
        ensure!(answer.status().is_client_error(), "{}", answer.status());
    }
    let after: i64 = sqlx::query_scalar(receipts).fetch_one(&pool).await?;
    ensure!(before == after, "a refused client left a receipt");

    let address = format!("http://127.0.0.1:{}/metrics", config.metrics_port.number());
    test_support::metrics::expect(
        &address,
        &[
            "genesis_http_requests_total{route=\"/token\",method=\"GET\",status=\"2xx\"}",
            "genesis_db_connection_wait_seconds",
            "genesis_openbao_requests_total{result=\"ok\"}",
            "genesis_openbao_credential_expiry_timestamp_seconds{credential=\"token\"}",
            "genesis_openbao_credential_expiry_timestamp_seconds{credential=\"database_login\"}",
        ],
    )
    .await?;

    let token_id = Uuid::parse_str(&claims.jti).context("Token jti is not a UUID")?;
    let expected_uuid = Uuid::parse_str(&config.client_id).context("Client ID is not a UUID")?;
    let stored_uuid: Option<Uuid> = sqlx::query_scalar(
        "SELECT c.uuid FROM tokens t JOIN clients c ON t.client_id = c.id WHERE t.id = $1",
    )
    .bind(token_id)
    .fetch_optional(&pool)
    .await
    .context("Failed to query token row")?;
    ensure!(
        stored_uuid == Some(expected_uuid),
        "Token row missing or mismatched: {stored_uuid:?}"
    );

    // The request carried forged edge headers from a peer that is not a trusted proxy:
    // the audit record holds the transport peer and no country.
    let (address, country): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT host(ip_address), country::text FROM tokens WHERE id = $1")
            .bind(token_id)
            .fetch_one(&pool)
            .await
            .context("Failed to query token metadata")?;
    let peer = address
        .as_deref()
        .and_then(|value| value.parse::<std::net::IpAddr>().ok());
    ensure!(
        peer.is_some_and(|peer| peer.is_loopback()),
        "recorded address {address:?} is not the transport peer"
    );
    ensure!(country.is_none(), "recorded country {country:?} was forged");

    let _ = sqlx::query("DELETE FROM tokens WHERE id = $1")
        .bind(token_id)
        .execute(&pool)
        .await;

    Ok(())
}

/// A database that lacks the revision this version needs stops the start and says what to do.
#[tokio::test]
async fn start_refuses_a_database_with_an_older_schema() -> Result<()> {
    if let Err(err) = runtime::ensure_container_runtime() {
        eprintln!("Skipping integration test: {err}");
        return Ok(());
    }
    let Some(tls) = prepare_tls_assets()? else {
        return Ok(());
    };
    let context = TestContext::new(tls).await?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&context.postgres.admin_dsn())
        .await?;
    sqlx::query("DELETE FROM schema_revisions")
        .execute(&pool)
        .await?;
    let mut child = genesis_command(&context.config, &context.tls)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map(ChildGuard)?;
    let status = wait_for_exit(&mut child, Duration::from_secs(20)).await?;
    ensure!(!status.success());
    let mut said = String::new();
    child
        .0
        .stderr
        .take()
        .context("stderr")?
        .read_to_string(&mut said)?;
    ensure!(
        said.contains("schema has revision none") && said.contains("upgrade_genesis.sql"),
        "{said}"
    );
    Ok(())
}

#[tokio::test]
async fn revoked_db_lease_forces_health_shutdown() -> Result<()> {
    if let Err(err) = runtime::ensure_container_runtime() {
        eprintln!("Skipping integration test: {err}");
        return Ok(());
    }

    let Some(tls) = prepare_tls_assets()? else {
        return Ok(());
    };

    let context = TestContext::new(tls).await?;
    let config = &context.config;
    let base = format!("https://genesis.permesi.localhost:{}", config.port.number());

    let mut command = Command::new(env!("CARGO_BIN_EXE_genesis"));
    command.env("GENESIS_LOG_LEVEL", "error");
    command.env_remove("GENESIS_OPENBAO_SECRET_ID");
    command.env_remove("GENESIS_OPENBAO_WRAPPED_TOKEN");

    let mut child = ChildGuard(
        command
            .args([
                "--port",
                &config.port.number().to_string(),
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                &config.dsn,
                "--tls-pem-bundle",
                &context.tls.bundle,
                "--openbao-url",
                &config.openbao_url,
                "--openbao-role-id",
                &config.role_id,
                "--openbao-wrapped-token",
                &config.wrapped_token,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("Failed to spawn genesis binary")?,
    );

    let client = test_https_client(
        &context.tls.ca,
        "genesis.permesi.localhost",
        config.port.number(),
    )?;
    wait_for_ready(&client, &base).await?;
    wait_for_healthy(&client, &base).await?;

    context
        .openbao
        .revoke_lease_prefix("database/creds/genesis")
        .await
        .context("Failed to revoke genesis DB lease prefix")?;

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
    ensure!(
        !status.success(),
        "Expected non-zero exit after revoked DB lease, got {status:?}"
    );

    let mut stderr_output = String::new();
    if let Some(mut stderr) = child.0.stderr.take() {
        stderr
            .read_to_string(&mut stderr_output)
            .context("Failed to read genesis stderr output")?;
    }
    ensure!(
        stderr_output.contains("database_healthcheck_failed"),
        "Expected shutdown reason in stderr, got: {}",
        stderr_output.trim()
    );

    Ok(())
}
