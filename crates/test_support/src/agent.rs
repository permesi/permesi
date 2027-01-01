//! A real OpenBao Agent between a service binary and OpenBao, with short token TTLs.
//!
//! [`LeaseFixture`] runs PostgreSQL with the canonical schema and OpenBao with the
//! deployed service policies. The Agent runs in its own container and logs in with
//! `AppRole`, a TLS certificate or a Kubernetes service account. It listens on TCP, and
//! a relay in the test process offers it as the Unix socket the services require; the
//! same setup thus works with every container engine, without sharing a socket file.
//! Set `OPENBAO_LEASE_HELPER=proxy` to run the same scenarios with `bao proxy`
//! instead. Only the helper subcommand changes, not its policies or login inputs.
//!
//! The two scenarios reproduce the ways an Agent token ends before the database lease
//! it owns: [`LeaseFixture::agent_logs_in_again`] and [`LeaseFixture::agent_restarts`].
//! Both require the service to keep running and to move to a lease that belongs to the
//! Agent's new token. Ownership is proven
//! by its effect: revoking the old token spares the new database user, and revoking
//! the new token removes it.

mod auth;

use crate::{
    TestNetwork,
    container::{resolve_host_port, start_with_port_retry, with_loopback_port},
    openbao::{DatabaseConfig, OpenBaoConfig, OpenBaoContainer},
    postgres::PostgresContainer,
};
use anyhow::{Context, Result, ensure};
pub use auth::AgentAuth;
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use std::{
    fs::File,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{Host, IntoContainerPort},
};
use tokio::{
    net::{TcpStream, UnixListener},
    task::JoinHandle,
    time::{Duration, Instant, sleep, timeout},
};

const OPENBAO_TAG: &str = "2.7.4";
const AGENT_PORT: u16 = 8100;
/// Agent token TTL and max TTL. The database lease may outlive the token by far.
const TOKEN_TTL: u64 = 40;
const TOKEN_MAX_TTL: u64 = 80;
const LEASE_TTL: u64 = 30;
const LEASE_MAX_TTL: u64 = 600;
/// Seconds the old token must have left for the service to be sure to notice the new one:
/// its margin of a fifth of the TTL and several lookups.
const NOTICEABLE: u64 = TOKEN_TTL / 5 + 6;

/// What the service logs once it uses new credentials.
const REPLACED: &str = "OpenBao credentials replaced while running";

/// The service binary under test and the arguments specific to it.
pub struct Service {
    pub name: &'static str,
    pub binary: &'static str,
    pub arguments: &'static [&'static str],
    /// The deployed runtime and Agent policies.
    pub policies: [&'static str; 2],
}

/// Unix socket that forwards to whichever Agent container is current.
struct Relay {
    socket: PathBuf,
    port: Arc<AtomicU16>,
    task: JoinHandle<()>,
}

impl Relay {
    fn start(socket: PathBuf) -> Result<Self> {
        let listener = UnixListener::bind(&socket)?;
        let port = Arc::new(AtomicU16::new(0));
        let target = Arc::clone(&port);
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let port = target.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut agent) = TcpStream::connect(("127.0.0.1", port)).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut agent).await;
                    }
                });
            }
        });
        Ok(Self { socket, port, task })
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A running service process, killed when dropped.
struct Running {
    child: Child,
    user: String,
    /// Every database user there was once it had its own.
    known: Vec<String>,
    /// Accessors of the Agent tokens that were live once it had its lease.
    tokens: Vec<String>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    async fn exit(&mut self, within: Duration) -> Result<ExitStatus> {
        timeout(within, async {
            loop {
                if let Some(status) = self.child.try_wait()? {
                    return Ok(status);
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("the service did not stop in time")?
    }

    /// Stop it as a supervisor would.
    async fn terminate(mut self) -> Result<()> {
        let status = Command::new("kill")
            .arg(self.child.id().to_string())
            .status()?;
        ensure!(status.success(), "could not signal the service");
        let status = self.exit(Duration::from_secs(15)).await?;
        ensure!(status.success(), "requested stop ended with {status}");
        Ok(())
    }
}

/// `PostgreSQL`, OpenBao, and one Agent for one service.
pub struct LeaseFixture {
    service: Service,
    agent: Option<ContainerAsync<GenericImage>>,
    /// What this Agent's login depends on.
    auth: auth::Provisioned,
    agent_files: Vec<(String, Vec<u8>)>,
    relay: Relay,
    openbao: OpenBaoContainer,
    postgres: PostgresContainer,
    network: TestNetwork,
    directory: Directory,
}

/// Temporary directory for the sockets and the service log, removed when dropped.
struct Directory(PathBuf);

impl Directory {
    /// Owns the directory only once it was created, so never removes an existing one.
    fn create() -> Result<Self> {
        let path = std::env::temp_dir().join(crate::unique_name("agent"));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl LeaseFixture {
    /// Start the infrastructure and an Agent that is logged in and answering.
    ///
    /// # Errors
    /// Returns an error if any container, schema or login fails.
    pub async fn start(service: Service, method: AgentAuth) -> Result<Self> {
        crate::runtime::ensure_container_runtime()?;
        let network = TestNetwork::new("agent-lease");
        let directory = Directory::create()?;

        let postgres = PostgresContainer::start(network.name()).await?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        let materials = auth::Materials::new(method)?;
        let openbao = OpenBaoContainer::start_with_config(
            network.name(),
            OpenBaoConfig::new()
                .with_tag(OPENBAO_TAG)
                .with_config_files(materials.server_files()),
        )
        .await?;
        provision(&openbao, &postgres, &service).await?;
        let (provisioned, agent_files) = materials.provision(&openbao, service.name).await?;
        let relay = Relay::start(directory.0.join("agent.sock"))?;
        let mut fixture = Self {
            service,
            agent: None,
            auth: provisioned,
            agent_files,
            relay,
            openbao,
            postgres,
            network,
            directory,
        };
        fixture.start_agent().await?;
        Ok(fixture)
    }

    /// The Agent logs in again near its token's max TTL, while the service, restarted
    /// partway through, holds a younger lease of the old token.
    ///
    /// # Errors
    /// Returns an error if the service stops, or its next lease does not belong to the new
    /// token.
    pub async fn agent_logs_in_again(&self) -> Result<()> {
        let first = self.start_service().await?;
        let first_user = first.user.clone();
        sleep(Duration::from_secs(10)).await;
        first.terminate().await?;
        let second = self.start_service().await?;
        ensure!(second.user != first_user, "the restart kept its lease");
        self.moves_to_the_new_token(second, true).await
    }

    /// Only the Agent restarts, so nobody renews its old token any more.
    ///
    /// # Errors
    /// Returns an error if the service stops, or its next lease does not belong to the new
    /// token.
    pub async fn agent_restarts(&mut self) -> Result<()> {
        let service = self.start_service().await?;
        let settled = self.wait_between_renewals(&service.tokens).await;
        if let Some(agent) = self.agent.take() {
            agent.rm().await.context("could not remove the Agent")?;
        }
        self.start_agent().await?;
        // Starting a new Agent on a slow host can take what the old token has left. With time
        // left, the service has to notice the new token.
        let noticeable = settled && self.seconds_left(&service.tokens).await >= NOTICEABLE;
        self.moves_to_the_new_token(service, !noticeable).await
    }

    /// The same process has to end up with a login that only the new token owns.
    ///
    /// The Agent may have its new token too late for that with the short TTL of this fixture,
    /// because the moment of its login is random. `may_stop` allows for it: the service then has to stop
    /// while its database user still exists, and the next process gets the new login.
    async fn moves_to_the_new_token(&self, mut running: Running, may_stop: bool) -> Result<()> {
        let mut replacement = None;
        let deadline = Instant::now() + Duration::from_secs(TOKEN_MAX_TTL + 15);
        let next = loop {
            if may_stop && let Some(status) = running.child.try_wait()? {
                let still_there = self.users().await?.contains(&running.user);
                ensure!(
                    still_there
                        && status.code() == Some(1)
                        && [
                            "openbao_token_max_ttl_reached",
                            // Seen, but in the last moment.
                            "openbao_agent_token_replaced",
                        ]
                        .iter()
                        .any(|reason| self.log().is_ok_and(|log| log.contains(reason))),
                    "unexpected stop with {status} (user still there: {still_there}): {}",
                    self.log()?
                );
                let next = self.start_service().await?;
                break replacement.insert(next).user.clone();
            }
            self.still_runs(&mut running)?;
            // A new database user alone is not enough: the service may still have to stop before
            // it uses that login.
            if self.log()?.contains(REPLACED) {
                break self
                    .users()
                    .await?
                    .into_iter()
                    .find(|user| !running.known.contains(user))
                    .context("the service replaced its credentials without a new database user")?;
            }
            ensure!(
                Instant::now() < deadline,
                "the service got no new database user"
            );
            sleep(Duration::from_millis(100)).await;
        };
        // Creation times have whole seconds and cannot order two quick logins.
        let tokens = self.agent_accessors().await?;
        let (old, new): (Vec<_>, Vec<_>) = tokens
            .iter()
            .partition(|token| running.tokens.contains(token));
        ensure!(
            new.len() == 1,
            "expected one new Agent token, got {}",
            new.len()
        );
        let old_user = running.user.clone();
        let known = running.known.clone();
        let restarted = replacement.is_some();
        let mut serving = replacement.unwrap_or(running);
        for token in old {
            self.revoke_or_expired(token).await?;
        }
        self.wait_until_dropped("old", &old_user).await?;
        let users = self.users().await?;
        // A process that stopped while it replaced its credentials may have received a database
        // login it never used. That one belongs to the new token too, and ends with it below.
        ensure!(
            users.contains(&next)
                && users.iter().all(|user| !known.contains(user))
                && (restarted || users.len() == 1),
            "expected the new database user {next} after {old_user}, got {users:?}: {}",
            self.log()?
        );
        // Longer than the service trusts one health observation, so this is a fresh one.
        for _ in 0..20 {
            sleep(Duration::from_secs(1)).await;
            self.still_runs(&mut serving)?;
        }
        ensure!(
            self.healthy().await,
            "the service is not healthy with its new user"
        );
        self.assert_log_is_clean(&tokens)?;
        for token in new {
            self.revoke(token).await?;
        }
        for user in &users {
            self.wait_until_dropped("new", user).await?;
        }
        Ok(())
    }

    fn still_runs(&self, running: &mut Running) -> Result<()> {
        if let Some(status) = running.child.try_wait()? {
            anyhow::bail!("the service stopped with {status}: {}", self.log()?);
        }
        Ok(())
    }

    /// Select only a supported socket helper and wait for its authenticated lookup.
    async fn start_agent(&mut self) -> Result<()> {
        let helper = match std::env::var("OPENBAO_LEASE_HELPER").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("agent") => "agent",
            Ok("proxy") => "proxy",
            _ => anyhow::bail!("OPENBAO_LEASE_HELPER must be agent or proxy"),
        };
        let (container, _) = start_with_port_retry("OpenBao Agent", "agent", |name| {
            let image = GenericImage::new("openbao/openbao", OPENBAO_TAG)
                .with_exposed_port(AGENT_PORT.tcp())
                .with_entrypoint("bao")
                .with_cmd([helper, "-config=/fixture/agent.hcl"])
                .with_container_name(name)
                .with_network(self.network.name());
            let image = match self.auth.host {
                Some((host, address)) => image.with_host(host, Host::Addr(address)),
                None => image,
            };
            self.agent_files.iter().fold(
                with_loopback_port(image, AGENT_PORT),
                |image, (name, content)| {
                    image.with_copy_to(format!("/fixture/{name}"), content.clone())
                },
            )
        })
        .await?;
        let port = resolve_host_port(&container, AGENT_PORT).await?;
        self.relay.port.store(port, Ordering::SeqCst);
        self.agent = Some(container);
        let client = reqwest::Client::new();
        let url = format!("http://127.0.0.1:{port}/v1/auth/token/lookup-self");
        // Room for the Agent to retry after one login that timed out inside OpenBao.
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Ok(response) = client
                .get(&url)
                .timeout(Duration::from_secs(5))
                .send()
                .await
                && response.status().is_success()
            {
                return Ok(());
            }
            sleep(Duration::from_millis(250)).await;
        }
        let mut log = Vec::new();
        if let Some(agent) = &self.agent {
            log.extend(agent.stdout_to_vec().await.unwrap_or_default());
            log.extend(agent.stderr_to_vec().await.unwrap_or_default());
        }
        let server = self.openbao.container();
        let mut server_log = server.stdout_to_vec().await.unwrap_or_default();
        server_log.extend(server.stderr_to_vec().await.unwrap_or_default());
        // Only login refusals: the start of a dev server's log holds its root token.
        let refusals: Vec<_> = String::from_utf8_lossy(&server_log)
            .lines()
            .filter(|line| line.contains("login unauthorized"))
            .map(str::to_string)
            .collect();
        anyhow::bail!(
            "the Agent did not log in: {}\nOpenBao refused: {}",
            String::from_utf8_lossy(&log),
            refusals.join("\n")
        )
    }

    /// Start the service and wait until it is healthy with a database user of its own.
    async fn start_service(&self) -> Result<Running> {
        let before = self.users().await?;
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.directory.0.join("service.log"))?;
        let child = Command::new(self.service.binary)
            .env_clear()
            .envs(crate::coverage_environment())
            .arg("--socket-path")
            .arg(self.service_socket())
            .arg("--openbao-url")
            .arg(format!("unix://{}", self.relay.socket.display()))
            .arg("--dsn")
            .arg(format!(
                "postgres://127.0.0.1:{}/{}?sslmode=disable",
                self.postgres.host_port(),
                self.service.name
            ))
            .args(["--db-max-connections", "3", "--db-min-connections", "1"])
            .arg("-vvv")
            .args(self.service.arguments)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        let mut running = Running {
            child,
            user: String::new(),
            known: Vec::new(),
            tokens: Vec::new(),
        };
        // Long enough to wait for the Agent's next token at startup.
        let deadline = Instant::now() + Duration::from_secs(40);
        while !self.healthy().await {
            if let Some(status) = running.child.try_wait()? {
                anyhow::bail!("the service stopped at startup ({status}): {}", self.log()?);
            }
            ensure!(Instant::now() < deadline, "the service is not healthy");
            sleep(Duration::from_millis(100)).await;
        }
        running.known = self.users().await?;
        running.user = running
            .known
            .iter()
            .find(|user| !before.contains(user))
            .cloned()
            .context("the service has no new database user")?;
        running.tokens = self.agent_accessors().await?;
        Ok(running)
    }

    fn service_socket(&self) -> PathBuf {
        self.directory.0.join("service.sock")
    }

    async fn healthy(&self) -> bool {
        let socket: &Path = &self.service_socket();
        let Ok(client) = reqwest::Client::builder().unix_socket(socket).build() else {
            return false;
        };
        client
            .get("http://localhost/health")
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }

    fn log(&self) -> Result<String> {
        Ok(std::fs::read_to_string(
            self.directory.0.join("service.log"),
        )?)
    }

    /// The service logs at its most verbose level here, and still names no lease or token.
    fn assert_log_is_clean(&self, accessors: &[String]) -> Result<()> {
        let log = self.log()?;
        let lease_prefix = format!("database/creds/{}/", self.service.name);
        ensure!(!log.contains(&lease_prefix), "a lease ID was logged");
        for accessor in accessors {
            ensure!(!log.contains(accessor), "a token accessor was logged");
        }
        Ok(())
    }

    /// Database users OpenBao created and has not dropped.
    async fn users(&self) -> Result<Vec<String>> {
        let mut admin = PgConnection::connect(&self.postgres.admin_dsn()).await?;
        Ok(
            sqlx::query_scalar("SELECT rolname::text FROM pg_roles WHERE rolname LIKE 'v-%'")
                .fetch_all(&mut admin)
                .await?,
        )
    }

    async fn wait_until_dropped(&self, which: &str, user: &String) -> Result<()> {
        for _ in 0..40 {
            if !self.users().await?.contains(user) {
                return Ok(());
            }
            sleep(Duration::from_millis(250)).await;
        }
        anyhow::bail!("the {which} database user outlived the token that owns its lease")
    }

    /// Revoke a token that may expire at the same moment, which has the same effect.
    async fn revoke_or_expired(&self, accessor: &String) -> Result<()> {
        let revoked = self.revoke(accessor).await;
        if revoked.is_err() && !self.agent_accessors().await?.contains(accessor) {
            return Ok(());
        }
        revoked
    }

    async fn revoke(&self, accessor: &str) -> Result<()> {
        self.openbao
            .request(
                Method::POST,
                "/v1/auth/token/revoke-accessor",
                Some(json!({ "accessor": accessor })),
                None,
            )
            .await
            .map(|_| ())
    }

    /// Wait until the service must have seen the token's last renewal and the next one is
    /// not due, so that both agree on the expiry. Returns whether that moment came.
    async fn wait_between_renewals(&self, tokens: &[String]) -> bool {
        let (mut last, mut steady) = (0, 0);
        for _ in 0..TOKEN_TTL {
            let left = self.seconds_left(tokens).await;
            steady = if left <= last { steady + 1 } else { 0 };
            last = left;
            // The service looks every 2 s; the Agent renews with a third of the TTL left.
            if steady >= 4 && left > TOKEN_TTL * 2 / 3 {
                return true;
            }
            sleep(Duration::from_secs(1)).await;
        }
        false
    }

    /// Longest TTL any of the tokens has left, zero once they are gone.
    async fn seconds_left(&self, accessors: &[String]) -> u64 {
        let mut longest = 0;
        for accessor in accessors {
            let token = self
                .openbao
                .request(
                    Method::POST,
                    "/v1/auth/token/lookup-accessor",
                    Some(json!({ "accessor": accessor })),
                    None,
                )
                .await;
            let left = token
                .ok()
                .and_then(|token| token.pointer("/data/ttl").and_then(Value::as_u64));
            longest = longest.max(left.unwrap_or_default());
        }
        longest
    }

    /// Accessors of the Agent's live tokens.
    async fn agent_accessors(&self) -> Result<Vec<String>> {
        let list = self
            .openbao
            .request(
                Method::GET,
                "/v1/auth/token/accessors?list=true",
                None,
                None,
            )
            .await?;
        let accessors = list
            .pointer("/data/keys")
            .and_then(Value::as_array)
            .context("no accessors listed")?;
        let mut found = Vec::new();
        for accessor in accessors.iter().filter_map(Value::as_str) {
            // A token may expire between the listing and its lookup.
            let Ok(token) = self
                .openbao
                .request(
                    Method::POST,
                    "/v1/auth/token/lookup-accessor",
                    Some(json!({ "accessor": accessor })),
                    None,
                )
                .await
            else {
                continue;
            };
            let from_login = token
                .pointer("/data/path")
                .and_then(Value::as_str)
                .is_some_and(|path| path.contains("login"));
            if from_login {
                found.push(accessor.to_string());
            }
        }
        Ok(found)
    }
}

/// Configure what the services read at startup, under the policies that are deployed.
async fn provision(
    openbao: &OpenBaoContainer,
    postgres: &PostgresContainer,
    service: &Service,
) -> Result<()> {
    let name = service.name;
    for (suffix, policy) in ["runtime", "agent"].iter().zip(service.policies) {
        openbao
            .write_policy(&format!("{name}-{suffix}"), policy)
            .await?;
    }
    openbao
        .enable_secrets_engine("transit/genesis", "transit")
        .await?;
    openbao
        .create_transit_key("transit/genesis", "genesis-signing", "ed25519")
        .await?;
    if name == "permesi" {
        provision_permesi(openbao).await?;
    }

    openbao
        .enable_secrets_engine("database", "database")
        .await?;
    let (permesi_password, genesis_password) = postgres.bootstrap_owner_passwords();
    let password = if name == "permesi" {
        permesi_password
    } else {
        genesis_password
    };
    openbao
        .configure_database_connection(
            name,
            &DatabaseConfig::new(
                postgres.openbao_connection_url_for_db(name),
                format!("openbao_{name}"),
                password,
                vec![name.to_string()],
            ),
        )
        .await?;
    openbao
        .create_database_role_with_revocation(
            name,
            name,
            &[
                r#"CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';"#.to_string(),
                format!(r#"GRANT {name}_runtime TO "{{{{name}}}}";"#),
            ],
            &[
                "SELECT pg_terminate_backend(pg_stat_activity.pid) FROM pg_stat_activity WHERE pg_stat_activity.usename = '{{name}}';".to_string(),
                format!(r#"REVOKE {name}_runtime FROM "{{{{name}}}}";"#),
                r#"DROP ROLE IF EXISTS "{{name}}";"#.to_string(),
            ],
            &format!("{LEASE_TTL}s"),
            &format!("{LEASE_MAX_TTL}s"),
        )
        .await
}

async fn provision_permesi(openbao: &OpenBaoContainer) -> Result<()> {
    openbao
        .enable_secrets_engine("transit/permesi", "transit")
        .await?;
    for (key, kind) in [("totp", "chacha20-poly1305"), ("oidc-signing", "rsa-2048")] {
        openbao
            .create_transit_key("transit/permesi", key, kind)
            .await?;
    }
    let signing = openbao
        .request(
            Method::GET,
            "/v1/transit/genesis/keys/genesis-signing",
            None,
            None,
        )
        .await?;
    let public = signing
        .pointer("/data/keys/1/public_key")
        .context("no admission key")?;
    // Dev mode mounts KV v2 at `secret`, which would shadow the deployed mount.
    openbao
        .request(Method::DELETE, "/v1/sys/mounts/secret", None, None)
        .await?;
    openbao
        .request(
            Method::POST,
            "/v1/sys/mounts/secret/permesi",
            Some(json!({"type": "kv", "options": {"version": "2"}})),
            None,
        )
        .await?;
    // 32 zero bytes: synthetic keys that protect nothing.
    let key = format!("{}=", "A".repeat(43));
    for (path, data) in [
        (
            "admission-authority",
            json!({"minimum_version": 1, "keys": {"1": public}}),
        ),
        (
            "config",
            json!({"opaque_server_seed": key, "mfa_recovery_pepper": key}),
        ),
        (
            "email-outbox",
            json!({"active_kid": "fixture", "keys": {"fixture": key}}),
        ),
    ] {
        // KV v2 upgrades a new mount in the background and refuses writes meanwhile.
        let mut attempts = 0;
        while let Err(error) = openbao
            .write_kv_v2("secret/permesi", path, data.clone())
            .await
        {
            attempts += 1;
            ensure!(attempts < 20, "{error:#}");
            sleep(Duration::from_millis(250)).await;
        }
    }
    Ok(())
}
