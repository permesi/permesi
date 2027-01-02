//! Disposable PostgreSQL fixtures and canonical owner-authenticated bootstrap.
//!
//! Flow Overview: start an owned container, wait for PostgreSQL, then apply the
//! repository's psql includes. Administrator ownership checks and actual owner
//! schema sessions remain separate; setup errors never count as successful coverage.
//! A fixture keeps its synthetic owner credentials across reapplications. Each
//! bootstrap uses a disposable passfile for TCP and leaves Genesis unseeded.
//! Startup slots remain held until the published TCP endpoint responds, limiting
//! fixture bursts that otherwise overwhelm a shared CI container host.

use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection};
use std::{
    fmt,
    sync::{Arc, OnceLock},
};
use testcontainers::{
    ContainerAsync, ContainerRequest, GenericImage, ImageExt,
    core::{ExecCommand, IntoContainerPort, WaitFor},
};
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    time::{Duration, Instant, sleep, timeout},
};
use uuid::Uuid;

use crate::{
    container::{
        FixtureContainer, announce_replacement, start_with_port_retry, with_kept_loopback_port,
        with_one_replacement,
    },
    evidence,
    upload::Upload,
};

const POSTGRES_PORT: u16 = 5432;
const STARTUP_SLOTS: usize = 4;
const READY_DEADLINE: Duration = Duration::from_secs(30);
const CONNECT_DEADLINE: Duration = Duration::from_secs(3);
static STARTUP_LIMIT: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Bound simultaneous database bootstraps within a test process until TCP is usable.
fn startup_limit() -> Arc<Semaphore> {
    Arc::clone(STARTUP_LIMIT.get_or_init(|| Arc::new(Semaphore::new(STARTUP_SLOTS))))
}

/// A verified, sanitized rejection from the canonical role-policy SQL, never a setup failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapPolicyViolation {
    /// The service owner has unsafe role attributes.
    OwnerAttributes,
    /// The service owner has an unexpected role membership.
    OwnerMemberships,
    /// The runtime group has unsafe attributes or memberships.
    RuntimeRole,
}

impl BootstrapPolicyViolation {
    /// Matches only fixed messages emitted by the trusted role preflight.
    fn message(self) -> &'static str {
        match self {
            Self::OwnerAttributes => {
                "OpenBao database roles require non-superuser login and CREATEROLE attributes"
            }
            Self::OwnerMemberships => "OpenBao database owner has unexpected role memberships",
            Self::RuntimeRole => "Runtime role has unexpected attributes or role memberships",
        }
    }

    /// Requires the policy file, a real source line and P0001; raw diagnostics never leave this helper.
    fn from_stderr(stderr: &[u8]) -> Option<Self> {
        std::str::from_utf8(stderr).ok()?.lines().find_map(|line| {
            let line = line.strip_prefix("psql:/tmp/permesi-bootstrap/bootstrap_ownership.sql:")?;
            let (source_line, error) = line.split_once(": ERROR:")?;
            if source_line.parse::<usize>().ok()? == 0 {
                return None;
            }
            let message = error.trim().strip_prefix("P0001:")?.trim();
            [
                Self::OwnerAttributes,
                Self::OwnerMemberships,
                Self::RuntimeRole,
            ]
            .into_iter()
            .find(|kind| message == kind.message())
        })
    }
}

impl std::fmt::Display for BootstrapPolicyViolation {
    /// Displays a fixed policy message without SQL, identities or credentials.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for BootstrapPolicyViolation {}

/// Reports only an allow-listed SQL filename, numeric line and SQLSTATE, never raw server diagnostics.
fn bootstrap_failure_location(stderr: &[u8]) -> Option<String> {
    std::str::from_utf8(stderr).ok()?.lines().find_map(|line| {
        let location = line.strip_prefix("psql:/tmp/permesi-bootstrap/")?;
        let (name, location) = location.split_once(':')?;
        if ![
            "00_init.sql",
            "act_as_owner.sql",
            "01_genesis.sql",
            "02_permesi.sql",
            "bootstrap_ownership.sql",
            "instance.sql",
            "partitioning.sql",
            "preflight.sql",
            "required_tables.sql",
            "verify_permesi.sql",
        ]
        .contains(&name)
        {
            return None;
        }
        let (line, error) = location.split_once(": ERROR:")?;
        let line = line.parse::<usize>().ok()?;
        let (code, _) = error.trim().split_once(':')?;
        if line == 0
            || code.len() != 5
            || !code
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        {
            return None;
        }
        Some(format!("{name}:{line} SQLSTATE {code}"))
    })
}

#[derive(Clone)]
pub struct PostgresConfig {
    image: String,
    tag: String,
    user: String,
    password: String,
    db_name: String,
    statement_stats: bool,
    files: Vec<(String, String)>,
}

impl fmt::Debug for PostgresConfig {
    /// Prints only the non-credential fixture configuration.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresConfig")
            .field("image", &self.image)
            .field("tag", &self.tag)
            .field("user", &self.user)
            .field("db_name", &self.db_name)
            .finish_non_exhaustive()
    }
}

impl PostgresConfig {
    #[must_use]
    pub fn new() -> Self {
        Self {
            image: "postgres".to_string(),
            tag: "19.0".to_string(),
            user: "postgres".to_string(),
            password: "postgres".to_string(),
            db_name: "postgres".to_string(),
            statement_stats: false,
            files: Vec::new(),
        }
    }

    /// Copies more files into the container, given by path and content. Each is in a directory
    /// directly below `/tmp`.
    #[must_use]
    pub fn with_files(mut self, files: Vec<(String, String)>) -> Self {
        self.files = files;
        self
    }

    /// The SQL files of this version and those of [`Self::with_files`].
    pub(crate) fn upload(&self) -> Result<Upload> {
        let scripts = SCRIPTS.map(|(name, sql)| (format!("/tmp/permesi-bootstrap/{name}"), sql));
        let more = self.files.iter();
        Upload::new(
            scripts
                .iter()
                .map(|(path, sql)| (path.as_str(), *sql))
                .chain(more.map(|(path, content)| (path.as_str(), content.as_str()))),
        )
    }

    /// Preloads PostgreSQL's statement counters for workload fixtures that measure executed SQL.
    #[must_use]
    pub fn with_statement_stats(mut self) -> Self {
        self.statement_stats = true;
        self
    }

    #[must_use]
    pub fn with_user(mut self, user: impl Into<String>) -> Self {
        self.user = user.into();
        self
    }

    #[must_use]
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = password.into();
        self
    }

    #[must_use]
    pub fn with_db_name(mut self, db_name: impl Into<String>) -> Self {
        self.db_name = db_name.into();
        self
    }
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self::new()
    }
}

pub struct PostgresContainer {
    container: FixtureContainer,
    host_port: u16,
    container_name: String,
    config: PostgresConfig,
    permesi_owner_password: String,
    genesis_owner_password: String,
    startup_permit: Mutex<Option<OwnedSemaphorePermit>>,
}

impl fmt::Debug for PostgresContainer {
    /// Omits credentials and container request metadata.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresContainer")
            .field("container_name", &self.container_name)
            .field("host_port", &self.host_port)
            .finish_non_exhaustive()
    }
}

impl PostgresContainer {
    /// Removes this owned fixture explicitly so cleanup failure cannot count as benchmark success.
    ///
    /// # Errors
    /// Returns an error when the local container engine cannot remove the fixture.
    pub async fn remove(self) -> Result<()> {
        self.container
            .rm()
            .await
            .context("Postgres fixture removal failed")
    }

    /// Runs the unseeded canonical bootstrap over TCP inside the owned container.
    /// A private passfile hosts the administrator and owner reconnect credentials.
    ///
    /// # Errors
    /// Fails on any schema, ownership or grant error; no database setup failure is a skip.
    /// Diagnostics expose only verified policy messages or allow-listed SQL locations and SQLSTATE.
    pub async fn bootstrap(&self) -> Result<()> {
        self.bootstrap_from("/tmp/permesi-bootstrap").await
    }

    /// Like [`Self::bootstrap`], with the scripts of another release in the directory `scripts`
    /// of the container, from [`PostgresConfig::with_files`].
    ///
    /// # Errors
    /// Fails like [`Self::bootstrap`].
    pub async fn bootstrap_from(&self, scripts: &str) -> Result<()> {
        self.run_bootstrap(scripts, "").await
    }

    /// Like [`Self::bootstrap`], for the further instance `name` on the same cluster. Its
    /// owners get the passwords of the first instance's owners.
    ///
    /// # Errors
    /// Fails like [`Self::bootstrap`], and for a name the scripts refuse.
    pub async fn bootstrap_instance(&self, name: &str) -> Result<()> {
        self.run_bootstrap("/tmp/permesi-bootstrap", name).await
    }

    async fn run_bootstrap(&self, scripts: &str, instance: &str) -> Result<()> {
        ensure!(
            ![self.user(), self.password()]
                .iter()
                .any(|value| value.contains(['\r', '\n'])),
            "Postgres fixture login cannot contain passfile line breaks"
        );
        let command = ExecCommand::new(["sh", "-c", include_str!("postgres_bootstrap.sh")])
            .with_env_vars([
                ("BOOTSTRAP_SCRIPTS", scripts),
                ("BOOTSTRAP_INSTANCE", instance),
                ("BOOTSTRAP_USER", self.user()),
                ("BOOTSTRAP_PASSWORD", self.password()),
                ("PERMESI_DB_OWNER_PASSWORD", &self.permesi_owner_password),
                ("GENESIS_DB_OWNER_PASSWORD", &self.genesis_owner_password),
            ]);
        let mut execution = self.container.exec(command).await.map_err(|_| {
            anyhow::anyhow!("Could not start canonical database bootstrap in fixture")
        })?;
        // An initial exec exit code does not establish that bootstrap completed.
        // Drain the attached stream before checking status; retain diagnostics privately.
        let _stdout = execution.stdout_to_vec().await?;
        let stderr = execution.stderr_to_vec().await?;
        let status = execution.exit_code().await?;
        if status == Some(3)
            && let Some(policy) = BootstrapPolicyViolation::from_stderr(&stderr)
        {
            return Err(policy.into());
        }
        ensure!(
            status == Some(0),
            "Canonical database bootstrap failed (exit {status:?}; {})",
            bootstrap_failure_location(&stderr)
                .as_deref()
                .unwrap_or("unclassified diagnostic")
        );
        Ok(())
    }

    /// Runs the shipped Permesi upgrade as `user` and returns its exit code and messages.
    ///
    /// # Errors
    /// Fails only when `psql` could not be run; a refused upgrade is a result.
    pub async fn upgrade_permesi(&self, user: &str, password: &str) -> Result<(i64, String)> {
        self.run_script("upgrade_permesi.sql", "permesi", user, password)
            .await
    }

    /// Runs one shipped SQL file with `psql`, statement by statement as an operator does.
    ///
    /// # Errors
    /// Fails like [`Self::upgrade_permesi`].
    pub async fn run_script(
        &self,
        file: &str,
        database: &str,
        user: &str,
        password: &str,
    ) -> Result<(i64, String)> {
        let (status, _output, messages) = self
            .run_script_with(&[], file, database, user, password)
            .await?;
        Ok((status, messages))
    }

    /// Like [`Self::run_script`], with `psql` variables such as `time_limit=1min`. Returns the exit
    /// code, the output and the messages.
    ///
    /// # Errors
    /// Fails like [`Self::upgrade_permesi`].
    pub async fn run_script_with(
        &self,
        variables: &[&str],
        file: &str,
        database: &str,
        user: &str,
        password: &str,
    ) -> Result<(i64, String, String)> {
        let connection = format!("host=127.0.0.1 dbname={database} user={user}");
        let file = format!("/tmp/permesi-bootstrap/{file}");
        let mut arguments = vec!["psql", "-X", "-w", &connection];
        for variable in variables {
            arguments.extend(["-v", variable]);
        }
        arguments.extend(["-f", &file]);
        let command = ExecCommand::new(arguments).with_env_vars([("PGPASSWORD", password)]);
        let mut execution = self.container.exec(command).await?;
        let output = String::from_utf8(execution.stdout_to_vec().await?)?;
        let messages = String::from_utf8(execution.stderr_to_vec().await?)?;
        let status = execution
            .exit_code()
            .await?
            .context("The script has no exit code")?;
        Ok((status, output, messages))
    }

    /// Returns the synthetic bootstrap passwords for Permesi, then Genesis.
    /// Fixture callers that authenticate these owners must reuse, not rotate, them.
    #[must_use]
    pub fn bootstrap_owner_passwords(&self) -> (&str, &str) {
        (&self.permesi_owner_password, &self.genesis_owner_password)
    }

    /// Start a Postgres container in the specified network.
    ///
    /// # Errors
    /// Returns an error if the container fails to start or the port cannot be resolved.
    pub async fn start(network: &str) -> Result<Self> {
        Self::start_with_config(network, PostgresConfig::new()).await
    }

    /// Start a Postgres container with a custom config.
    ///
    /// # Errors
    /// Returns an error if the container fails to start, the port cannot be resolved or two
    /// containers in a row never answer.
    pub async fn start_with_config(network: &str, config: PostgresConfig) -> Result<Self> {
        crate::runtime::ensure_container_runtime()?;
        // A single cargo test binary can launch many fixtures at once. Keep the
        // slot until the published TCP endpoint, not merely the container log,
        // is ready so other tests cannot overload a starting database.
        let startup_permit = startup_limit()
            .acquire_owned()
            .await
            .context("Postgres fixture startup limit closed")?;
        let fixture = Box::pin(with_one_replacement(
            "Postgres",
            announce_replacement,
            || Self::launch(network, config.clone()),
            async |fixture: Self| {
                let silence = fixture.silence().await;
                (fixture, silence)
            },
        ))
        .await?;
        *fixture.startup_permit.lock().await = Some(startup_permit);
        Ok(fixture)
    }

    /// Starts one container and resolves its port, without a startup slot of its own.
    async fn launch(network: &str, config: PostgresConfig) -> Result<Self> {
        let files = config.upload()?;
        let (container, container_name) =
            start_with_port_retry("Postgres", "postgres", |container_name| {
                fixture_request(&config, &files, container_name, network)
            })
            .await?;
        drop(files);

        let mut host_port = None;
        let mut last_error = None;

        // Probe immediately after container readiness; retain retries for engines
        // that have not published their port metadata yet.
        for i in 0..60 {
            if let Ok(ports) = container.ports().await {
                if let Some(port) = ports.map_to_host_port_ipv4(POSTGRES_PORT.tcp()) {
                    host_port = Some(port);
                    break;
                }
                if let Some(port) = ports.map_to_host_port_ipv6(POSTGRES_PORT.tcp()) {
                    host_port = Some(port);
                    break;
                }
            }

            match container.get_host_port_ipv4(POSTGRES_PORT.tcp()).await {
                Ok(port) => {
                    host_port = Some(port);
                    break;
                }
                Err(e) => {
                    last_error = Some(e);
                }
            }
            sleep(Duration::from_millis(250)).await;
            if i % 20 == 0 && i > 0 {
                eprintln!("Still waiting for Postgres port mapping (attempt {i})...");
            }
        }

        let host_port = host_port.ok_or_else(|| {
            anyhow::anyhow!(
                "Failed to resolve Postgres host port after 60 retries. Last error: {last_error:?}"
            )
        })?;

        let permesi_owner_password = Uuid::new_v4().simple().to_string();
        let genesis_owner_password = loop {
            let candidate = Uuid::new_v4().simple().to_string();
            if candidate != permesi_owner_password {
                break candidate;
            }
        };
        Ok(Self {
            container,
            host_port,
            container_name,
            config,
            permesi_owner_password,
            genesis_owner_password,
            startup_permit: Mutex::new(None),
        })
    }

    #[must_use]
    pub fn dsn(&self) -> String {
        format!(
            "postgres://127.0.0.1:{}/{}?sslmode=disable",
            self.host_port, self.config.db_name
        )
    }

    #[must_use]
    pub fn admin_dsn(&self) -> String {
        format!(
            "postgres://{}:{}@127.0.0.1:{}/{}?sslmode=disable",
            self.config.user, self.config.password, self.host_port, self.config.db_name
        )
    }

    #[must_use]
    pub fn openbao_connection_url(&self) -> String {
        format!(
            "postgresql://{{{{username}}}}:{{{{password}}}}@{}:{}/{}?sslmode=disable",
            self.container_name, POSTGRES_PORT, self.config.db_name
        )
    }

    #[must_use]
    pub fn openbao_connection_url_for_db(&self, db_name: &str) -> String {
        format!(
            "postgresql://{{{{username}}}}:{{{{password}}}}@{}:{}/{}?sslmode=disable",
            self.container_name, POSTGRES_PORT, db_name
        )
    }

    #[must_use]
    pub fn container_name(&self) -> &str {
        &self.container_name
    }

    #[must_use]
    pub fn host_port(&self) -> u16 {
        self.host_port
    }

    #[must_use]
    pub fn admin_dsn_for_db(&self, db_name: &str) -> String {
        format!(
            "postgres://{}:{}@127.0.0.1:{}/{}?sslmode=disable",
            self.config.user, self.config.password, self.host_port, db_name
        )
    }

    #[must_use]
    pub fn container(&self) -> &ContainerAsync<GenericImage> {
        &self.container
    }

    #[must_use]
    pub fn user(&self) -> &str {
        &self.config.user
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.config.password
    }

    #[must_use]
    pub fn db_name(&self) -> &str {
        &self.config.db_name
    }

    /// What is known about a server that nobody reached for 30 seconds. A refusal by `PostgreSQL`
    /// is an answer.
    async fn silence(&self) -> Option<String> {
        let dsn = self.admin_dsn();
        let deadline = Instant::now() + READY_DEADLINE;
        while Instant::now() < deadline {
            match timeout(CONNECT_DEADLINE, PgConnection::connect(&dsn)).await {
                Ok(Ok(_) | Err(sqlx::Error::Database(_))) => return None,
                _ => sleep(Duration::from_millis(50)).await,
            }
        }
        Some(evidence::of(&self.container_name))
    }

    /// Wait up to 30 seconds for the published TCP endpoint, then release its startup slot.
    ///
    /// # Errors
    /// Returns an error if Postgres does not become ready after retries.
    pub async fn wait_until_ready(&self) -> Result<()> {
        let dsn = self.admin_dsn();
        let deadline = Instant::now() + READY_DEADLINE;

        loop {
            let failure = match timeout(CONNECT_DEADLINE, PgConnection::connect(&dsn)).await {
                Ok(Ok(connection)) => {
                    drop(connection);
                    self.startup_permit.lock().await.take();
                    return Ok(());
                }
                Ok(Err(sqlx::Error::Io(_))) => "transport",
                Ok(Err(sqlx::Error::Database(_))) => "database",
                Ok(Err(_)) => "connection",
                Err(_) => "timeout",
            };
            if Instant::now() >= deadline {
                anyhow::bail!(
                    "Postgres did not become ready within 30 seconds ({failure}); {}",
                    evidence::of(&self.container_name)
                );
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
}

/// The SQL files of this version, which every fixture gets.
const SCRIPTS: [(&str, &str); 21] = [
    ("00_init.sql", include_str!("../../../db/sql/00_init.sql")),
    (
        "01_genesis.sql",
        include_str!("../../../db/sql/01_genesis.sql"),
    ),
    (
        "02_permesi.sql",
        include_str!("../../../db/sql/02_permesi.sql"),
    ),
    (
        "bootstrap_ownership.sql",
        include_str!("../../../db/sql/bootstrap_ownership.sql"),
    ),
    ("instance.sql", include_str!("../../../db/sql/instance.sql")),
    (
        "act_as_owner.sql",
        include_str!("../../../db/sql/act_as_owner.sql"),
    ),
    (
        "after_restore.sql",
        include_str!("../../../db/sql/after_restore.sql"),
    ),
    (
        "separate_owner.sql",
        include_str!("../../../db/sql/separate_owner.sql"),
    ),
    (
        "cleanup_role.sql",
        include_str!("../../../db/sql/cleanup_role.sql"),
    ),
    (
        "partitioning.sql",
        include_str!("../../../db/sql/partitioning.sql"),
    ),
    (
        "preflight.sql",
        include_str!("../../../db/sql/preflight.sql"),
    ),
    (
        "required_tables.sql",
        include_str!("../../../db/sql/required_tables.sql"),
    ),
    (
        "verify_permesi.sql",
        include_str!("../../../db/sql/verify_permesi.sql"),
    ),
    (
        "upgrade_permesi.sql",
        include_str!("../../../db/sql/upgrade_permesi.sql"),
    ),
    (
        "upgrade_permesi_body.sql",
        include_str!("../../../db/sql/upgrade_permesi_body.sql"),
    ),
    (
        "try_upgrade_genesis.sql",
        include_str!("../../../db/sql/try_upgrade_genesis.sql"),
    ),
    (
        "try_upgrade_permesi.sql",
        include_str!("../../../db/sql/try_upgrade_permesi.sql"),
    ),
    (
        "upgrade_steps.sql",
        include_str!("../../../db/sql/upgrade_steps.sql"),
    ),
    (
        "verify_genesis.sql",
        include_str!("../../../db/sql/verify_genesis.sql"),
    ),
    (
        "upgrade_genesis.sql",
        include_str!("../../../db/sql/upgrade_genesis.sql"),
    ),
    (
        "upgrade_genesis_body.sql",
        include_str!("../../../db/sql/upgrade_genesis_body.sql"),
    ),
];

/// Builds the exact request used by the live fixture, including loopback publication.
pub(crate) fn fixture_request(
    config: &PostgresConfig,
    files: &Upload,
    container_name: &str,
    network: &str,
) -> ContainerRequest<GenericImage> {
    let image = GenericImage::new(&config.image, &config.tag)
        .with_exposed_port(POSTGRES_PORT.tcp())
        .with_wait_for(WaitFor::message_on_stdout(
            "database system is ready to accept connections",
        ))
        .with_env_var("POSTGRES_USER", &config.user)
        .with_env_var("POSTGRES_PASSWORD", &config.password)
        // The image only appends its host rule; initdb's loopback rules come first.
        .with_env_var(
            "POSTGRES_INITDB_ARGS",
            "--auth-host=scram-sha-256 --no-sync",
        )
        .with_env_var("POSTGRES_HOST_AUTH_METHOD", "scram-sha-256")
        .with_env_var("POSTGRES_DB", &config.db_name)
        .with_container_name(container_name);
    // No fixture outlives the machine, so nothing has to reach its disk. A stop or a crash of the
    // server alone loses nothing.
    let mut command = vec!["postgres", "-c", "fsync=off"];
    if config.statement_stats {
        command.extend(["-c", "shared_preload_libraries=pg_stat_statements"]);
    }
    let image = image.with_cmd(command);
    // Transfer files through the image archive API, never through a size-limited exec argument.
    let image = with_kept_loopback_port(files.attach(image), POSTGRES_PORT);
    if network != "bridge" && network != "default" {
        image.with_network(network)
    } else {
        image
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgConnectOptions;

    /// Proves that reapplication keeps both owner logins working without seeding Genesis.
    #[tokio::test]
    async fn bootstrap_reapplies_with_authenticated_owners_and_no_seed() -> Result<()> {
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        postgres.bootstrap().await?;

        let (permesi_password, genesis_password) = postgres.bootstrap_owner_passwords();
        for (database, role, password) in [
            ("permesi", "openbao_permesi", permesi_password),
            ("genesis", "openbao_genesis", genesis_password),
        ] {
            let options = PgConnectOptions::new()
                .host("127.0.0.1")
                .port(postgres.host_port())
                .database(database)
                .username(role);
            let mut owner = PgConnection::connect_with(&options.clone().password(password)).await?;
            let identity: String = sqlx::query_scalar("SELECT session_user::text")
                .fetch_one(&mut owner)
                .await?;
            ensure!(identity == role, "Unexpected owner session identity");
            ensure!(
                matches!(
                    PgConnection::connect_with(&options.password("change-me")).await,
                    Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("28P01")
                ),
                "Postgres did not refuse the placeholder password"
            );
            if database == "genesis" {
                let seed_exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT FROM public.clients WHERE id=0 OR name='__test_only__'
                      OR uuid='00000000-0000-0000-0000-000000000000')",
                )
                .fetch_one(&mut owner)
                .await?;
                ensure!(!seed_exists, "Canonical bootstrap seeded a test client");
            }
            owner.close().await?;
        }
        postgres.remove().await
    }

    #[tokio::test]
    async fn postgres_startup_limit_queues_a_fifth_fixture_until_a_slot_is_released() -> Result<()>
    {
        let mut held = Vec::new();
        for _ in 0..STARTUP_SLOTS {
            held.push(startup_limit().acquire_owned().await?);
        }
        let mut waiting = tokio::spawn(async { startup_limit().acquire_owned().await });
        assert!(
            timeout(Duration::from_millis(20), &mut waiting)
                .await
                .is_err()
        );
        drop(held.pop());
        // The slots are shared with every fixture in this process, and fixtures queued earlier
        // start their containers first.
        let acquired = timeout(Duration::from_mins(1), waiting).await???;
        drop(acquired);
        Ok(())
    }

    const POLICY_ERROR: &str = "psql:/tmp/permesi-bootstrap/bootstrap_ownership.sql:21: ERROR:  P0001: OpenBao database owner has unexpected role memberships\nprivate diagnostic context\n";

    #[test]
    fn bootstrap_failure_location_never_exposes_diagnostic_values() {
        assert_eq!(
            bootstrap_failure_location(POLICY_ERROR.as_bytes()).as_deref(),
            Some("bootstrap_ownership.sql:21 SQLSTATE P0001")
        );
        for diagnostic in [
            POLICY_ERROR.replace("bootstrap_ownership.sql", "secret-identifier.sql"),
            POLICY_ERROR.replace(":21:", ":0:"),
            POLICY_ERROR.replace("P0001:", "private-value:"),
            "connection failed with private credentials".to_owned(),
        ] {
            assert!(bootstrap_failure_location(diagnostic.as_bytes()).is_none());
        }
    }

    #[test]
    fn bootstrap_policy_rejection_requires_exact_diagnostic_and_sanitizes_context() {
        let violation = BootstrapPolicyViolation::from_stderr(POLICY_ERROR.as_bytes());
        assert_eq!(violation, Some(BootstrapPolicyViolation::OwnerMemberships));
        assert!(
            !BootstrapPolicyViolation::OwnerMemberships
                .to_string()
                .contains("private diagnostic")
        );
    }

    #[test]
    fn bootstrap_policy_rejection_rejects_setup_and_unrelated_sql_failures() {
        for diagnostic in [
            "connection failed".to_owned(),
            POLICY_ERROR.replace("bootstrap_ownership.sql", "02_permesi.sql"),
            POLICY_ERROR.replace("P0001:", "42501:"),
            POLICY_ERROR.replace(":21:", ":unknown:"),
            POLICY_ERROR.replace(":21:", ":0:"),
            POLICY_ERROR.replace("ERROR:", "NOTICE:"),
        ] {
            assert!(BootstrapPolicyViolation::from_stderr(diagnostic.as_bytes()).is_none());
        }
    }

    #[test]
    fn postgres_config_defaults_are_expected() {
        let config = PostgresConfig::new();
        assert_eq!(config.image, "postgres");
        assert_eq!(config.tag, "19.0");
        assert_eq!(config.user, "postgres");
        assert_eq!(config.password, "postgres");
        assert_eq!(config.db_name, "postgres");
    }

    #[test]
    fn postgres_config_overrides_fields() {
        let password = uuid::Uuid::new_v4().to_string();
        let config = PostgresConfig::new()
            .with_user("app")
            .with_password(password.as_str())
            .with_db_name("appdb");
        assert_eq!(config.user, "app");
        assert_eq!(config.password, password);
        assert_eq!(config.db_name, "appdb");
    }
}
