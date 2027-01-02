//! Two PostgreSQL servers, one of which follows the other, behind one address.
//!
//! Flow Overview: the first server starts as the leader, the second copies it and follows.
//! [`PostgresPair::switch_over`] stops the leader, promotes the other, and starts the old leader
//! again as its standby. The address stays on the old leader until [`PostgresPair::move_address`]
//! is called, and connections that are open by then stay where they are. That is the case a proxy
//! causes which doesn't cut connections, and the one a service must get out of by itself.

use crate::{
    TestNetwork,
    container::{FixtureContainer, resolve_host_port, start_with_port_retry},
    postgres::{PostgresConfig, PostgresContainer, fixture_request},
};
use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection};
use std::sync::{
    Arc,
    atomic::{AtomicU16, AtomicU32, Ordering},
};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ExecCommand, WaitFor},
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{Duration, Instant, sleep},
};

const PORT: u16 = 5432;
const DEADLINE: Duration = Duration::from_secs(60);

/// Copies the leader named in `PRIMARY` and runs as its standby.
const FOLLOW: &str = r#"set -e
install -d -o postgres -m 700 "$PGDATA"
gosu postgres pg_basebackup -d "$PRIMARY" -D "$PGDATA" -R -X stream
exec gosu postgres postgres"#;

/// Lets the leader stop now and come back as a standby of the server in `PRIMARY`.
const STEP_DOWN: &str = r#"set -e
touch "$PGDATA/standby.signal"
echo "primary_conninfo = '$PRIMARY'" >> "$PGDATA/postgresql.auto.conf"
chown postgres "$PGDATA/standby.signal""#;

/// The two servers and the address in front of them.
pub struct PostgresPair {
    first: PostgresContainer,
    second: FixtureContainer,
    second_name: String,
    second_port: u16,
    address: Address,
}

/// Forwards to the server whose port is set when a connection arrives.
struct Address {
    port: u16,
    target: Arc<AtomicU16>,
    opened: Arc<AtomicU32>,
    task: JoinHandle<()>,
}

impl Drop for Address {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PostgresPair {
    /// Starts both servers and waits until the second follows the first.
    ///
    /// # Errors
    /// Fails when a container does not start or the copy does not follow in time.
    pub async fn start() -> Result<Self> {
        let network = TestNetwork::new("pair");
        let first = PostgresContainer::start(network.name()).await?;
        first.wait_until_ready().await?;
        run(
            first.container(),
            "echo 'host replication all all scram-sha-256' >> \"$PGDATA/pg_hba.conf\" \
             && gosu postgres pg_ctl reload",
            "",
        )
        .await?;
        let config = PostgresConfig::new();
        let primary = conninfo(&first, first.container_name());
        let files = config.upload()?;
        let (second, second_name) = start_with_port_retry("Postgres", "postgres", |name| {
            fixture_request(&config, &files, name, network.name())
                .with_ready_conditions(vec![WaitFor::message_on_either_std(
                    "ready to accept read-only connections",
                )])
                .with_env_var("PRIMARY", &primary)
                .with_cmd(["sh", "-c", FOLLOW])
        })
        .await?;
        let second_port = resolve_host_port(&second, PORT).await?;
        let address = Address::listen(first.host_port()).await?;
        let pair = Self {
            first,
            second,
            second_name,
            second_port,
            address,
        };
        wait_for_recovery(&pair.dsn_at(second_port), true).await?;
        Ok(pair)
    }

    /// The administrator's DSN of the shared address.
    #[must_use]
    pub fn dsn(&self) -> String {
        self.dsn_at(self.address.port)
    }

    /// How many connections the address received so far.
    #[must_use]
    pub fn opened(&self) -> u32 {
        self.address.opened.load(Ordering::SeqCst)
    }

    /// Makes the second server the leader and the first its standby. The address still leads to
    /// the first one.
    ///
    /// # Errors
    /// Fails when a server does not take its new part in time.
    pub async fn switch_over(&self) -> Result<()> {
        let first = self.first.container();
        run(first, STEP_DOWN, &conninfo(&self.first, &self.second_name)).await?;
        first.stop().await.context("stop the leader")?;
        run(&self.second, "gosu postgres pg_ctl promote", "").await?;
        wait_for_recovery(&self.dsn_at(self.second_port), false).await?;
        first.start().await.context("start the old leader")?;
        // The engine can publish another port after a start.
        let port = resolve_host_port(first, PORT).await?;
        self.address.target.store(port, Ordering::SeqCst);
        wait_for_recovery(&self.dsn_at(port), true).await
    }

    /// Lets new connections reach the second server. Open ones stay.
    pub fn move_address(&self) {
        self.address
            .target
            .store(self.second_port, Ordering::SeqCst);
    }

    fn dsn_at(&self, port: u16) -> String {
        format!(
            "postgres://{}:{}@127.0.0.1:{port}/{}?sslmode=disable",
            self.first.user(),
            self.first.password(),
            self.first.db_name()
        )
    }
}

impl Address {
    async fn listen(target: u16) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let target = Arc::new(AtomicU16::new(target));
        let opened = Arc::new(AtomicU32::new(0));
        let (to, count) = (Arc::clone(&target), Arc::clone(&opened));
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let port = to.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut server) = TcpStream::connect(("127.0.0.1", port)).await {
                        copy_bidirectional(&mut client, &mut server).await.ok();
                    }
                });
            }
        });
        Ok(Self {
            port,
            target,
            opened,
            task,
        })
    }
}

fn conninfo(server: &PostgresContainer, host: &str) -> String {
    format!(
        "host={host} user={} password={}",
        server.user(),
        server.password()
    )
}

async fn run(container: &ContainerAsync<GenericImage>, script: &str, primary: &str) -> Result<()> {
    let command = ExecCommand::new(["sh", "-c", script]).with_env_vars([("PRIMARY", primary)]);
    let mut execution = container.exec(command).await?;
    execution.stdout_to_vec().await?;
    let errors = execution.stderr_to_vec().await?;
    let status = execution.exit_code().await?;
    ensure!(
        status == Some(0),
        "exit {status:?}: {}",
        String::from_utf8_lossy(&errors)
    );
    Ok(())
}

/// Waits until the server answers and is a standby, or is none.
async fn wait_for_recovery(dsn: &str, standby: bool) -> Result<()> {
    let started = Instant::now();
    loop {
        if let Ok(mut connection) = PgConnection::connect(dsn).await {
            let recovering: bool = sqlx::query_scalar("SELECT pg_is_in_recovery()")
                .fetch_one(&mut connection)
                .await?;
            connection.close().await.ok();
            if recovering == standby {
                return Ok(());
            }
        }
        ensure!(started.elapsed() < DEADLINE, "the server kept its old part");
        sleep(Duration::from_millis(200)).await;
    }
}
