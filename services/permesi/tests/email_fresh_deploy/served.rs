//! Runs the shipped candidate binary with an explicit configuration, or watches it refuse.
//!
//! Flow Overview: every launch gets a fresh `AppRole` secret and the same pinned TLS
//! bundle. A serving launch waits for IAM readiness; a refusing launch must exit
//! non-zero while its public port never accepts a connection, so a bad input cannot
//! be mistaken for a late listener. Stderr is read in memory only to classify the
//! refusal and is never printed.

use super::{Fixture, launch::Launch};
use anyhow::{Context, Result, ensure};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::DirBuilderExt as _,
    path::PathBuf,
    process::{ExitStatus, Stdio},
};
use tokio::{
    io::AsyncReadExt as _,
    net::TcpStream,
    process::{Child, Command},
    sync::Mutex,
    task::JoinHandle,
    time::{Duration, interval, timeout},
};
use uuid::Uuid;

pub(in super::super) const BINARY: &str = env!("CARGO_BIN_EXE_permesi");
const API_HOST: &str = "auth.permesi.localhost";

/// A disposable certificate pinned by the native HTTPS witness.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            tracing::warn!("Cannot remove owned TLS scratch directory");
        }
    }
}

/// One public address and certificate that outlives any single process, like a real restart.
pub(in super::super) struct Served {
    process: Mutex<Option<Child>>,
    tls: Scratch,
    port: u16,
    browser_ca: Option<PathBuf>,
    pub(in super::super) client: Client,
    pub(in super::super) origin: String,
}

impl Served {
    /// Allocates the pinned certificate and address without starting a process.
    fn prepare() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("permesi-fresh-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let tls = Scratch(path);
        let cert = rcgen::generate_simple_self_signed(vec![API_HOST.into()])?;
        let pem = cert.cert.pem();
        fs::write(
            tls.0.join("bundle.pem"),
            format!("{}{pem}", cert.signing_key.serialize_pem()),
        )?;
        let port = loopback_address()?.port();
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only([reqwest::Certificate::from_pem(pem.as_bytes())?])
            .resolve(API_HOST, (Ipv4Addr::LOCALHOST, port).into())
            .timeout(Duration::from_secs(3))
            .build()?;
        Ok(Self {
            process: Mutex::new(None),
            tls,
            port,
            browser_ca: None,
            client,
            origin: format!("https://{API_HOST}:{port}"),
        })
    }

    /// Starts the candidate and waits for real IAM readiness or notices it exited.
    pub(super) async fn start(fixture: &Fixture, launch: &Launch) -> Result<Self> {
        let app = Self::prepare()?;
        app.resume(fixture, launch).await?;
        Ok(app)
    }

    /// Spawns a process on this address with a fresh `AppRole` secret.
    async fn spawn(&self, fixture: &Fixture, launch: &Launch, stderr: Stdio) -> Result<Child> {
        let secret = fixture
            .bao
            .create_secret_id("approle", "permesi")
            .await
            .map_err(|_| anyhow::anyhow!("Cannot issue owned AppRole secret"))?;
        let bundle = self.tls.0.join("bundle.pem");
        let arguments = launch.arguments(
            fixture,
            self.port,
            &self.origin,
            bundle.to_str().context("Invalid TLS scratch path")?,
        );
        Command::new(BINARY)
            .env_clear()
            .envs(test_support::coverage_environment())
            .env("PERMESI_OPENBAO_SECRET_ID", secret)
            .args(arguments)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .context("Cannot start candidate")
    }

    /// Starts the same binary again on the same address and waits for IAM readiness.
    pub(in super::super) async fn resume(&self, fixture: &Fixture, launch: &Launch) -> Result<()> {
        let child = self.spawn(fixture, launch, Stdio::null()).await?;
        ensure!(
            self.process.lock().await.replace(child).is_none(),
            "A candidate process was already running"
        );
        timeout(Duration::from_secs(60), async {
            let mut ticks = interval(Duration::from_millis(250));
            loop {
                ticks.tick().await;
                let exited = match self.process.lock().await.as_mut() {
                    Some(child) => child.try_wait()?.is_some(),
                    None => true,
                };
                ensure!(!exited, "Candidate exited during startup");
                if self.healthy().await.is_ok() {
                    return Ok(());
                }
            }
        })
        .await
        .context("Candidate did not reach healthy IAM")?
    }

    /// The native witness holds no browser fixture CA, which only the Chromium mode installs.
    pub(in super::super) fn browser_ca(&self) -> Option<&std::path::Path> {
        self.browser_ca.as_deref()
    }

    /// Checks real IAM health and readiness, never reachability of an SMTP listener.
    pub(in super::super) async fn healthy(&self) -> Result<()> {
        let health = self
            .client
            .get(format!("{}/health", self.origin))
            .send()
            .await?;
        ensure!(health.status() == StatusCode::OK, "IAM health was not 200");
        let body: Value = health
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("Invalid IAM health"))?;
        ensure!(
            body.get("status").and_then(Value::as_str) == Some("ok"),
            "IAM health degraded"
        );
        let ready = self
            .client
            .get(format!("{}/ready", self.origin))
            .send()
            .await?;
        ensure!(
            ready.status() == StatusCode::OK,
            "IAM readiness was not 200"
        );
        Ok(())
    }

    /// Kills and reaps the running process; the public address must then refuse connections.
    pub(in super::super) async fn halt(&self) -> Result<()> {
        let mut child = self
            .process
            .lock()
            .await
            .take()
            .context("No candidate process to stop")?;
        ensure!(
            child.try_wait()?.is_none(),
            "Candidate exited before it was stopped"
        );
        child.kill().await.context("Cannot stop owned candidate")?;
        ensure!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
                .await
                .is_err(),
            "The public address still accepted a connection after the stop"
        );
        Ok(())
    }
}

/// The exit of a candidate that never served, with its private stderr.
pub(in super::super) struct Refusal {
    status: ExitStatus,
    stderr: String,
}

impl Refusal {
    /// Requires a failed exit whose private diagnostic names the intended cause.
    pub(in super::super) fn because(&self, cause: &str) -> Result<()> {
        ensure!(!self.status.success(), "Candidate exited successfully");
        ensure!(
            self.stderr.contains(cause),
            "Candidate refused for a different reason than the tested input"
        );
        Ok(())
    }
}

/// Runs a launch to exit; any accepted connection on its port before exit fails the case.
pub(super) async fn refuse(fixture: &Fixture, launch: &Launch) -> Result<Refusal> {
    let app = Served::prepare()?;
    let mut child = app.spawn(fixture, launch, Stdio::piped()).await?;
    let mut pipe = child.stderr.take().context("Missing stderr pipe")?;
    let reader: JoinHandle<String> = tokio::spawn(async move {
        let mut text = Vec::new();
        let _ = (&mut pipe).take(65_536).read_to_end(&mut text).await;
        String::from_utf8_lossy(&text).into_owned()
    });
    let status = timeout(Duration::from_secs(90), async {
        let mut ticks = interval(Duration::from_millis(25));
        loop {
            tokio::select! {
                status = child.wait() => return Ok(status?),
                _ = ticks.tick() => ensure!(
                    TcpStream::connect((Ipv4Addr::LOCALHOST, app.port)).await.is_err(),
                    "A listener accepted a connection before the candidate refused"
                ),
            }
        }
    })
    .await
    .context("Candidate neither served nor exited")??;
    ensure!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, app.port))
            .await
            .is_err(),
        "A listener remained after the candidate exited"
    );
    Ok(Refusal {
        status,
        stderr: reader.await?,
    })
}

/// Picks an ephemeral loopback address and returns it unbound for a peer or child to own.
pub(in super::super) fn loopback_address() -> Result<SocketAddr> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?)
}
