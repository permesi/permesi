//! Runs and reaps the served candidate, with trust pinned to its private TLS files.

use super::super::chromium::Mode;
use super::{ADMISSION_ISSUER, Fixture, OIDC_KEY, ServeOptions, SmtpTls};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::{fs::DirBuilderExt as _, process::ExitStatusExt as _},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader},
    process::{Child, ChildStdout, Command},
    task::{AbortHandle, JoinSet},
    time::{Duration, Instant, interval, timeout},
};
use uuid::Uuid;

pub(in super::super) const SEND_SECONDS: u64 = 120;
pub(in super::super) const FRONTEND: &str = "https://permesi.localhost";
const API_HOST: &str = "auth.permesi.localhost";

pub(in super::super) struct Served {
    process: Child,
    _tls: Scratch,
    browser_ca: Option<PathBuf>,
    port: u16,
    metrics_addr: Option<SocketAddr>,
    pool_wait: Option<PoolWaitCapture>,
    pub(in super::super) client: Client,
    pub(in super::super) origin: String,
}

impl Served {
    /// Starts an independent candidate replica against the same owned SQL and OpenBao.
    pub(super) async fn start(
        fixture: &Fixture,
        relay: SocketAddr,
        options: ServeOptions<'_>,
    ) -> Result<Self> {
        ensure!(relay.ip().is_loopback(), "SMTP fixture must be loopback");
        let tls = TlsFiles::new(Mode::from_env()?)?;
        let port = match options.https_port {
            Some(port) => port,
            None => loopback_address()?.port(),
        };
        ensure!(port != 0, "Explicit candidate HTTPS port must be nonzero");
        let origin = format!("https://{API_HOST}:{port}");
        let client = candidate_client(tls.certificate, port)?;
        let secret = fixture
            .bao
            .create_secret_id("approle", "permesi")
            .await
            .map_err(|_| anyhow::anyhow!("Cannot issue owned AppRole secret"))?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_permesi"));
        options.configure(&mut command, relay);
        let metrics = options
            .email_metrics
            .then(|| reserve_metrics(port, relay.port()))
            .transpose()?;
        let metrics_addr = metrics.as_ref().map(TcpListener::local_addr).transpose()?;
        if let Some(addr) = metrics_addr {
            command.args(["--metrics-addr", &addr.to_string()]);
        }
        command
            .env_clear()
            .envs(test_support::coverage_environment())
            .env("PERMESI_OPENBAO_SECRET_ID", secret)
            .args([
                "--port",
                &port.to_string(),
                "--opaque-server-id=auth.permesi.dev",
                "--dsn",
                &format!(
                    "postgres://127.0.0.1:{}/permesi?sslmode=disable",
                    fixture.postgres.host_port()
                ),
                "--openbao-url",
                &fixture.bao.login_url("approle"),
                "--openbao-role-id",
                &fixture.role,
                "--tls-pem-bundle",
                tls.dir
                    .0
                    .join("bundle.pem")
                    .to_str()
                    .context("Invalid TLS scratch path")?,
                "--openbao-kv-mount",
                "secret",
                "--openbao-kv-path",
                "permesi/config",
                "--oidc-issuer",
                &origin,
                "--oidc-signing-key",
                OIDC_KEY,
                "--signup-development-domain",
                "permesi.test",
                "--admission-issuer",
                ADMISSION_ISSUER,
                "--admission-audience",
                "permesi",
                "--frontend-base-url",
                FRONTEND,
            ])
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        PoolWaitCapture::configure(&mut command, options.capture_pool_wait);
        // The candidate must bind its own socket; hold the reservation until spawn.
        drop(metrics);
        let mut process = command.spawn().context("Cannot start candidate")?;
        let pool_wait = process.stdout.take().map(PoolWaitCapture::start);
        let mut app = Self {
            process,
            _tls: tls.dir,
            browser_ca: tls.browser_ca,
            port,
            metrics_addr,
            pool_wait,
            client,
            origin,
        };
        if let Err(error) = app.wait_until_ready().await {
            app.terminate()
                .await
                .context("Cannot clean up failed candidate startup")?;
            return Err(error);
        }
        Ok(app)
    }

    /// Exposes only the disposable public CA; absence selects the native witness.
    pub(in super::super) fn browser_ca(&self) -> Option<&Path> {
        self.browser_ca.as_deref()
    }

    /// Reuses the original HTTPS origin when a replacement candidate is started.
    pub(in super::super) const fn https_port(&self) -> u16 {
        self.port
    }

    /// Waits for real IAM readiness or notices that the candidate exited.
    async fn wait_until_ready(&mut self) -> Result<()> {
        let mut last = "no probe completed";
        let outcome = timeout(Duration::from_secs(30), async {
            let mut ticks = interval(Duration::from_millis(250));
            loop {
                ticks.tick().await;
                if let Some(status) = self.process.try_wait()? {
                    bail!("Candidate exited during startup ({status}); last probe: {last}");
                }
                match self.readiness().await {
                    Ok(()) => return Ok(()),
                    Err(stage) => last = stage,
                }
            }
        })
        .await;
        outcome.with_context(|| format!("Candidate did not reach healthy IAM: {last}"))?
    }

    /// Checks real IAM health and readiness, not reachability of an SMTP listener.
    pub(in super::super) async fn healthy(&self) -> Result<()> {
        self.readiness().await.map_err(anyhow::Error::msg)
    }

    /// Returns numeric waits timestamped by the stdout monitor in `[began, ended)`.
    pub(in super::super) fn pool_wait_samples(
        &self,
        began: Instant,
        ended: Instant,
    ) -> Result<Vec<Duration>> {
        self.pool_wait
            .as_ref()
            .context("Candidate pool-wait capture is not enabled")?
            .samples(began, ended)
    }

    /// Scrapes only this candidate's opted-in loopback endpoint, without credentials or redirects.
    pub(in super::super) async fn email_metrics(&self) -> Result<String> {
        let address = self
            .metrics_addr
            .context("Candidate email metrics are not enabled")?;
        let response = self
            .client
            .get(format!("http://{address}/metrics"))
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("Candidate email metrics request failed"))?;
        ensure!(
            response.status() == StatusCode::OK,
            "Candidate email metrics did not return 200"
        );
        response
            .text()
            .await
            .map_err(|_| anyhow::anyhow!("Cannot read candidate email metrics"))
    }

    /// Reports fixed stages only: never include request errors, response bodies or URLs.
    async fn readiness(&self) -> std::result::Result<(), &'static str> {
        let health = self
            .client
            .get(format!("{}/health", self.origin))
            .send()
            .await
            .map_err(|_| "IAM health request failed")?;
        if health.status() != StatusCode::OK {
            return Err("IAM health was not 200");
        }
        let body: Value = health.json().await.map_err(|_| "Invalid IAM health")?;
        if body.get("status").and_then(Value::as_str) != Some("ok") {
            return Err("IAM health degraded");
        }
        let ready = self
            .client
            .get(format!("{}/ready", self.origin))
            .send()
            .await
            .map_err(|_| "IAM readiness request failed")?;
        if ready.status() != StatusCode::OK {
            return Err("IAM readiness was not 200");
        }
        Ok(())
    }

    /// Samples SQL-backed IAM readiness throughout a reliability scenario.
    pub(in super::super) async fn monitor_health(&self) -> Result<()> {
        let mut ticks = interval(Duration::from_secs(1));
        loop {
            ticks.tick().await;
            self.healthy().await?;
        }
    }

    /// Reaps the actual process before tearing down its dependencies.
    pub(in super::super) async fn stop(mut self) -> Result<()> {
        let running = self.process.try_wait()?.is_none();
        self.terminate().await?;
        ensure!(running, "Candidate exited before cleanup");
        Ok(())
    }

    /// Reaps the process before awaiting EOF on its optional stdout pipe.
    async fn terminate(&mut self) -> Result<()> {
        if self.process.try_wait()?.is_none() {
            self.process
                .start_kill()
                .context("Cannot stop owned candidate")?;
        }
        self.wait_and_drain().await?;
        Ok(())
    }

    /// Bounds child reaping and pipe drain; dropping the capture cancels the reader on error.
    async fn wait_and_drain(&mut self) -> Result<std::process::ExitStatus> {
        let status = timeout(Duration::from_secs(5), self.process.wait())
            .await
            .context("Candidate exit exceeded its budget")??;
        if let Some(capture) = self.pool_wait.take() {
            capture.drain().await?;
        }
        Ok(status)
    }

    /// Proves this child was running and then reaped after an uncatchable process failure.
    pub(in super::super) async fn crash(mut self) -> Result<()> {
        ensure!(
            self.process.try_wait()?.is_none(),
            "Candidate already exited before crash"
        );
        self.process.start_kill()?;
        let status = self.wait_and_drain().await?;
        ensure!(
            status.signal() == Some(9),
            "Owned candidate was not killed by SIGKILL"
        );
        Ok(())
    }
}

/// Pins the candidate's private CA and disables proxy and redirect routing.
fn candidate_client(certificate: reqwest::Certificate, port: u16) -> Result<Client> {
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_certs_only([certificate])
        .resolve(API_HOST, (Ipv4Addr::LOCALHOST, port).into())
        .timeout(Duration::from_secs(3))
        .build()?)
}

const MAX_POOL_WAIT_LINE: u64 = 512;
const MAX_POOL_WAIT_SAMPLES: usize = 4096;

#[derive(Default)]
struct PoolWaitSamples {
    values: Vec<(Instant, Duration)>,
    overflow: bool,
}

/// Owns one stdout reader; `JoinSet` aborts it if the fixture is dropped or setup is cancelled.
struct PoolWaitCapture {
    samples: Arc<Mutex<PoolWaitSamples>>,
    reader: JoinSet<Result<()>>,
    reader_state: AbortHandle,
}

impl PoolWaitCapture {
    /// Keep regular test stdout discarded; the opted-in child has just the health trace filter.
    fn configure(command: &mut Command, enabled: bool) {
        if enabled {
            command
                .env("RUST_LOG", "service_utils::health=debug")
                .env("NO_COLOR", "1")
                .stdout(Stdio::piped());
        } else {
            command.stdout(Stdio::null());
        }
    }

    /// Drains the owned pipe concurrently without retaining any trace lines.
    fn start(stdout: ChildStdout) -> Self {
        let samples = Arc::new(Mutex::new(PoolWaitSamples::default()));
        let mut reader = JoinSet::new();
        let reader_state = reader.spawn(Self::read(stdout, Arc::clone(&samples)));
        Self {
            samples,
            reader,
            reader_state,
        }
    }

    /// Oversized lines are drained through newline so their suffix cannot impersonate an event.
    async fn read(stdout: ChildStdout, samples: Arc<Mutex<PoolWaitSamples>>) -> Result<()> {
        let mut pipe = BufReader::new(stdout);
        let mut line = Vec::new();
        let mut oversized = false;
        loop {
            line.clear();
            let size = (&mut pipe)
                .take(MAX_POOL_WAIT_LINE)
                .read_until(b'\n', &mut line)
                .await?;
            if size == 0 {
                return Ok(());
            }
            if !line.ends_with(b"\n") {
                oversized = true;
                continue;
            }
            if std::mem::take(&mut oversized) {
                continue;
            }
            if let Some(wait) = parse_pool_wait(&line) {
                let mut slots = samples
                    .lock()
                    .map_err(|_| anyhow::anyhow!("Pool-wait capture lock failed"))?;
                if slots.values.len() == MAX_POOL_WAIT_SAMPLES {
                    slots.overflow = true;
                } else {
                    slots.values.push((Instant::now(), wait));
                }
            }
        }
    }

    /// Refuses partial evidence on overflow or unexpected loss of the reader.
    fn samples(&self, began: Instant, ended: Instant) -> Result<Vec<Duration>> {
        ensure!(
            began < ended,
            "Pool-wait window must have positive duration"
        );
        ensure!(
            !self.reader_state.is_finished(),
            "Candidate pool-wait reader ended before samples were collected"
        );
        let slots = self
            .samples
            .lock()
            .map_err(|_| anyhow::anyhow!("Pool-wait capture lock failed"))?;
        ensure!(
            !slots.overflow,
            "Candidate pool-wait capture exceeded sample bound"
        );
        Ok(slots
            .values
            .iter()
            .filter(|(at, _)| began <= *at && *at < ended)
            .map(|(_, wait)| *wait)
            .collect())
    }

    /// Awaits EOF after child reap; cancellation aborts the owned reader through `JoinSet`.
    async fn drain(mut self) -> Result<()> {
        timeout(Duration::from_secs(3), self.reader.join_next())
            .await
            .context("Candidate pool-wait pipe did not drain")?
            .context("Candidate pool-wait reader was missing")?
            .context("Candidate pool-wait reader did not complete")?
    }
}

/// Matches only the fixed no-color pretty DEBUG header and a single unsigned millisecond field.
fn parse_pool_wait(line: &[u8]) -> Option<Duration> {
    let (timestamp, event) = std::str::from_utf8(line)
        .ok()?
        .trim_start()
        .split_once(' ')?;
    if !timestamp.contains('T') || !timestamp.ends_with('Z') {
        return None;
    }
    let value = event
        .trim_start()
        .strip_prefix("DEBUG  health database acquire, pool_wait_ms: ")?
        .strip_suffix('\n')?;
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().map(Duration::from_millis)
}

impl ServeOptions<'_> {
    /// Configures email delivery and explicit candidate profile overrides.
    fn configure(self, command: &mut Command, relay: SocketAddr) {
        command.args([
            "--smtp-host",
            &relay.ip().to_string(),
            "--smtp-port",
            &relay.port().to_string(),
            "--smtp-from",
            "fixture@permesi.test",
            "--smtp-timeout-seconds",
            &self.send_seconds.to_string(),
            "--email-lease-seconds",
            &self.lease_seconds.to_string(),
            "--email-outbox-poll-seconds",
            "1",
            "--email-token-ttl-seconds",
            &self.verification_ttl_seconds.to_string(),
        ]);
        // At the minimum TTL, the candidate's 60s default cooldown would equal the TTL.
        if self.verification_ttl_seconds == 60 {
            command.args(["--email-resend-cooldown-seconds", "1"]);
        }
        match self.smtp_tls {
            SmtpTls::LoopbackPlaintext => {
                command.args(["--smtp-tls", "none", "--smtp-allow-local-plaintext", "true"]);
            }
            SmtpTls::StartTls { ca_pem } => {
                command
                    .args(["--smtp-tls", "starttls", "--smtp-ca-pem-file"])
                    .arg(ca_pem);
            }
        }
        if let Some(seconds) = self.backoff_seconds {
            let seconds = seconds.to_string();
            command.args([
                "--email-outbox-backoff-base-seconds",
                &seconds,
                "--email-outbox-backoff-max-seconds",
                &seconds,
            ]);
        }
        if self.reset_enabled {
            command.arg("--password-reset-enabled");
        }
        if let Some(attempts) = self.rate_limit_attempts {
            let attempts = attempts.to_string();
            command.args([
                "--auth-rate-limit-ip-attempts",
                &attempts,
                "--auth-rate-limit-account-attempts",
                &attempts,
            ]);
        }
        if let Some(requests) = self.public_requests {
            let requests = requests.to_string();
            command.args([
                "--public-requests-per-second",
                &requests,
                "--public-burst",
                &requests,
            ]);
        }
        if let Some(max) = self.max_connections {
            command.args([
                "--db-min-connections",
                "1",
                "--db-max-connections",
                &max.to_string(),
            ]);
        }
        if let Some(capacity) = self.capacity {
            command.args([
                "--email-outbox-pending-cap",
                &capacity.pending.to_string(),
                "--email-outbox-retained-cap",
                &capacity.retained.to_string(),
            ]);
        }
    }
}

/// Reserves an ephemeral loopback port distinct from this candidate's HTTPS and relay ports.
fn reserve_metrics(https_port: u16, relay_port: u16) -> Result<TcpListener> {
    for _ in 0..8 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        if ![https_port, relay_port].contains(&listener.local_addr()?.port()) {
            return Ok(listener);
        }
    }
    bail!("Cannot reserve a distinct candidate metrics port");
}

/// Picks an ephemeral HTTPS address for the child to bind.
fn loopback_address() -> Result<SocketAddr> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?)
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            tracing::warn!("Cannot remove owned TLS scratch directory");
        }
    }
}

struct TlsFiles {
    dir: Scratch,
    certificate: reqwest::Certificate,
    browser_ca: Option<PathBuf>,
}

impl TlsFiles {
    /// Pins trust to one disposable certificate while preserving hostname verification.
    fn new(mode: Mode) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("permesi-email-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir = Scratch(path);
        let (key, leaf, authority) = match mode {
            Mode::Native => {
                let tls = rcgen::generate_simple_self_signed(vec![API_HOST.into()])?;
                (tls.signing_key, tls.cert, None)
            }
            Mode::Chromium => {
                let mut params = rcgen::CertificateParams::default();
                params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
                params
                    .distinguished_name
                    .push(rcgen::DnType::CommonName, "Permesi reliability CA");
                let signing_key = rcgen::KeyPair::generate()?;
                let ca = params.self_signed(&signing_key)?;
                let issuer = rcgen::Issuer::new(params, signing_key);
                let key = rcgen::KeyPair::generate()?;
                let leaf = rcgen::CertificateParams::new(vec![API_HOST.into()])?
                    .signed_by(&key, &issuer)?;
                (key, leaf, Some(ca))
            }
        };
        let leaf = leaf.pem();
        let (trust, browser_ca) = if let Some(ca) = authority {
            let path = dir.0.join("ca.pem");
            let trust = ca.pem();
            fs::write(&path, &trust)?;
            (trust, Some(path))
        } else {
            (leaf.clone(), None)
        };
        fs::write(
            dir.0.join("bundle.pem"),
            format!("{}{leaf}", key.serialize_pem()),
        )?;
        Ok(Self {
            dir,
            certificate: reqwest::Certificate::from_pem(trust.as_bytes())?,
            browser_ca,
        })
    }
}
