//! Owns the opt-in Chromium process and its secret-free control receipts.
//!
//! Flow Overview: launch an isolated controller with the public fixture CA,
//! exchange bounded request/response frames in memory, and reap the entire
//! private PID namespace before a browser run can count as successful.

use super::fixture::Served;
use anyhow::{Context, Result, ensure};
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::DirBuilderExt as _,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::{Duration, timeout},
};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Native,
    Chromium,
}

impl Mode {
    /// No subprocess or browser prerequisite is consulted for the default mode.
    pub(super) fn from_env() -> Result<Self> {
        match std::env::var("PERMESI_EMAIL_RELIABILITY_CLIENT") {
            Err(std::env::VarError::NotPresent) => Ok(Self::Native),
            Ok(value) if value == "chromium" => Ok(Self::Chromium),
            _ => anyhow::bail!("Invalid email reliability client mode"),
        }
    }
}

pub(super) struct Browser {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    scratch: Scratch,
}

#[derive(Deserialize)]
pub(super) struct Post {
    status: u16,
    pub(super) registration: Option<String>,
}

impl Post {
    /// Checks the browser response without printing its body or any private input.
    pub(super) fn status(&self) -> Result<StatusCode> {
        Ok(StatusCode::from_u16(self.status)?)
    }
}

impl Browser {
    /// A private PID namespace makes cancellation kill all browser descendants.
    pub(super) async fn start(app: &Served) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("pc-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let scratch = Scratch(path);
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/email_reliability/chromium.mjs");
        let ca = app.browser_ca().context("Missing Chromium fixture CA")?;
        let mut child = Command::new("unshare")
            .args(["-Urp", "--fork", "--kill-child", "--", "node"])
            .arg(script)
            .arg(&scratch.0)
            .arg(&app.origin)
            .arg(ca)
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").context("Missing browser tool PATH")?,
            )
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("Cannot launch private Chromium controller")?;
        let input = child
            .stdin
            .take()
            .context("Missing private browser input")?;
        let output = BufReader::new(
            child
                .stdout
                .take()
                .context("Missing private browser output")?,
        );
        let mut browser = Self {
            child,
            input,
            output,
            scratch,
        };
        if let Err(error) = browser.ready().await {
            Self::abort(&mut browser.child).await?;
            return Err(error);
        }
        Ok(browser)
    }

    /// Waits for verified TLS and the acknowledged egress control, before any signup.
    async fn ready(&mut self) -> Result<()> {
        let ready = timeout(Duration::from_secs(30), read_reply(&mut self.output))
            .await
            .context("Private browser setup timed out")??;
        ensure!(
            ready == json!({"ready":true}),
            "Private browser setup failed"
        );
        Ok(())
    }

    /// Shares the Rust-prepared HTTP body and admission proof only with the pinned page.
    pub(super) async fn post(
        &mut self,
        action: (&str, &str),
        proof: &str,
        payload: &Value,
    ) -> Result<Post> {
        let (stage, actor) = action;
        timeout(Duration::from_secs(5), async {
            send(
                &mut self.input,
                &json!({
                    "op":"post", "stage":stage, "actor":actor, "proof":proof, "payload":payload,
                }),
            )
            .await?;
            serde_json::from_value(read_reply(&mut self.output).await?)
                .map_err(|_| anyhow::anyhow!("Browser POST did not produce the required receipt"))
        })
        .await
        .context("Private browser action timed out")?
    }

    /// Completes and reaps the browser; incomplete scenarios get cancellation, not success.
    pub(super) async fn stop(self, complete: bool) -> Result<()> {
        let Self {
            mut child,
            mut input,
            mut output,
            scratch,
        } = self;
        if !complete {
            return Self::abort(&mut child).await;
        }
        let result = timeout(Duration::from_secs(10), async {
            send(&mut input, &json!({"op":"finish"})).await?;
            // Dropping ChildStdin delivers EOF; its Unix AsyncWrite shutdown is a no-op.
            drop(input);
            let reply = read_reply(&mut output).await?;
            ensure!(
                reply == json!({"complete":true}),
                "Browser qualification incomplete"
            );
            ensure!(
                child.wait().await?.success(),
                "Private browser exited unsuccessfully"
            );
            fs::remove_dir_all(&scratch.0).context("Could not remove private browser scratch")
        })
        .await
        .context("Private browser teardown timed out");
        if !matches!(&result, Ok(Ok(()))) {
            Self::abort(&mut child).await?;
        }
        result?
    }

    /// Reaps the namespace owner even on a failed setup, action or close.
    async fn abort(child: &mut Child) -> Result<()> {
        timeout(Duration::from_secs(5), child.kill())
            .await
            .context("Private browser cancellation timed out")??;
        Ok(())
    }
}

/// IPC errors have static diagnostics; child output is never attached to errors.
async fn read_reply(output: &mut BufReader<ChildStdout>) -> Result<Value> {
    let mut bytes = Vec::new();
    output.take(16_385).read_until(b'\n', &mut bytes).await?;
    ensure!(
        bytes.len() <= 16_384 && bytes.ends_with(b"\n"),
        "Invalid browser response frame"
    );
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("Invalid private browser response"))
}

/// Delimits one private frame without exposing it in diagnostics.
async fn send(input: &mut ChildStdin, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    ensure!(bytes.len() < 16_384, "Oversized private browser request");
    bytes.push(b'\n');
    input.write_all(&bytes).await?;
    Ok(())
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        match fs::remove_dir_all(&self.0) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => tracing::warn!("Cannot remove private browser scratch directory"),
        }
    }
}
