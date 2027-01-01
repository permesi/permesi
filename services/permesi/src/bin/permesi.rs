use anyhow::{Context, Result};
use permesi::cli;
use rustls::crypto::aws_lc_rs;
use service_utils::logging::{exit_code, wrong_settings};
use std::process::ExitCode;

/// Installs the process-wide TLS provider before starting the Permesi CLI.
#[tokio::main]
async fn main() -> Result<ExitCode> {
    aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("Failed to install rustls crypto provider"))
        .context("TLS crypto provider initialization failed")?;
    let end = match cli::start() {
        Ok(action) => exit_code(Box::pin(action.execute()).await),
        Err(err) => wrong_settings(err),
    };

    // Flush batched spans even when the action failed, so the trace explaining the exit
    // is exported. Shutdown blocks on the exporter, so keep it off the async workers.
    let _ = tokio::task::spawn_blocking(cli::telemetry::shutdown_tracer).await;

    end
}
