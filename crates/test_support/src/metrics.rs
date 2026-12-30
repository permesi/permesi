//! Reads the metrics of a running service as Prometheus does.

use anyhow::{Context, Result, ensure};
use std::time::Duration;
use tokio::time::{Instant, sleep};

/// Wait until `address` reports each of `samples` with a value above zero, or a wait of zero. A
/// sample is a name with its labels, exactly as rendered.
///
/// # Errors
/// Names what is missing after ten seconds, or a line that is neither a type nor a number.
pub async fn expect(address: &str, samples: &[&str]) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = reqwest::get(address)
            .await?
            .error_for_status()?
            .text()
            .await?;
        let mut found = Vec::new();
        for line in text.lines().filter(|line| !line.starts_with("# TYPE ")) {
            let (sample, value) = line.rsplit_once(' ').context("no value")?;
            let value: f64 = value
                .parse()
                .with_context(|| format!("not a number: {line}"))?;
            if value > 0.0 || sample.ends_with("_wait_seconds") {
                found.push(sample);
            }
        }
        let missing: Vec<_> = samples.iter().filter(|one| !found.contains(one)).collect();
        if missing.is_empty() {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "{missing:?} not found in:\n{text}"
        );
        sleep(Duration::from_millis(250)).await;
    }
}
