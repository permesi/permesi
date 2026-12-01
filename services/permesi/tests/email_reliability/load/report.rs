//! Raw-free statistics, named gates and the optional provenance file of the load witness.
//!
//! The report holds counts, millisecond aggregates, fixed stage labels and digests.
//! It never receives an address, token, Message-ID, payload, SQL text or bind value.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    env,
    fmt::{self, Write as _},
    fs,
    io::Write as _,
    path::Path,
    time::Duration,
};

pub(super) const REPORT_ENV: &str = "PERMESI_EMAIL_LOAD_REPORT";
const CANDIDATE_ENV: &str = "PERMESI_EMAIL_LOAD_CANDIDATE";

/// Nearest-rank percentiles of one sample series, in milliseconds.
#[derive(Clone, Copy)]
pub(super) struct Stats {
    pub(super) n: usize,
    pub(super) p50: f64,
    pub(super) p95: f64,
    pub(super) max: f64,
}

impl Stats {
    pub(super) fn of(mut values: Vec<f64>) -> Self {
        values.sort_by(f64::total_cmp);
        Self {
            n: values.len(),
            p50: rank(&values, 50),
            p95: rank(&values, 95),
            max: values.last().copied().unwrap_or_default(),
        }
    }

    pub(super) fn from_durations(values: impl IntoIterator<Item = Duration>) -> Self {
        Self::of(values.into_iter().map(ms).collect())
    }

    pub(super) fn json(&self) -> Value {
        json!({"n": self.n, "p50_ms": round(self.p50), "p95_ms": round(self.p95), "max_ms": round(self.max)})
    }
}

fn rank(sorted: &[f64], percent: usize) -> f64 {
    let index = (sorted.len() * percent).div_ceil(100).saturating_sub(1);
    sorted.get(index).copied().unwrap_or_default()
}

pub(super) fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

pub(super) fn round(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Named pass/fail conditions; every failure is reported by name, never by value.
#[derive(Default)]
pub(super) struct Gates(Vec<(String, bool)>);

impl Gates {
    pub(super) fn check(&mut self, name: impl Into<String>, passed: bool) {
        self.0.push((name.into(), passed));
    }

    pub(super) fn absorb(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    pub(super) fn prefixed(&self, prefix: &str) -> Self {
        Self(
            self.0
                .iter()
                .map(|(name, passed)| (format!("{prefix}_{name}"), *passed))
                .collect(),
        )
    }

    pub(super) fn failed(&self) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(_, passed)| !passed)
            .map(|(name, _)| name.as_str())
            .collect()
    }

    pub(super) fn count(&self) -> usize {
        self.0.len()
    }

    pub(super) fn json(&self) -> Value {
        Value::Object(
            self.0
                .iter()
                .map(|(name, passed)| (name.clone(), Value::Bool(*passed)))
                .collect(),
        )
    }
}

/// Lowercase hexadecimal form of a digest.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// A binary's path and SHA-256, so the runner can re-hash the very files that produced a report.
pub(super) fn binary(path: &Path) -> Result<Value> {
    let bytes = fs::read(path).context("Cannot read a binary to hash")?;
    Ok(json!({"path": path.display().to_string(), "sha256": hex(&Sha256::digest(bytes))}))
}

/// A fixed pipeline stage label attached to failures; reports carry it instead of error text.
#[derive(Debug)]
pub(super) struct Stage(pub(super) &'static str);

impl fmt::Display for Stage {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.0)
    }
}

/// Whether the runner asked for a report; only then must the candidate be named.
pub(super) fn requested() -> bool {
    env::var_os(REPORT_ENV).is_some()
}

/// The canonical candidate identity: an integrated snapshot digest or a clean commit.
/// A report is evidence for exactly that source, so anything else is refused, never relabelled.
pub(super) fn candidate() -> Result<String> {
    let id = env::var(CANDIDATE_ENV).context("No candidate identity was supplied")?;
    let digits = |rest: &str, len: usize| {
        rest.len() == len && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let canonical = id
        .strip_prefix("snapshot-sha256:")
        .is_some_and(|d| digits(d, 64))
        || id.strip_prefix("git:").is_some_and(|d| digits(d, 40));
    if !canonical {
        bail!("The candidate identity is not canonical");
    }
    Ok(id)
}

/// Writes the report where the runner asked, refusing to replace an existing file.
pub(super) fn write(report: &Value) -> Result<()> {
    let Some(path) = env::var_os(REPORT_ENV) else {
        return Ok(());
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .context("Cannot create the load report")?;
    file.write_all(serde_json::to_string_pretty(report)?.as_bytes())
        .context("Cannot write the load report")
}
