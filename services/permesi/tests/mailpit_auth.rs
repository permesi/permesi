//! Real, browser-free auth mail gate. The owned stack is shared with the scenario runner.

use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::{ErrorKind, Read as _},
    os::unix::fs::DirBuilderExt as _,
    path::PathBuf,
    process::Command,
};
use uuid::Uuid;

#[path = "../../../tools/oauth_scenario/src/podman/teardown/receipt.rs"]
mod receipt;

/// Requires an actual executed signup case, including fixture cleanup, not a successful skip.
#[test]
fn mailpit_signup() -> Result<()> {
    run(
        "--mailpit-signup",
        "mailpit_signup: selected=1 passed=1 wrong_browser=409 original_browser=204 replay=400 cleanup=true",
    )
}

/// Requires an actual executed resend against two replicas and private SMTP.
#[test]
fn mailpit_resend() -> Result<()> {
    run(
        "--mailpit-resend",
        "mailpit_resend: selected=1 passed=1 replicas=2 race_enqueues=1 capture=2 wrong_browser=409 original_browser=204 replay=400 erased=1 capacity_503=4 login=ok cleanup=true",
    )
}

/// Requires captured reset mail, revoked authority and a new login stopped at MFA.
#[test]
fn mailpit_reset() -> Result<()> {
    run(
        "--mailpit-reset",
        "mailpit_reset: selected=1 passed=1 replicas=1 reset_mail=1 finish=204 unusable=400 replay=400 former_sessions=2 old_password=rejected new_password=mfa_challenge cleanup=true",
    )
}

/// A private ownership journal for one case, removed when the case ends.
///
/// Every case owns a fresh directory, so the three cases may run in parallel under one
/// `cargo test` without sharing ownership records and no CI step has anything to clean up.
struct Journal(PathBuf);

impl Journal {
    fn create() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("pm-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .context("Cannot create the private fixture journal.")?;
        Ok(Self(path))
    }

    /// Reads and reserializes only bounded, allowlisted metadata before journal deletion.
    fn teardown(&self) -> Result<String> {
        let mut bytes = Vec::new();
        fs::File::open(self.0.join(receipt::FILE))?
            .take(receipt::MAX_BYTES + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            u64::try_from(bytes.len())? <= receipt::MAX_BYTES,
            "Oversized teardown receipt."
        );
        let record: receipt::Receipt = serde_json::from_slice(&bytes)?;
        ensure!(record.valid(), "Invalid teardown receipt.");
        Ok(serde_json::to_string(&record)?)
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        match fs::remove_dir_all(&self.0) {
            Ok(()) => (),
            Err(error) if error.kind() == ErrorKind::NotFound => (),
            Err(_) => eprintln!("Cannot remove the private fixture journal."),
        }
    }
}

/// Runs a single owned case and accepts only its exact secret-free completion marker.
fn run(flag: &str, success: &str) -> Result<()> {
    let mut journal = None;
    let output = (|| {
        let runner = PathBuf::from(
            std::env::var_os("PERMESI_MAILPIT_SCENARIO_BIN")
                .context("Build the owned fixture with `just test-email-mailpit all`.")?,
        );
        let genesis = runner.with_file_name("genesis");
        let journal = journal.insert(Journal::create()?);
        Command::new(runner)
            .arg(flag)
            .arg("--permesi-bin")
            .arg(env!("CARGO_BIN_EXE_permesi"))
            .arg("--genesis-bin")
            .arg(genesis)
            .arg("--report-dir")
            .arg(&journal.0)
            .arg("--timeout-seconds")
            .arg("180")
            .output()
            .context("Cannot start the required Mailpit fixture runner.")
    })();
    match journal.as_ref().map(Journal::teardown) {
        Some(Ok(json)) => println!("mailpit_teardown case={flag} {json}"),
        Some(Err(_)) | None => println!("mailpit_teardown case={flag} evidence=incomplete"),
    }
    let output = output?;
    let stdout = String::from_utf8(output.stdout).context("Invalid fixture result encoding.")?;
    ensure!(
        output.status.success(),
        "Mailpit fixture failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    ensure!(
        stdout.lines().filter(|line| *line == success).count() == 1,
        "Mailpit fixture did not execute exactly one successful case."
    );
    println!("{success}");
    Ok(())
}
