//! The only ambient-environment entrypoint is ignored. Ordinary tests use private inputs
//! and a loopback peer, even if the operator's entire smoke environment is already set.

use anyhow::{Result, ensure};
use lettre::transport::smtp::authentication::Credentials;
use permesi::api::external_smtp_smoke;
use std::{cell::Cell, io::ErrorKind, net::TcpListener};

#[path = "smtp_external/loopback.rs"]
mod loopback;

/// Read the operator's dedicated secret mount only when the preflight has succeeded.
fn credentials() -> Option<Credentials> {
    #[derive(serde::Deserialize)]
    struct Record {
        username: String,
        password: String,
    }
    let path = std::env::var_os("PERMESI_SMTP_EXTERNAL_CREDENTIALS_FILE")?;
    let reader = std::fs::File::open(path).ok()?;
    let record: Record = serde_json::from_reader(reader).ok()?;
    [&record.username, &record.password]
        .iter()
        .all(|s| !s.trim().is_empty() && !s.chars().any(char::is_control))
        .then(|| Credentials::new(record.username, record.password))
}

/// Invoked explicitly; no logger or tracing subscriber receives SMTP dialogue.
#[tokio::test]
#[ignore = "operator only: see docs/smtp-external-smoke.md"]
async fn operator_smtp_smoke() -> Result<(), String> {
    external_smtp_smoke(|key| std::env::var(key).ok(), credentials)
        .await
        .map_err(|error| error.to_string())
}

/// A nonblocking loopback listener and lazy secret source independently witness refusals.
#[tokio::test]
async fn invalid_smoke_inputs_leave_credentials_and_socket_untouched() -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port().to_string();
    let inputs = [
        ("PERMESI_SMTP_EXTERNAL_TEST", "1"),
        ("PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT", "solo@example.test"),
        ("PERMESI_SMTP_EXTERNAL_FROM", "sender@example.test"),
        ("PERMESI_SMTP_EXTERNAL_TLS", "implicit"),
        ("PERMESI_SMTP_EXTERNAL_HOST", "127.0.0.1"),
        ("PERMESI_SMTP_EXTERNAL_PORT", port.as_str()),
    ];
    for (index, invalid, expected) in [
        (0, None, "set PERMESI_SMTP_EXTERNAL_TEST=1"),
        (0, Some("true"), "set PERMESI_SMTP_EXTERNAL_TEST=1"),
        (1, None, "set PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT"),
        (
            1,
            Some("one@example.test,two@example.test"),
            "set PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT",
        ),
        (
            1,
            Some("Name <one@example.test>"),
            "set PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT",
        ),
        (
            1,
            Some("one@example.test\r\nBcc:two@example.test"),
            "set PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT",
        ),
        (
            1,
            Some("one@EXAMPLE.TEST"),
            "set PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT",
        ),
        (
            2,
            Some("sender\r\n@example.test"),
            "set PERMESI_SMTP_EXTERNAL_FROM",
        ),
        (3, None, "set PERMESI_SMTP_EXTERNAL_TLS"),
        (3, Some("none"), "set PERMESI_SMTP_EXTERNAL_TLS"),
        (4, Some("127.0.0.1/"), "invalid smoke SMTP endpoint"),
        (5, Some("0"), "invalid smoke SMTP endpoint"),
    ] {
        let secret_read = Cell::new(false);
        let result = external_smtp_smoke(
            |key| {
                inputs
                    .iter()
                    .enumerate()
                    .find(|(_, (name, _))| *name == key)
                    .and_then(
                        |(i, (_, original))| if i == index { invalid } else { Some(*original) },
                    )
                    .map(str::to_owned)
            },
            || {
                secret_read.set(true);
                None
            },
        )
        .await;
        ensure!(
            matches!(result, Err(e) if e.to_string().starts_with(expected)),
            "incorrect refusal category"
        );
        ensure!(
            !secret_read.get(),
            "refused input reached credential source"
        );
        ensure!(
            matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock),
            "refused input reached SMTP listener"
        );
    }
    Ok(())
}
