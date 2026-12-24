//! Fixture tests: the pinned contract against the `.justfile`, the loopback-only request shape,
//! the bounded readiness oracle, and live captures from real Mailpit containers.

use super::*;
use anyhow::anyhow;
use std::{collections::BTreeSet, process::Command, time::Instant as StdInstant};
use testcontainers::{Image, bollard::models::HostConfig, core::ImageSelection};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

/// Value of a top-level `name := "value"` assignment in the repository's `.justfile`.
fn justfile_value(name: &str) -> Result<String> {
    include_str!("../../../../.justfile")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" := \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .map(str::to_string)
        .ok_or_else(|| anyhow!("{name} is not assigned in the .justfile"))
}

/// Reads one SMTP reply (all continuation lines) and checks its status code.
async fn expect_reply<R: AsyncBufReadExt + Unpin>(reader: &mut R, code: &str) -> Result<()> {
    loop {
        let mut line = String::new();
        ensure!(reader.read_line(&mut line).await? > 0, "SMTP closed early");
        ensure!(
            line.starts_with(code),
            "unexpected SMTP reply {line:?}, wanted {code}"
        );
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(());
        }
    }
}

/// Submits one synthetic message to the fixture's loopback SMTP port.
async fn smtp_send(port: u16, recipient: &str, subject: &str) -> Result<()> {
    let (reader, mut writer) = TcpStream::connect(("127.0.0.1", port)).await?.into_split();
    let mut reader = BufReader::new(reader);
    expect_reply(&mut reader, "220").await?;
    let steps = [
        ("EHLO fixture.test".to_string(), "250"),
        ("MAIL FROM:<sender@permesi.test>".to_string(), "250"),
        (format!("RCPT TO:<{recipient}>"), "250"),
        ("DATA".to_string(), "354"),
        (
            format!(
                "From: <sender@permesi.test>\r\nTo: <{recipient}>\r\nSubject: {subject}\r\nMessage-ID: <{}@permesi.test>\r\n\r\nsynthetic body\r\n.",
                Uuid::new_v4().simple()
            ),
            "250",
        ),
        ("QUIT".to_string(), "221"),
    ];
    for (command, code) in steps {
        writer
            .write_all(format!("{command}\r\n").as_bytes())
            .await?;
        expect_reply(&mut reader, code).await?;
    }
    Ok(())
}

#[test]
fn mailpit_contract_matches_justfile() -> Result<()> {
    assert_eq!(justfile_value("mailpit_image")?, format!("{IMAGE}:{TAG}"));
    let expected: BTreeSet<String> = OPTIONS
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    let declared: BTreeSet<String> = justfile_value("mailpit_env")?
        .split_whitespace()
        .map(str::to_string)
        .collect();
    assert_eq!(declared, expected);
    Ok(())
}

#[test]
fn mailpit_request_is_loopback_only_without_mounts_or_relay_options() -> Result<()> {
    let request = fixture_request("permesi-test-mailpit-shape");
    let mut config = HostConfig::default();
    request
        .host_config_modifier()
        .ok_or_else(|| anyhow!("missing port modifier"))?(&mut config);
    assert_eq!(config.publish_all_ports, Some(false));
    assert!(config.binds.is_none() && config.mounts.is_none());
    let bindings = config
        .port_bindings
        .ok_or_else(|| anyhow!("missing bindings"))?;
    assert_eq!(bindings.len(), 2);
    for port in [SMTP_PORT, API_PORT] {
        let hosts = bindings
            .get(&format!("{port}/tcp"))
            .and_then(Option::as_ref)
            .ok_or_else(|| anyhow!("missing {port}/tcp binding"))?;
        assert_eq!(hosts.len(), 1);
        assert!(
            hosts
                .iter()
                .all(|host| host.host_ip.as_deref() == Some("127.0.0.1"))
        );
    }
    let env: BTreeSet<(String, String)> = request
        .env_vars()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    assert_eq!(
        env,
        OPTIONS
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    );
    assert_eq!(request.image().name(), IMAGE);
    assert_eq!(
        request.image().image_selection(),
        ImageSelection::Tag(TAG.to_owned())
    );
    Ok(())
}

#[test]
fn mailpit_selectors_reject_unsafe_input() -> Result<()> {
    for id in ["", "../metrics", "a/b", "a b", "a?x=1"] {
        assert!(checked_id(id).is_err(), "{id:?} must be refused");
    }
    assert_eq!(checked_id("Zk3-9aQ")?, "Zk3-9aQ");
    Ok(())
}

#[tokio::test]
async fn mailpit_wait_until_ready_gives_up_at_the_deadline() -> Result<()> {
    let port = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    let started = StdInstant::now();
    let outcome = wait_until_ready(
        &reqwest::Client::new(),
        &format!("http://127.0.0.1:{port}"),
        Duration::from_millis(600),
    )
    .await;
    let Err(err) = outcome else {
        return Err(anyhow!("a closed port must never report ready"));
    };
    assert!(format!("{err:#}").contains("did not report ready"));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "deadline must bound the wait"
    );
    Ok(())
}

#[tokio::test]
async fn mailpit_captures_mail_for_the_exact_recipient_only() -> Result<()> {
    let mailpit = MailpitContainer::start().await?;
    assert_eq!(mailpit.smtp_accepted_total().await?, 0);
    let recipient = synthetic_recipient();
    let lookalike = format!("x{recipient}");
    smtp_send(mailpit.smtp_port(), &recipient, "exact").await?;
    smtp_send(mailpit.smtp_port(), &lookalike, "lookalike").await?;

    let hits = mailpit.messages_to(&recipient).await?;
    let [hit] = hits.as_slice() else {
        return Err(anyhow!(
            "exact match must return one message, got {}",
            hits.len()
        ));
    };
    assert_eq!(hit.subject, "exact");
    assert_eq!(mailpit.messages_to(&lookalike).await?.len(), 1);
    assert!(
        mailpit
            .messages_to(&synthetic_recipient())
            .await?
            .is_empty()
    );

    let detail = mailpit.message(&hit.id).await?;
    assert!(detail.text.contains("synthetic body"));
    assert_eq!(
        detail.from.map(|from| from.address).as_deref(),
        Some("sender@permesi.test")
    );
    assert!(mailpit.raw(&hit.id).await?.contains("Subject: exact"));
    let headers = mailpit.headers(&hit.id).await?;
    assert_eq!(
        headers.get("Subject").map(Vec::as_slice),
        Some(["exact".to_string()].as_slice())
    );
    mailpit.wait_for_smtp_accepted_total(2).await?;
    mailpit.remove().await
}

#[tokio::test]
async fn mailpit_container_is_loopback_only_and_relay_free() -> Result<()> {
    let mailpit = MailpitContainer::start().await?;
    let inspect = Command::new("podman")
        .args(["container", "inspect", mailpit.container_id()])
        .output()?;
    ensure!(inspect.status.success(), "podman inspect failed");
    let inspect: serde_json::Value = serde_json::from_slice(&inspect.stdout)?;
    let container = inspect
        .get(0)
        .ok_or_else(|| anyhow!("empty inspect output"))?;
    let at = |pointer: &str| {
        container
            .pointer(pointer)
            .ok_or_else(|| anyhow!("missing {pointer}"))
    };
    let env: BTreeSet<String> = at("/Config/Env")?
        .as_array()
        .ok_or_else(|| anyhow!("missing container env"))?
        .iter()
        .filter_map(|entry| entry.as_str())
        .filter(|entry| entry.starts_with("MP_"))
        .map(str::to_string)
        .collect();
    assert_eq!(
        env,
        OPTIONS
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect()
    );
    assert_eq!(at("/Mounts")?, &serde_json::json!([]));
    assert_eq!(
        at("/ImageName")?,
        &serde_json::json!(format!("{IMAGE}:{TAG}"))
    );
    let published = at("/HostConfig/PortBindings")?
        .as_object()
        .ok_or_else(|| anyhow!("missing port bindings"))?;
    assert_eq!(published.len(), 2);
    for bindings in published.values() {
        assert_eq!(
            bindings.pointer("/0/HostIp"),
            Some(&serde_json::json!("127.0.0.1"))
        );
    }
    mailpit.remove().await
}
