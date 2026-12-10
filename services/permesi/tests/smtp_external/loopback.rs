//! Exercise the actual ignored process against one owned TLS listener. The child gets
//! no inherited environment and reads synthetic credentials through a private pipe.

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// Discard command text even on mismatch: an AUTH command can contain a password.
async fn command(peer: &mut BufReader<TlsStream<TcpStream>>, expected: &str) -> Result<()> {
    let mut line = String::new();
    peer.read_line(&mut line).await?;
    ensure!(line == expected, "unexpected SMTP command");
    Ok(())
}

/// Check auth, both envelope paths, the single DATA body and the final reply.
async fn exchange(listener: &TcpListener, acceptor: TlsAcceptor, accepted: bool) -> Result<()> {
    let (socket, _) = listener.accept().await?;
    let mut peer = BufReader::new(acceptor.accept(socket).await?);
    peer.write_all(b"220 localhost\r\n").await?;
    let mut hello = String::new();
    peer.read_line(&mut hello).await?;
    ensure!(hello.starts_with("EHLO "), "missing encrypted EHLO");
    peer.write_all(b"250-localhost\r\n250 AUTH PLAIN\r\n")
        .await?;
    let auth = STANDARD.encode(b"\0fixture-user\0private-smoke-canary");
    command(&mut peer, &format!("AUTH PLAIN {auth}\r\n")).await?;
    peer.write_all(b"235 authenticated\r\n").await?;
    command(&mut peer, "MAIL FROM:<sender@example.test>\r\n").await?;
    peer.write_all(b"250 sender\r\n").await?;
    command(&mut peer, "RCPT TO:<Solo+probe@example.test>\r\n").await?;
    peer.write_all(b"250 recipient\r\n").await?;
    command(&mut peer, "DATA\r\n").await?;
    peer.write_all(b"354 message\r\n").await?;
    let mut data = String::new();
    loop {
        let mut line = String::new();
        ensure!(peer.read_line(&mut line).await? > 0, "incomplete DATA");
        if line == ".\r\n" {
            break;
        }
        data.push_str(&line);
    }
    let (headers, body) = data.split_once("\r\n\r\n").context("missing DATA body")?;
    ensure!(
        headers.lines().any(|l| l == "To: Solo+probe@example.test")
            && body.trim_end() == "Synthetic transport check. No account action is required.",
        "unexpected synthetic message"
    );
    let reply = if accepted {
        b"250 accepted\r\n".as_slice()
    } else {
        b"550 private-relay-canary\r\n"
    };
    peer.write_all(reply).await?;
    peer.flush().await?;
    Ok(())
}

/// Use a fresh command invocation to cover the ignored test, not an alternative send path.
#[tokio::test]
#[ignore = "run the controlled TLS/auth proof explicitly; normal CI never invokes the operator test"]
async fn guarded_tls_submission_reports_only_relay_outcome() -> Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
    )?;
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    for accepted in [true, false] {
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--ignored", "--exact", "operator_smtp_smoke"])
            .env_clear()
            .envs(test_support::coverage_environment())
            .env("PERMESI_SMTP_EXTERNAL_TEST", "1")
            .env(
                "PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT",
                "Solo+probe@example.test",
            )
            .env("PERMESI_SMTP_EXTERNAL_FROM", "sender@example.test")
            .env("PERMESI_SMTP_EXTERNAL_HOST", "127.0.0.1")
            .env(
                "PERMESI_SMTP_EXTERNAL_PORT",
                listener.local_addr()?.port().to_string(),
            )
            .env("PERMESI_SMTP_EXTERNAL_TLS", "implicit")
            .env("PERMESI_SMTP_EXTERNAL_CA_PEM", cert.cert.pem())
            .env("PERMESI_SMTP_EXTERNAL_CREDENTIALS_FILE", "/dev/stdin")
            .env("RUST_LOG", "trace")
            .env("RUST_BACKTRACE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        child
            .stdin
            .take()
            .context("missing private pipe")?
            .write_all(br#"{"username":"fixture-user","password":"private-smoke-canary"}"#)
            .await?;
        let (output, ()) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::try_join!(
                async { Ok(child.wait_with_output().await?) },
                exchange(&listener, acceptor.clone(), accepted)
            )
        })
        .await??;
        let diagnostic = [output.stdout, output.stderr].concat();
        let diagnostic = std::str::from_utf8(&diagnostic)?;
        ensure!(
            output.status.success() == accepted,
            "incorrect relay result"
        );
        ensure!(
            if accepted {
                diagnostic.contains("1 passed; 0 failed")
            } else {
                diagnostic.contains("0 passed; 1 failed")
                    && diagnostic.contains("smtp_permanent_rejection")
            },
            "ignored test did not report one relay outcome"
        );
        for sensitive in [
            "example.test",
            "127.0.0.1",
            "fixture-user",
            "private-smoke-canary",
            &STANDARD.encode(b"\0fixture-user\0private-smoke-canary"),
            "private-relay-canary",
            "AUTH PLAIN",
            "Synthetic transport check",
            "backtrace:",
        ] {
            ensure!(!diagnostic.contains(sensitive), "sensitive smoke output");
        }
    }
    Ok(())
}
