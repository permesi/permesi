//! Prove startup-cached credentials are used only after verified TLS and encrypted EHLO.
use super::*;
use crate::cli::globals::GlobalArgs;
use base64::Engine as _;
use openbao_client::{OpenBaoTarget, OpenBaoTransport};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

#[tokio::test]
async fn smtp_authenticates_after_verified_tls_and_retries_bad_credentials() -> Result<()> {
    let bao = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/permesi/data/smtp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {"data": {"username": "fixture-user", "password": "fixture-password"}}
        })))
        .expect(2)
        .mount(&bao)
        .await;
    let target = OpenBaoTarget::parse(&bao.uri())?;
    let mut globals = GlobalArgs::new(bao.uri(), OpenBaoTransport::from_target("test", target)?);
    globals.set_token(secrecy::SecretString::from(
        "fixture-workload-token".to_owned(),
    ));
    let (acceptor, cert) = tls_fixture("localhost")?;
    let cert = Certificate::from_der(cert)?;
    let auth_features = b"250-localhost\r\n250 AUTH PLAIN\r\n";
    for mode in ["implicit", "starttls"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let mut delivery = settings_with_options(
            listener.local_addr()?.port(),
            mode,
            &["--smtp-credential-source", "openbao"],
        )?;
        delivery.smtp.ca = Some(cert.clone());
        delivery
            .load_smtp_credentials(&globals, "secret/permesi")
            .await?;
        let mut sender = transport::Sender::new(delivery.smtp)?;
        for allow in [false, true] {
            let mail = fixture_message()?;
            let peer = async {
                let mut peer = if mode == "starttls" {
                    wire::starttls_peer(&listener, &acceptor, auth_features).await?
                } else {
                    let (socket, _) = listener.accept().await?;
                    let mut socket = BufReader::new(acceptor.accept(socket).await?);
                    reply(&mut socket, b"220 localhost ESMTP\r\n").await?;
                    expect_command(&mut socket, "EHLO ").await?;
                    reply(&mut socket, auth_features).await?;
                    socket
                };
                // Lettre uses the initial AUTH response. Never print it or the verdict text.
                let mut command = String::new();
                peer.read_line(&mut command).await?;
                let expected = base64::engine::general_purpose::STANDARD
                    .encode(b"\0fixture-user\0fixture-password");
                anyhow::ensure!(
                    command.strip_prefix("AUTH PLAIN ").map(str::trim_end)
                        == Some(expected.as_str()),
                    "missing expected TLS authentication"
                );
                if allow {
                    reply(&mut peer, b"235 authenticated\r\n").await?;
                    assert!(read_data(&mut peer).await?);
                    reply(&mut peer, b"250 queued\r\n").await?;
                } else {
                    reply(&mut peer, b"535 authentication failed\r\n").await?;
                    observe_close(&mut peer).await?;
                }
                anyhow::Ok(peer)
            };
            let (outcome, peer) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(sender.send(mail), Box::pin(peer))
            })
            .await?;
            let _peer_without_quit_reply = peer?;
            if allow {
                assert_eq!(outcome, Ok(()));
            } else {
                assert_eq!(
                    outcome
                        .err()
                        .context("accepted invalid credentials")?
                        .to_string(),
                    "smtp_authentication_failure"
                );
            }
        }
    }
    Ok(())
}
