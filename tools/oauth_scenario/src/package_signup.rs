//! Real OPAQUE signup and original-link redemption against packaged services.
//!
//! Flow Overview: the fresh-package gate provisions an explicit nonzero Genesis client and starts
//! the packaged Genesis and Permesi containers; this mode then registers one account through
//! the same OPAQUE client the scenario suite uses, keeps the registering browser's binding only
//! in memory, and answers one command per line on standard input. The gate drives the relay
//! outage around those commands (`capture` reads the mail once the relay is restored, then
//! `wrong-browser`, `original` and `replay` redeem the very link that was committed before the
//! restoration), checking database state between them. Output is one JSON object per line and
//! carries only the synthetic recipient, status codes and the SHA-256 of the link capability.
//!
//! Trust boundary: only loopback HTTPS origins are accepted and the named CA is the only
//! trust anchor, so a mistyped endpoint cannot send admission tokens or links elsewhere.

use crate::{
    cli::Options,
    client::{Actor, Admission, Api},
    error::{Failure, Result, Safe as _, check},
    tls::client_trusting,
};
use reqwest::StatusCode;
use secrecy::SecretString;
use serde_json::json;
use std::fmt::Write as _;
use test_support::mailpit::MailpitCapture;
use tokio::io::{AsyncBufReadExt as _, BufReader};
use url::Url;

/// Accepts only an origin (no path, query or credentials) on a loopback host over HTTPS.
pub(crate) fn loopback_origin(value: &str) -> Result<String> {
    let url = Url::parse(value).safe("Package origin is not a URL.")?;
    check(
        url.scheme() == "https"
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1"))
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none(),
        "Package origins must be bare loopback HTTPS origins.",
    )?;
    Ok(url.origin().ascii_serialization())
}

fn emit(record: &serde_json::Value) {
    println!("{record}");
}

/// Registers one account, then serves the gate's commands until `quit` or end of input.
///
/// Every protocol result is asserted here as well as reported, so an unexpected status stops
/// the oracle; the gate additionally checks database state between commands.
pub async fn run(options: &Options) -> Result<()> {
    let package = &options.package;
    let (Some(api), Some(genesis), Some(link), Some(client_id), Some(ca)) = (
        &package.api_origin,
        &package.genesis_origin,
        &package.link_origin,
        package.client_id,
        &package.ca,
    ) else {
        return Err(Failure::harness(
            "The package gate needs every endpoint input.",
        ));
    };
    check(
        !client_id.is_nil(),
        "The package gate requires an explicit nonzero client.",
    )?;
    let api = Api::packaged(
        loopback_origin(api)?,
        client_trusting(ca, options.request_seconds)?,
        Admission {
            genesis_origin: loopback_origin(genesis)?,
            client_id,
            link_origin: loopback_origin(link)?,
        },
    );
    if package.second_instance {
        return crate::second_instance::run(api).await;
    }
    let (actor, binding) = Actor::register(&api).await?;
    emit(&json!({"event": "signed_up", "email": actor.email}));
    let mut binding: Option<SecretString> = Some(binding);
    let mut verification = None;
    let mut completed = false;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines
        .next_line()
        .await
        .safe("Cannot read the gate's command.")?
    {
        let words = line.split_whitespace().collect::<Vec<_>>();
        match words.as_slice() {
            ["capture", port] => {
                let port = port
                    .parse::<u16>()
                    .safe("The capture port is not a port number.")?;
                let mail = MailpitCapture::connect(port)
                    .await
                    .safe("Cannot reach the capture API.")?;
                let binding = binding
                    .take()
                    .ok_or_else(|| Failure::harness("The mail was already captured."))?;
                let captured = actor.capture_verification(&api, &mail, binding).await?;
                let mut digest = String::with_capacity(64);
                for byte in captured.token_hash() {
                    write!(digest, "{byte:02x}").safe("Cannot format the digest.")?;
                }
                emit(&json!({"event": "captured", "token_sha256": digest}));
                verification = Some(captured);
            }
            [command @ ("wrong-browser" | "original" | "replay")] => {
                let command = *command;
                let Some(link) = &verification else {
                    return Err(Failure::harness("No captured link to open."));
                };
                let (name, expected) = match command {
                    "wrong-browser" => ("wrong_browser", StatusCode::CONFLICT),
                    "original" => ("original_browser", StatusCode::NO_CONTENT),
                    _ => ("replay", StatusCode::BAD_REQUEST),
                };
                let response = if command == "wrong-browser" {
                    link.open_elsewhere(&api).await?
                } else {
                    link.open(&api).await?
                };
                let status = response.status();
                emit(&json!({"event": name, "status": status.as_u16()}));
                check(
                    status == expected,
                    "The link did not behave as the contract requires.",
                )?;
                completed = command == "replay";
            }
            ["quit"] => break,
            _ => return Err(Failure::harness("Unknown package gate command.")),
        }
    }
    emit(&json!({"event": "closed", "completed": completed}));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::loopback_origin;

    /// Admission tokens and links are only ever sent to bare loopback HTTPS origins.
    #[test]
    fn package_origins_must_be_bare_loopback_https() {
        for accepted in ["https://localhost:8443", "https://127.0.0.1:9/"] {
            assert!(loopback_origin(accepted).is_ok(), "{accepted}");
        }
        for refused in [
            "http://localhost:8443",
            "https://example.com",
            "https://localhost:8443/path",
            "https://localhost:8443/?q=1",
            "https://user@localhost:8443",
            "https://localhost:8443/#x",
            "localhost:8443",
        ] {
            assert!(loopback_origin(refused).is_err(), "{refused}");
        }
    }
}
