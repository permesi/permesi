//! OpenBao KV v2 client for reading Permesi configuration secrets.
//!
//! This module provides helpers for loading application-wide secrets like the
//! OPAQUE server seed and MFA recovery pepper from OpenBao's static KV engine.

use crate::cli::globals::GlobalArgs;
use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose};
use http::Method;
use lettre::transport::smtp::authentication::Credentials;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use tracing::instrument;

const OPAQUE_SEED_FIELD: &str = "opaque_server_seed";
const MFA_PEPPER_FIELD: &str = "mfa_recovery_pepper";
const OPAQUE_SEED_LEN: usize = 32;

/// Application configuration secrets loaded from OpenBao.
pub struct ConfigSecrets {
    /// 32-byte seed for OPAQUE server setup.
    pub opaque_server_seed: [u8; OPAQUE_SEED_LEN],
    /// Server-side pepper for recovery code hashing.
    pub mfa_recovery_pepper: Vec<u8>,
}

#[instrument(skip(globals))]
/// Reads Permesi configuration secrets from OpenBao KV.
///
/// # Errors
/// Returns an error if the OpenBao request fails, or required fields are missing or invalid.
pub async fn read_config_secrets(
    globals: &GlobalArgs,
    kv_mount: &str,
    kv_path: &str,
) -> Result<ConfigSecrets> {
    let token = globals
        .openbao_transport
        .is_tcp()
        .then(|| globals.openbao_token.current());

    let path = format!("/v1/{kv_mount}/data/{kv_path}");

    let response = globals
        .openbao_transport
        .request_json(
            Method::GET,
            &path,
            token.as_ref().map(ExposeSecret::expose_secret),
            None,
        )
        .await?;

    if !response.status.is_success() {
        let status = response.status;
        return Err(anyhow!("bao kv read failed: {status}"));
    }

    let data = response
        .body
        .get("data")
        .and_then(|data| data.get("data"))
        .ok_or_else(|| anyhow!("secret data missing from openbao response"))?;

    // 1. Read OPAQUE seed
    let seed_b64 = data
        .get(OPAQUE_SEED_FIELD)
        .and_then(Value::as_str)
        .context("opaque server seed missing from openbao config")?;

    let decoded_seed = general_purpose::STANDARD
        .decode(seed_b64)
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(seed_b64))
        .context("opaque seed is not valid base64")?;

    if decoded_seed.len() != OPAQUE_SEED_LEN {
        return Err(anyhow!(
            "opaque seed length is {}, expected {}",
            decoded_seed.len(),
            OPAQUE_SEED_LEN
        ));
    }

    let mut opaque_server_seed = [0u8; OPAQUE_SEED_LEN];
    opaque_server_seed.copy_from_slice(&decoded_seed);

    // 2. Read MFA recovery pepper
    let pepper_b64 = data
        .get(MFA_PEPPER_FIELD)
        .and_then(Value::as_str)
        .context("mfa recovery pepper missing from openbao config")?;

    let mfa_recovery_pepper = general_purpose::STANDARD
        .decode(pepper_b64)
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(pepper_b64))
        .context("mfa recovery pepper is not valid base64")?;

    Ok(ConfigSecrets {
        opaque_server_seed,
        mfa_recovery_pepper,
    })
}

/// Read the independent outbox ring from the workload mount; never expose OpenBao response bodies.
pub(crate) async fn read_mail_keys(
    globals: &GlobalArgs,
    mount: &str,
) -> Result<crate::api::email::payload::KeyRing> {
    let token = globals
        .openbao_transport
        .is_tcp()
        .then(|| globals.openbao_token.current());
    let response = globals
        .openbao_transport
        .request_json(
            Method::GET,
            &format!("/v1/{mount}/data/email-outbox"),
            token.as_ref().map(ExposeSecret::expose_secret),
            None,
        )
        .await?;
    anyhow::ensure!(
        response.status.is_success(),
        "outbox key read failed ({})",
        response.status
    );
    crate::api::email::payload::KeyRing::parse(
        response
            .body
            .pointer("/data/data")
            .context("missing outbox key data")?,
    )
}

/// Read only the dedicated SMTP KV v2 record with the workload's existing identity.
/// Discard transport and response details so startup errors cannot expose credentials.
pub(crate) async fn read_smtp_credentials(
    globals: &GlobalArgs,
    mount: &str,
) -> Result<Credentials> {
    let [username, password] =
        read_credentials(globals, mount, "smtp", "SMTP", ["username", "password"]).await?;
    Ok(Credentials::new(username, password))
}

/// Read only the dedicated avatar bucket KV v2 record with the workload's existing identity.
/// Returns the access key ID and the secret access key.
pub(crate) async fn read_avatar_s3_credentials(
    globals: &GlobalArgs,
    mount: &str,
) -> Result<[SecretString; 2]> {
    let pair = read_credentials(
        globals,
        mount,
        "avatar-s3",
        "avatar S3",
        ["access_key_id", "secret_access_key"],
    )
    .await?;
    Ok(pair.map(SecretString::from))
}

/// Read only the dedicated Turnstile KV v2 record with the workload's existing identity.
pub(crate) async fn read_turnstile_secret(
    globals: &GlobalArgs,
    mount: &str,
) -> Result<SecretString> {
    let [secret] =
        read_credentials(globals, mount, "turnstile", "Turnstile", ["secret_key"]).await?;
    Ok(SecretString::from(secret))
}

/// Read nonblank strings from one fixed KV v2 record.
/// Errors name only the `label`: transport and response details could expose credentials.
async fn read_credentials<const N: usize>(
    globals: &GlobalArgs,
    mount: &str,
    record: &str,
    label: &str,
    names: [&str; N],
) -> Result<[String; N]> {
    // The mount may be nested but must not rewrite the URL's fixed `/data/<record>` suffix.
    anyhow::ensure!(
        mount.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        }),
        "invalid OpenBao {label} KV mount"
    );
    let token = globals
        .openbao_transport
        .is_tcp()
        .then(|| globals.openbao_token.current());
    let response = globals
        .openbao_transport
        .request_json(
            Method::GET,
            &format!("/v1/{mount}/data/{record}"),
            token.as_ref().map(ExposeSecret::expose_secret),
            None,
        )
        .await
        .map_err(|_| anyhow!("OpenBao {label} credential read failed"))?;
    anyhow::ensure!(
        response.status.is_success(),
        "OpenBao {label} credential read failed"
    );

    let field = |name| {
        response
            .body
            .pointer("/data/data")
            .and_then(|data| data.get(name))
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty() && !value.chars().any(char::is_control))
            .map(str::to_owned)
            .with_context(|| format!("invalid OpenBao {label} credential record"))
    };
    let values = names.into_iter().map(field).collect::<Result<Vec<_>>>()?;
    values
        .try_into()
        .map_err(|_| anyhow!("invalid OpenBao {label} credential record"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        read_avatar_s3_credentials, read_config_secrets, read_smtp_credentials,
        read_turnstile_secret,
    };
    use crate::cli::globals::GlobalArgs;
    use anyhow::{Result, anyhow};
    use base64::{Engine, engine::general_purpose};
    use lettre::transport::smtp::authentication::Credentials;
    use openbao_client::{OpenBaoTarget, OpenBaoTransport};
    use secrecy::{ExposeSecret, SecretString};
    use serde_json::json;
    use std::net::TcpListener;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn can_bind_localhost() -> bool {
        TcpListener::bind("127.0.0.1:0").is_ok()
    }

    fn create_global_args(url: &str) -> GlobalArgs {
        let target = OpenBaoTarget::parse(url).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        GlobalArgs::new(url.to_string(), transport)
    }

    #[tokio::test]
    async fn read_config_secrets_returns_expected_data() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        let server = MockServer::start().await;
        let seed_bytes = [7u8; 32];
        let seed_b64 = general_purpose::STANDARD.encode(seed_bytes);
        let pepper_bytes = b"my-pepper";
        let pepper_b64 = general_purpose::STANDARD.encode(pepper_bytes);

        Mock::given(method("GET"))
            .and(path("/v1/secret/permesi/data/config"))
            .and(header("X-Vault-Token", "openbao-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "data": {
                        "opaque_server_seed": seed_b64,
                        "mfa_recovery_pepper": pepper_b64
                    }
                }
            })))
            .mount(&server)
            .await;

        let mut globals = create_global_args(&server.uri());
        globals.set_token(SecretString::from("openbao-token".to_string()));

        let secrets = read_config_secrets(&globals, "secret/permesi", "config").await?;
        assert_eq!(secrets.opaque_server_seed, seed_bytes);
        assert_eq!(secrets.mfa_recovery_pepper, pepper_bytes);
        Ok(())
    }

    #[tokio::test]
    async fn read_config_secrets_errors_on_missing_field() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        let server = MockServer::start().await;
        let seed_bytes = [7u8; 32];
        let seed_b64 = general_purpose::STANDARD.encode(seed_bytes);

        Mock::given(method("GET"))
            .and(path("/v1/secret/permesi/data/config"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {"data": {"opaque_server_seed": seed_b64}}
            })))
            .mount(&server)
            .await;

        let globals = create_global_args(&server.uri());
        let result = read_config_secrets(&globals, "secret/permesi", "config").await;
        let err = result.err().ok_or_else(|| anyhow!("expected error"))?;
        assert!(err.to_string().contains("mfa recovery pepper missing"));
        Ok(())
    }

    /// The fixed KV v2 request uses the workload token and rejects incomplete or malformed pairs.
    #[tokio::test]
    async fn smtp_credentials_require_the_scoped_kv_pair() -> Result<()> {
        let server = MockServer::start().await;
        let mut globals = create_global_args(&server.uri());
        globals.set_token(SecretString::from("fixture-workload-token".to_owned()));

        for (response, expected) in [
            (ResponseTemplate::new(404), None),
            (ResponseTemplate::new(200).set_body_string("not JSON"), None),
            (
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": {"data": {"username": "fixture-user", "password": 7}}
                })),
                None,
            ),
            (
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": {"data": {"username": "fixture-user", "password": "  "}}
                })),
                None,
            ),
            (
                ResponseTemplate::new(200).set_body_json(json!({
                    "data": {"data": {"username": "fixture-user", "password": "fixture-password"}}
                })),
                Some(Credentials::from(("fixture-user", "fixture-password"))),
            ),
        ] {
            let _mock = Mock::given(method("GET"))
                .and(path("/v1/secret/permesi/data/smtp"))
                .and(header("X-Vault-Token", "fixture-workload-token"))
                .respond_with(response)
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            match expected {
                Some(pair) => assert_eq!(
                    read_smtp_credentials(&globals, "secret/permesi").await?,
                    pair
                ),
                None => {
                    assert!(
                        read_smtp_credentials(&globals, "secret/permesi")
                            .await
                            .is_err()
                    );
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn turnstile_secret_comes_from_its_own_record_and_never_from_an_error() -> Result<()> {
        let server = MockServer::start().await;
        let mut globals = create_global_args(&server.uri());
        globals.set_token(SecretString::from("fixture-workload-token".to_owned()));
        for (status, secret, valid) in [
            (200, json!("fixture-secret"), true),
            (200, json!(" "), false),
            (200, json!(["fixture-secret"]), false),
            (403, json!("fixture-secret"), false),
        ] {
            let _mock = Mock::given(method("GET"))
                .and(path("/v1/secret/permesi/data/turnstile"))
                .and(header("X-Vault-Token", "fixture-workload-token"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .set_body_json(json!({"data": {"data": {"secret_key": secret}}})),
                )
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            match read_turnstile_secret(&globals, "secret/permesi").await {
                Ok(secret) => assert!(valid && secret.expose_secret() == "fixture-secret"),
                Err(err) => assert!(!valid && !format!("{err:?}").contains("fixture-secret")),
            }
        }
        Ok(())
    }

    /// A bad record stops startup, and the error never repeats what OpenBao returned.
    #[tokio::test]
    async fn avatar_s3_credentials_require_the_scoped_kv_pair() -> Result<()> {
        let server = MockServer::start().await;
        let mut globals = create_global_args(&server.uri());
        globals.set_token(SecretString::from("fixture-workload-token".to_owned()));
        let record = |id: serde_json::Value, secret: serde_json::Value| {
            ResponseTemplate::new(200).set_body_json(json!({
                "data": {"data": {"access_key_id": id, "secret_access_key": secret}}
            }))
        };

        for (response, valid) in [
            (
                ResponseTemplate::new(403).set_body_string("fixture-key"),
                false,
            ),
            (ResponseTemplate::new(404), false),
            (
                ResponseTemplate::new(403).set_body_json(json!({
                    "data": {"data": {"access_key_id": "fixture-id", "secret_access_key": "fixture-key"}}
                })),
                false,
            ),
            (record(json!("fixture-id"), json!(null)), false),
            (record(json!(" "), json!("fixture-key")), false),
            (record(json!("fixture-id"), json!("fixture-key\n")), false),
            (record(json!("fixture-id"), json!("fixture-key")), true),
        ] {
            let _mock = Mock::given(method("GET"))
                .and(path("/v1/secret/permesi/data/avatar-s3"))
                .and(header("X-Vault-Token", "fixture-workload-token"))
                .respond_with(response)
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            match read_avatar_s3_credentials(&globals, "secret/permesi").await {
                Ok([id, secret]) => {
                    assert!(valid);
                    assert_eq!(id.expose_secret(), "fixture-id");
                    assert_eq!(secret.expose_secret(), "fixture-key");
                }
                Err(error) => {
                    assert!(!valid);
                    assert!(!format!("{error:?}").contains("fixture-"));
                }
            }
        }
        assert!(
            read_avatar_s3_credentials(&globals, "secret/../sys")
                .await
                .is_err()
        );
        Ok(())
    }

    /// Uploads turn on only after the record is read; a failed read is an error, not a fallback.
    #[tokio::test]
    async fn avatar_s3_credentials_enable_the_pending_bucket() -> Result<()> {
        use crate::public_identity::{AvatarStore, PublicIdentityConfig, s3::S3Config};
        let server = MockServer::start().await;
        let mut globals = create_global_args(&server.uri());
        globals.set_token(SecretString::from("fixture-workload-token".to_owned()));
        let origin = crate::public_identity::avatar_origin::AvatarOrigin::parse(
            "https://avatars.example.com",
        )?;
        let identity = PublicIdentityConfig::for_tests().with_avatar_origin(origin.clone())?;
        let pending = identity.with_pending_s3(S3Config {
            endpoint: "https://s3.example.com".to_owned(),
            bucket: "avatars".to_owned(),
            region: "auto".to_owned(),
            access_key_id: SecretString::from(String::new()),
            secret_access_key: SecretString::from(String::new()),
            force_path_style: true,
            timeout: std::time::Duration::from_secs(10),
        })?;
        assert!(matches!(*pending.avatar_store, AvatarStore::Disabled));
        assert!(
            pending
                .load_avatar_credentials(&globals, "secret/permesi")
                .await
                .is_err()
        );

        Mock::given(method("GET"))
            .and(path("/v1/secret/permesi/data/avatar-s3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {"data": {"access_key_id": "fixture-id", "secret_access_key": "fixture-key"}}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let ready = pending
            .load_avatar_credentials(&globals, "secret/permesi")
            .await?;
        assert!(matches!(*ready.avatar_store, AvatarStore::S3(_)));
        assert_eq!(ready.avatar_origin(), Some(&origin));
        let printed = format!("{ready:?}");
        assert!(printed.contains("credentials_pending: false") && !printed.contains("fixture-"));

        // Without a pending bucket, OpenBao is not contacted.
        let unused = PublicIdentityConfig::for_tests()
            .load_avatar_credentials(&globals, "secret/permesi")
            .await?;
        assert!(matches!(*unused.avatar_store, AvatarStore::Disabled));
        Ok(())
    }
}
