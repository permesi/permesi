//! Database credential management via OpenBao.
//!
//! Handles fetching dynamic database credentials from OpenBao's database secrets engine.
//! Supports different roles (e.g. "permesi", "genesis") via the `role` parameter.
//!
//! OpenBao ends a lease together with the token that requested it. With direct
//! access that is the service's own token. In Agent mode it is the Agent's, so the
//! request also establishes which Agent token owns the lease; the renewal tasks need
//! it to restart the service in time.

use crate::globals::GlobalArgs;
use anyhow::{Result, anyhow};
use openbao_client::{DatabaseCreds, OpenBaoTransport};
use secrecy::ExposeSecret;
use serde_json::Value;
use tracing::instrument;

/// Get DB credentials from OpenBao for a specific role.
///
/// This function calls the OpenBao endpoint `/v1/database/creds/{role}` to obtain
/// a username, password, and lease information. It then updates the `GlobalArgs`
/// struct with these credentials for use by the application's database pool.
/// In Agent mode it also records the Agent token that owns the lease, which requires
/// the Agent's policy to allow `auth/token/lookup-self`.
///
/// # Errors
/// Returns an error if:
/// - The OpenBao request fails (network error, 4xx/5xx response).
/// - The OpenBao response body is not valid JSON or is missing required fields
///   (`lease_id`, `lease_duration`, `username`, `password`).
/// - In Agent mode, the token that owns the lease cannot be established.
#[instrument(skip(globals))]
pub async fn database_creds(globals: &mut GlobalArgs, role: &str) -> Result<()> {
    let (creds, requested) = if globals.openbao_transport.is_agent_proxy() {
        let (creds, requested, owner) =
            super::agent_token::owned_creds(&globals.openbao_transport, role).await?;
        globals.openbao_agent_token = Some(owner);
        (creds, requested)
    } else {
        let token = globals.openbao_token.current();
        let token = Some(token.expose_secret()).filter(|token| !token.is_empty());
        let requested = tokio::time::Instant::now();
        let creds = request_creds(&globals.openbao_transport, token, role).await?;
        (creds, requested)
    };

    globals.openbao_db_lease_id = creds.lease_id;
    globals.openbao_db_lease_duration = creds.lease_duration;
    globals.openbao_db_requested_at = Some(requested);
    globals.openbao_db_username = creds.username;
    globals.openbao_db_password = creds.password;

    Ok(())
}

/// Request one set of credentials. `token` is absent in Agent mode.
pub(super) async fn request_creds(
    transport: &OpenBaoTransport,
    token: Option<&str>,
    role: &str,
) -> Result<DatabaseCreds> {
    let path = format!("/v1/database/creds/{role}");
    let response = transport
        .request_json(http::Method::GET, &path, token, None)
        .await?;

    if !response.status.is_success() {
        return Err(anyhow!(
            "OpenBao database credentials failed (HTTP {})",
            response.status
        ));
    }

    parse_database_creds(&response.body)
}

fn parse_database_creds(json_response: &Value) -> Result<DatabaseCreds> {
    let lease_id = json_response
        .get("lease_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("Error parsing JSON response: no lease_id found"))?;
    let lease_duration = json_response
        .get("lease_duration")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("Error parsing JSON response: no lease_duration found"))?;
    let username = json_response
        .get("data")
        .and_then(|v| v.get("username"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("Error parsing JSON response: no username found"))?;
    let password = json_response
        .get("data")
        .and_then(|v| v.get("password"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("Error parsing JSON response: no password found"))?;

    Ok(DatabaseCreds {
        lease_id: lease_id.to_string(),
        lease_duration,
        username: username.to_string(),
        password: secrecy::SecretString::from(password.to_string()),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::globals::GlobalArgs;
    use openbao_client::{OpenBaoTarget, OpenBaoTransport};
    use secrecy::{ExposeSecret, SecretString};
    use serde_json::json;
    use std::net::TcpListener;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn can_bind_localhost() -> bool {
        TcpListener::bind("127.0.0.1:0").is_ok()
    }

    #[tokio::test]
    async fn database_creds_success_updates_globals() {
        if !can_bind_localhost() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/database/creds/test-role"))
            .and(header("X-Vault-Token", "root"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "lease_id": "db/creds/test-role/123",
                "lease_duration": 3600,
                "data": {
                    "username": "dynamic-user",
                    "password": "dynamic-password"
                }
            })))
            .mount(&server)
            .await;

        let target = OpenBaoTarget::parse(&server.uri()).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        let mut globals = GlobalArgs::new(server.uri(), transport);
        globals.set_token(SecretString::from("root".to_string()));

        let result = database_creds(&mut globals, "test-role").await;
        assert!(result.is_ok());

        assert_eq!(globals.openbao_db_lease_id, "db/creds/test-role/123");
        assert_eq!(globals.openbao_db_lease_duration, 3600);
        assert_eq!(globals.openbao_db_username, "dynamic-user");
        assert_eq!(
            globals.openbao_db_password.expose_secret(),
            "dynamic-password"
        );
    }

    #[tokio::test]
    async fn database_creds_failure_returns_error() {
        if !can_bind_localhost() {
            return;
        }
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/database/creds/test-role"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "errors": ["permission denied"]
            })))
            .mount(&server)
            .await;

        let target = OpenBaoTarget::parse(&server.uri()).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        let mut globals = GlobalArgs::new(server.uri(), transport);
        globals.set_token(SecretString::from("root".to_string()));

        let result = database_creds(&mut globals, "test-role").await;
        let error = result.unwrap_err();
        assert!(error.to_string().contains("403"));
        assert!(!format!("{error:#?}").contains("permission denied"));
    }

    #[tokio::test]
    async fn database_creds_missing_fields_returns_error() {
        if !can_bind_localhost() {
            return;
        }
        let server = MockServer::start().await;

        // Missing lease_id
        Mock::given(method("GET"))
            .and(path("/v1/database/creds/test-role"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "lease_duration": 3600,
                "data": {
                    "username": "user",
                    "password": "password"
                }
            })))
            .mount(&server)
            .await;

        let target = OpenBaoTarget::parse(&server.uri()).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        let mut globals = GlobalArgs::new(server.uri(), transport);

        let result = database_creds(&mut globals, "test-role").await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("no lease_id found")
        );
    }
}
