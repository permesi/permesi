use anyhow::Result;
use http::{Method, StatusCode};
use openbao_client::OpenBaoTransport;
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct OpenBaoTokenInfo {
    pub policies: Vec<String>,
    pub ttl: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LookupSelfError {
    #[error("Unauthorized")]
    Unauthorized,
    #[error("Unavailable")]
    Unavailable,
    #[error("Invalid response")]
    InvalidResponse,
}

#[derive(Debug, Clone)]
pub struct StepUpClient {
    transport: OpenBaoTransport,
}

impl StepUpClient {
    /// Build a new step-up client for OpenBao lookups.
    ///
    /// # Errors
    /// This function returns a `Result` for consistency with other builders, though currently
    /// it always returns `Ok`.
    pub fn new(transport: OpenBaoTransport) -> Result<Self> {
        Ok(Self { transport })
    }

    /// Perform a token lookup-self to verify policies.
    ///
    /// # Errors
    /// Returns `LookupSelfError` if OpenBao is unavailable, unauthorized, or returns an invalid response.
    pub async fn lookup_self(&self, token: &str) -> Result<OpenBaoTokenInfo, LookupSelfError> {
        let response = self
            .transport
            .request_json(Method::GET, "/v1/auth/token/lookup-self", Some(token), None)
            .await
            .map_err(|_| LookupSelfError::Unavailable)?;

        if !response.status.is_success() {
            // 429 also comes from a standby node: nothing is known about the token.
            return if response.status.is_client_error()
                && response.status != StatusCode::TOO_MANY_REQUESTS
            {
                Err(LookupSelfError::Unauthorized)
            } else {
                Err(LookupSelfError::Unavailable)
            };
        }

        let policies = parse_policies(&response.body).ok_or(LookupSelfError::InvalidResponse)?;
        let ttl = response
            .body
            .get("data")
            .and_then(|data| data.get("ttl"))
            .and_then(Value::as_i64)
            .unwrap_or(0);

        Ok(OpenBaoTokenInfo { policies, ttl })
    }

    /// Check OpenBao health status.
    ///
    /// # Errors
    /// Returns an error if the request fails or the response is invalid.
    pub async fn health(&self) -> Result<crate::api::handlers::auth::types::OpenBaoStatus> {
        let response = self
            .transport
            .read_bounded("/v1/sys/health", None, 16 * 1024)
            .await?;

        // The numeric release identifies the OpenBao version without reflecting
        // arbitrary build metadata from an upstream response.
        let version = response
            .body
            .get("version")
            .and_then(Value::as_str)
            .and_then(|version| version.split(['-', '+']).next())
            .filter(|release| {
                release.len() <= 32
                    && release.split('.').count() == 3
                    && release
                        .split('.')
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            })
            .unwrap_or("unknown")
            .to_owned();
        let sealed = response.body.get("sealed").and_then(Value::as_bool);

        Ok(crate::api::handlers::auth::types::OpenBaoStatus {
            // Standby nodes answer with 429, 472 or 473 and are healthy.
            status: if response.status.is_success()
                || matches!(response.status.as_u16(), 429 | 472 | 473)
            {
                "ok".to_string()
            } else {
                "unhealthy".to_string()
            },
            version,
            sealed,
            standby: response.body.get("standby").and_then(Value::as_bool),
            token_expires_at: None,
            token_ending: None,
        })
    }
}

fn parse_policies(json: &Value) -> Option<Vec<String>> {
    let data = json.get("data")?;
    let mut policies = Vec::new();
    if let Some(list) = data.get("policies").and_then(Value::as_array) {
        policies.extend(list.iter().filter_map(Value::as_str).map(str::to_string));
    }
    if let Some(list) = data.get("token_policies").and_then(Value::as_array) {
        policies.extend(list.iter().filter_map(Value::as_str).map(str::to_string));
    }
    if let Some(list) = data.get("identity_policies").and_then(Value::as_array) {
        policies.extend(list.iter().filter_map(Value::as_str).map(str::to_string));
    }
    if policies.is_empty() {
        None
    } else {
        Some(policies)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{LookupSelfError, StepUpClient};
    use anyhow::Result;
    use openbao_client::{OpenBaoTarget, OpenBaoTransport};
    use serde_json::json;
    use std::net::TcpListener;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn can_bind_localhost() -> bool {
        TcpListener::bind("127.0.0.1:0").is_ok()
    }

    #[tokio::test]
    async fn lookup_self_parses_policies() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/auth/token/lookup-self"))
            .and(header("X-Vault-Token", "token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "policies": ["default", "permesi-operators"],
                    "ttl": 43200
                }
            })))
            .mount(&server)
            .await;

        let target = OpenBaoTarget::parse(&server.uri()).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        let client = StepUpClient::new(transport)?;
        let info = client.lookup_self("token").await?;
        assert!(
            info.policies
                .iter()
                .any(|policy| policy == "permesi-operators")
        );
        Ok(())
    }

    #[tokio::test]
    async fn lookup_self_rejects_invalid_token() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/auth/token/lookup-self"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "errors": ["denied"]
            })))
            .mount(&server)
            .await;

        let target = OpenBaoTarget::parse(&server.uri()).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        let client = StepUpClient::new(transport)?;
        let result = client.lookup_self("token").await;
        assert!(matches!(result, Err(LookupSelfError::Unauthorized)));
        Ok(())
    }

    async fn answering(
        route: &str,
        answer: ResponseTemplate,
    ) -> Result<(MockServer, StepUpClient)> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(answer)
            .mount(&server)
            .await;
        let target = OpenBaoTarget::parse(&server.uri())?;
        let client = StepUpClient::new(OpenBaoTransport::from_target("test", target)?)?;
        Ok((server, client))
    }

    /// A standby node or a proxy page says nothing about the token.
    #[tokio::test]
    async fn lookup_self_tells_an_outage_from_a_refused_token() -> Result<()> {
        for answer in [
            ResponseTemplate::new(429).set_body_json(json!({"errors": []})),
            ResponseTemplate::new(502).set_body_string("<html>Bad gateway</html>"),
        ] {
            let (_server, client) = answering("/v1/auth/token/lookup-self", answer).await?;
            let result = client.lookup_self("token").await;
            assert!(matches!(result, Err(LookupSelfError::Unavailable)));
        }
        // A refusal counts without a JSON body too.
        let refused = ResponseTemplate::new(403).set_body_string("denied");
        let (_server, client) = answering("/v1/auth/token/lookup-self", refused).await?;
        let result = client.lookup_self("token").await;
        assert!(matches!(result, Err(LookupSelfError::Unauthorized)));
        Ok(())
    }

    #[tokio::test]
    async fn health_reports_standby_and_never_guesses_the_seal() -> Result<()> {
        let json =
            |code: u16, body: serde_json::Value| ResponseTemplate::new(code).set_body_json(body);
        for (answer, status, sealed) in [
            (json(200, json!({"sealed": false})), "ok", Some(false)),
            (json(429, json!({"sealed": false})), "ok", Some(false)),
            (json(503, json!({"sealed": true})), "unhealthy", Some(true)),
            (
                ResponseTemplate::new(502).set_body_string("<html></html>"),
                "unhealthy",
                None,
            ),
        ] {
            let (_server, client) = answering("/v1/sys/health", answer).await?;
            let health = client.health().await?;
            assert_eq!((health.status.as_str(), health.sealed), (status, sealed));
        }
        Ok(())
    }
}
