use anyhow::{Context, Result, bail};
use reqwest::Method;
use serde_json::{Value, json};
use testcontainers::core::wait::HttpWaitStrategy;
use testcontainers::{
    ContainerAsync, ContainerRequest, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
};
use tokio::time::{Duration, Instant, sleep};

use crate::container::{start_with_port_retry, with_loopback_port};

const OPENBAO_PORT: u16 = 8200;
/// How long a database may have no name on the container network yet, and the pause between two tries.
const NAME_WAIT: Duration = Duration::from_secs(60);
const NAME_PAUSE: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct OpenBaoConfig {
    image: String,
    tag: String,
    root_token: String,
    config_files: Vec<(String, Vec<u8>)>,
}

impl OpenBaoConfig {
    #[must_use]
    pub fn new() -> Self {
        Self {
            image: "openbao/openbao".to_string(),
            tag: "2.7.4".to_string(),
            root_token: "root-token".to_string(),
            config_files: Vec::new(),
        }
    }

    /// Run another OpenBao release than the default one.
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = tag.into();
        self
    }

    /// Place files in `/fixture` and load `/fixture/server.hcl` next to the dev settings.
    #[must_use]
    pub(crate) fn with_config_files(mut self, files: Vec<(String, Vec<u8>)>) -> Self {
        self.config_files = files;
        self
    }

    #[must_use]
    pub fn with_root_token(mut self, token: impl Into<String>) -> Self {
        self.root_token = token.into();
        self
    }
}

impl Default for OpenBaoConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub plugin_name: String,
    pub allowed_roles: Vec<String>,
    pub connection_url: String,
    pub username: String,
    pub password: String,
}

impl DatabaseConfig {
    #[must_use]
    pub fn new(
        connection_url: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
        allowed_roles: Vec<String>,
    ) -> Self {
        Self {
            plugin_name: "postgresql-database-plugin".to_string(),
            allowed_roles,
            connection_url: connection_url.into(),
            username: username.into(),
            password: password.into(),
        }
    }

    fn as_value(&self) -> Value {
        let roles = self.allowed_roles.join(",");
        json!({
            "plugin_name": self.plugin_name,
            "allowed_roles": roles,
            "connection_url": self.connection_url,
            "username": self.username,
            "password": self.password,
        })
    }
}

#[derive(Debug)]
pub struct OpenBaoContainer {
    container: ContainerAsync<GenericImage>,
    container_name: String,
    base_url: String,
    root_token: String,
    client: reqwest::Client,
}

#[derive(Debug, Clone)]
pub struct DatabaseCredentials {
    pub lease_id: String,
    pub username: String,
    pub password: String,
}

impl OpenBaoContainer {
    /// Removes this owned fixture explicitly so cleanup failure cannot count as benchmark success.
    ///
    /// # Errors
    /// Returns an error when the local container engine cannot remove the fixture.
    pub async fn remove(self) -> Result<()> {
        self.container
            .rm()
            .await
            .context("OpenBao fixture removal failed")
    }

    /// Start an OpenBao dev-mode container in the specified network.
    ///
    /// # Errors
    /// Returns an error if the container fails to start or the port cannot be resolved.
    pub async fn start(network: &str) -> Result<Self> {
        Self::start_with_config(network, OpenBaoConfig::new()).await
    }

    /// Start an OpenBao dev-mode container with a custom config.
    ///
    /// # Errors
    /// Returns an error if the container fails to start or the port cannot be resolved.
    pub async fn start_with_config(network: &str, config: OpenBaoConfig) -> Result<Self> {
        crate::runtime::ensure_container_runtime()?;

        let (container, container_name) =
            start_with_port_retry("OpenBao", "openbao", |container_name| {
                fixture_request(&config, container_name, network)
            })
            .await?;

        let host_port = resolve_host_port(&container).await?;

        let base_url = format!("http://127.0.0.1:{host_port}");
        let client = reqwest::Client::new();

        Ok(Self {
            container,
            container_name,
            base_url,
            root_token: config.root_token,
            client,
        })
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Name under which other containers on the same network reach this server.
    #[must_use]
    pub fn container_name(&self) -> &str {
        &self.container_name
    }

    #[must_use]
    pub fn container(&self) -> &ContainerAsync<GenericImage> {
        &self.container
    }

    #[must_use]
    pub fn login_url(&self, approle_mount: &str) -> String {
        let mount = approle_mount.trim_matches('/');
        format!("{}/v1/auth/{mount}/login", self.base_url)
    }

    /// Enable an auth method at the requested mount path.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn enable_auth(&self, mount: &str, auth_type: &str) -> Result<()> {
        let mount = mount.trim_matches('/');
        self.request(
            Method::POST,
            &format!("/v1/sys/auth/{mount}"),
            Some(json!({ "type": auth_type })),
            None,
        )
        .await
        .context("Failed to enable auth method")?;
        Ok(())
    }

    /// Enable a secrets engine at the requested mount path.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn enable_secrets_engine(&self, mount: &str, engine_type: &str) -> Result<()> {
        let mount = mount.trim_matches('/');
        self.request(
            Method::POST,
            &format!("/v1/sys/mounts/{mount}"),
            Some(json!({ "type": engine_type })),
            None,
        )
        .await
        .context("Failed to enable secrets engine")?;
        Ok(())
    }

    /// Write an ACL policy definition.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn write_policy(&self, name: &str, policy: &str) -> Result<()> {
        self.request(
            Method::PUT,
            &format!("/v1/sys/policies/acl/{name}"),
            Some(json!({ "policy": policy })),
            None,
        )
        .await
        .context("Failed to write policy")?;
        Ok(())
    }

    /// Create an `AppRole` with the provided policies.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn create_approle(
        &self,
        mount: &str,
        role_name: &str,
        token_policies: &[&str],
    ) -> Result<()> {
        let mount = mount.trim_matches('/');
        let policies: Vec<String> = token_policies
            .iter()
            .map(|policy| (*policy).to_string())
            .collect();
        self.request(
            Method::POST,
            &format!("/v1/auth/{mount}/role/{role_name}"),
            Some(json!({
                "token_policies": policies,
                "secret_id_ttl": "1h",
                "token_ttl": "1h",
                "token_max_ttl": "4h"
            })),
            None,
        )
        .await
        .context("Failed to create AppRole")?;
        Ok(())
    }

    /// Read the `role_id` for an `AppRole`.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails or the response is missing data.
    pub async fn read_role_id(&self, mount: &str, role_name: &str) -> Result<String> {
        let mount = mount.trim_matches('/');
        let response = self
            .request(
                Method::GET,
                &format!("/v1/auth/{mount}/role/{role_name}/role-id"),
                None,
                None,
            )
            .await
            .context("Failed to read AppRole role_id")?;
        read_response_str(&response, &["data", "role_id"])
            .context("Missing role_id in AppRole response")
    }

    /// Create an unwrapped `secret_id` for an `AppRole`.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails or the response is missing data.
    pub async fn create_secret_id(&self, mount: &str, role_name: &str) -> Result<String> {
        let mount = mount.trim_matches('/');
        let response = self
            .request(
                Method::POST,
                &format!("/v1/auth/{mount}/role/{role_name}/secret-id"),
                Some(json!({})),
                None,
            )
            .await
            .context("Failed to create AppRole secret_id")?;
        read_response_str(&response, &["data", "secret_id"])
            .context("Missing secret_id in AppRole response")
    }

    /// Create a wrapped `secret_id` for an `AppRole`.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails or the response is missing data.
    pub async fn create_wrapped_secret_id(
        &self,
        mount: &str,
        role_name: &str,
        wrap_ttl: &str,
    ) -> Result<String> {
        let mount = mount.trim_matches('/');
        let response = self
            .request(
                Method::POST,
                &format!("/v1/auth/{mount}/role/{role_name}/secret-id"),
                Some(json!({})),
                Some(wrap_ttl),
            )
            .await
            .context("Failed to create wrapped AppRole secret_id")?;
        read_response_str(&response, &["wrap_info", "token"])
            .context("Missing wrap_info.token in AppRole response")
    }

    /// Create a transit key at the specified mount.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn create_transit_key(
        &self,
        mount: &str,
        key_name: &str,
        key_type: &str,
    ) -> Result<()> {
        let mount = mount.trim_matches('/');
        self.request(
            Method::POST,
            &format!("/v1/{mount}/keys/{key_name}"),
            Some(json!({ "type": key_type })),
            None,
        )
        .await
        .context("Failed to create transit key")?;
        Ok(())
    }

    /// Configure a database connection for the database secrets engine. OpenBao connects to the
    /// database at once, so this waits until the container network knows its name.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails, or if the name stays unknown.
    pub async fn configure_database_connection(
        &self,
        name: &str,
        config: &DatabaseConfig,
    ) -> Result<()> {
        let path = format!("/v1/database/config/{name}");
        once_name_resolves(NAME_WAIT, NAME_PAUSE, || {
            self.request(Method::POST, &path, Some(config.as_value()), None)
        })
        .await
        .context("Failed to configure database connection")?;
        Ok(())
    }

    /// Create a database role for dynamic credentials.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn create_database_role(
        &self,
        role_name: &str,
        db_name: &str,
        creation_statements: &[String],
        default_ttl: &str,
        max_ttl: &str,
    ) -> Result<()> {
        self.request(
            Method::POST,
            &format!("/v1/database/roles/{role_name}"),
            Some(json!({
                "db_name": db_name,
                "creation_statements": creation_statements,
                "default_ttl": default_ttl,
                "max_ttl": max_ttl
            })),
            None,
        )
        .await
        .context("Failed to create database role")?;
        Ok(())
    }

    /// Create a database role with explicit revocation statements.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn create_database_role_with_revocation(
        &self,
        role_name: &str,
        db_name: &str,
        creation_statements: &[String],
        revocation_statements: &[String],
        default_ttl: &str,
        max_ttl: &str,
    ) -> Result<()> {
        self.request(
            Method::POST,
            &format!("/v1/database/roles/{role_name}"),
            Some(json!({
                "db_name": db_name,
                "creation_statements": creation_statements,
                "revocation_statements": revocation_statements,
                "default_ttl": default_ttl,
                "max_ttl": max_ttl
            })),
            None,
        )
        .await
        .context("Failed to create database role with revocation statements")?;
        Ok(())
    }

    /// Read dynamic database credentials for the given role.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails or the response is missing fields.
    pub async fn read_database_creds(&self, role_name: &str) -> Result<DatabaseCredentials> {
        let response = self
            .request(
                Method::GET,
                &format!("/v1/database/creds/{role_name}"),
                None,
                None,
            )
            .await
            .context("Failed to read database creds")?;

        let lease_id = read_response_str(&response, &["lease_id"])
            .context("Missing lease_id in database creds response")?;
        let username = read_response_str(&response, &["data", "username"])
            .context("Missing username in database creds response")?;
        let password = read_response_str(&response, &["data", "password"])
            .context("Missing password in database creds response")?;

        Ok(DatabaseCredentials {
            lease_id,
            username,
            password,
        })
    }

    /// Revoke an OpenBao lease by ID.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn revoke_lease(&self, lease_id: &str) -> Result<()> {
        self.request(
            Method::POST,
            "/v1/sys/leases/revoke",
            Some(json!({ "lease_id": lease_id })),
            None,
        )
        .await
        .context("Failed to revoke lease")?;
        Ok(())
    }

    /// Revoke all OpenBao leases matching a prefix.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn revoke_lease_prefix(&self, prefix: &str) -> Result<()> {
        let prefix = prefix.trim_matches('/');
        self.request(
            Method::POST,
            &format!("/v1/sys/leases/revoke-prefix/{prefix}"),
            Some(json!({})),
            None,
        )
        .await
        .context("Failed to revoke lease prefix")?;
        Ok(())
    }

    /// Write a secret to a KV-v2 mount.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn write_kv_v2(&self, mount: &str, path: &str, data: Value) -> Result<()> {
        let mount = mount.trim_matches('/');
        let path = path.trim_matches('/');
        self.request(
            Method::POST,
            &format!("/v1/{mount}/data/{path}"),
            Some(json!({ "data": data })),
            None,
        )
        .await
        .context("Failed to write KV-v2 secret")?;
        Ok(())
    }

    /// Create an orphan service token limited to `policies`, without the default policy.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails or the response has no token.
    pub async fn create_token(&self, policies: &[&str], ttl: &str) -> Result<String> {
        let response = self
            .request(
                Method::POST,
                "/v1/auth/token/create-orphan",
                Some(json!({
                    "policies": policies,
                    "no_default_policy": true,
                    "ttl": ttl,
                    "renewable": true
                })),
                None,
            )
            .await
            .context("Failed to create token")?;
        read_response_str(&response, &["auth", "client_token"])
            .context("Missing client_token in token response")
    }

    /// Create an orphan service token that cannot live past `max_ttl`, however
    /// often it is renewed. Renewals close to that limit return what is left.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails or the response has no token.
    pub async fn create_token_with_max_ttl(
        &self,
        policies: &[&str],
        ttl: &str,
        max_ttl: &str,
    ) -> Result<String> {
        let response = self
            .request(
                Method::POST,
                "/v1/auth/token/create-orphan",
                Some(json!({
                    "policies": policies,
                    "no_default_policy": true,
                    "ttl": ttl,
                    "explicit_max_ttl": max_ttl,
                    "renewable": true
                })),
                None,
            )
            .await
            .context("Failed to create token")?;
        read_response_str(&response, &["auth", "client_token"])
            .context("Missing client_token in token response")
    }

    /// Revoke a token and every lease it owns.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn revoke_token(&self, token: &str) -> Result<()> {
        self.request(
            Method::POST,
            "/v1/auth/token/revoke",
            Some(json!({ "token": token })),
            None,
        )
        .await
        .context("Failed to revoke token")?;
        Ok(())
    }

    /// Rotate a transit key to a new version; earlier versions stay available.
    ///
    /// # Errors
    /// Returns an error if the OpenBao API request fails.
    pub async fn rotate_transit_key(&self, mount: &str, key_name: &str) -> Result<()> {
        let mount = mount.trim_matches('/');
        self.request(
            Method::POST,
            &format!("/v1/{mount}/keys/{key_name}/rotate"),
            Some(json!({})),
            None,
        )
        .await
        .context("Failed to rotate transit key")?;
        Ok(())
    }

    /// Stop the server process while keeping the container, to simulate an outage.
    ///
    /// # Errors
    /// Returns an error if the container engine cannot stop the fixture.
    pub async fn stop(&self) -> Result<()> {
        self.container
            .stop()
            .await
            .context("OpenBao fixture stop failed")
    }

    /// Start a stopped fixture again and wait until it answers health checks.
    ///
    /// Dev mode keeps everything in memory, so the server returns unsealed with
    /// the same root token but none of the earlier mounts, policies or tokens.
    /// The engine may publish a different host port; `base_url` is refreshed.
    ///
    /// # Errors
    /// Returns an error if the fixture does not start or never becomes healthy.
    pub async fn restart(&mut self) -> Result<()> {
        self.container
            .start()
            .await
            .context("OpenBao fixture start failed")?;
        let host_port = resolve_host_port(&self.container).await?;
        self.base_url = format!("http://127.0.0.1:{host_port}");
        let health = format!("{}/v1/sys/health", self.base_url);
        for _ in 0..120 {
            if let Ok(response) = self.client.get(&health).send().await
                && response.status().is_success()
            {
                return Ok(());
            }
            sleep(Duration::from_millis(250)).await;
        }
        bail!("OpenBao fixture did not become healthy after restart")
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        wrap_ttl: Option<&str>,
    ) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let mut request = self
            .client
            .request(method.clone(), &url)
            .header("X-Vault-Token", &self.root_token);

        if let Some(wrap_ttl) = wrap_ttl {
            request = request.header("X-Vault-Wrap-TTL", wrap_ttl);
        }

        if let Some(body) = body {
            request = request.json(&body);
        }

        let response = request
            .send()
            .await
            .with_context(|| format!("OpenBao request failed: {url}"))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;

        if !status.is_success() {
            let error_message = openbao_error_message(&body);
            bail!("OpenBao {method} {url} failed: {status} {error_message}");
        }

        if body.trim().is_empty() {
            return Ok(Value::Null);
        }

        let json_body =
            serde_json::from_str(&body).context("Failed to parse OpenBao JSON response")?;
        Ok(json_body)
    }
}

/// Repeats `attempt` while OpenBao cannot look up the name of the database. No try starts later than
/// `wait` after the first. Any other error is returned at once.
async fn once_name_resolves<T, F>(
    wait: Duration,
    pause: Duration,
    mut attempt: impl FnMut() -> F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let start = Instant::now();
    loop {
        match attempt().await {
            Err(error) if is_unresolved_name(&error) && start.elapsed() + pause < wait => {
                sleep(pause).await;
            }
            result => return result,
        }
    }
}

/// Whether the lookup of a name failed. A connection can end with `i/o timeout` too, and then only
/// the address of the server is named.
fn is_unresolved_name(error: &anyhow::Error) -> bool {
    format!("{error:#}")
        .split_once("lookup ")
        .is_some_and(|(_, answer)| {
            answer.contains("no such host") || answer.contains("i/o timeout")
        })
}

/// Resolves the published loopback port, retrying while the engine publishes its metadata.
async fn resolve_host_port(container: &ContainerAsync<GenericImage>) -> Result<u16> {
    let mut last_error = None;

    // Probe immediately after HTTP readiness; retain retries for engines
    // that have not published their port metadata yet.
    for i in 0..60 {
        if let Ok(ports) = container.ports().await {
            if let Some(port) = ports.map_to_host_port_ipv4(OPENBAO_PORT.tcp()) {
                return Ok(port);
            }
            if let Some(port) = ports.map_to_host_port_ipv6(OPENBAO_PORT.tcp()) {
                return Ok(port);
            }
        }

        match container.get_host_port_ipv4(OPENBAO_PORT.tcp()).await {
            Ok(port) => return Ok(port),
            Err(e) => last_error = Some(e),
        }
        sleep(Duration::from_millis(250)).await;
        if i % 20 == 0 && i > 0 {
            eprintln!("Still waiting for OpenBao port mapping (attempt {i})...");
        }
    }

    bail!("Failed to resolve OpenBao host port after 60 retries. Last error: {last_error:?}")
}

fn read_response_str(response: &Value, path: &[&str]) -> Result<String> {
    let mut current = response;
    for key in path {
        current = current
            .get(*key)
            .ok_or_else(|| anyhow::anyhow!("Missing {key} in OpenBao response"))?;
    }
    current
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("Expected string value at {path:?}"))
}

fn openbao_error_message(body: &str) -> String {
    if body.trim().is_empty() {
        return "empty response body".to_string();
    }
    if let Ok(json) = serde_json::from_str::<Value>(body)
        && let Some(message) = json
            .get("errors")
            .and_then(|errors| errors.get(0))
            .and_then(Value::as_str)
    {
        return message.to_string();
    }
    let truncated: String = body.chars().take(200).collect();
    if truncated.len() == body.len() {
        truncated
    } else {
        format!("{truncated}...")
    }
}

/// Builds the exact request used by the live fixture, including HTTP readiness.
pub(crate) fn fixture_request(
    config: &OpenBaoConfig,
    container_name: &str,
    network: &str,
) -> ContainerRequest<GenericImage> {
    let mut command = vec![
        "server".to_string(),
        "-dev".to_string(),
        format!("-dev-root-token-id={}", config.root_token),
        "-dev-listen-address=0.0.0.0:8200".to_string(),
    ];
    if !config.config_files.is_empty() {
        command.push("-config=/fixture/server.hcl".to_string());
    }

    let image = GenericImage::new(&config.image, &config.tag)
        .with_exposed_port(OPENBAO_PORT.tcp())
        .with_wait_for(WaitFor::http(
            HttpWaitStrategy::new("/v1/sys/health")
                .with_port(OPENBAO_PORT.tcp())
                // testcontainers requires an explicit response matcher; OpenBao dev-mode returns 200.
                .with_expected_status_code(200_u16),
        ))
        .with_cmd(command.clone())
        .with_container_name(container_name);
    let mut image = with_loopback_port(image, OPENBAO_PORT);
    for (name, content) in &config.config_files {
        image = image.with_copy_to(format!("/fixture/{name}"), content.clone());
    }
    if network != "bridge" && network != "default" {
        image.with_network(network)
    } else {
        image
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn openbao_config_defaults_are_expected() {
        let config = OpenBaoConfig::new();
        assert_eq!(config.image, "openbao/openbao");
        assert_eq!(config.tag, "2.7.4");
        assert_eq!(config.root_token, "root-token");
    }

    #[test]
    fn openbao_config_overrides_root_token() {
        let config = OpenBaoConfig::new().with_root_token("custom-token");
        assert_eq!(config.root_token, "custom-token");
    }

    #[test]
    fn database_config_as_value_includes_roles() {
        let config = DatabaseConfig::new(
            "postgresql://localhost/db",
            "user",
            uuid::Uuid::new_v4().to_string(),
            vec!["role1".to_string(), "role2".to_string()],
        );
        let value = config.as_value();
        assert_eq!(
            value.get("allowed_roles").and_then(Value::as_str),
            Some("role1,role2")
        );
        assert_eq!(
            value.get("plugin_name").and_then(Value::as_str),
            Some("postgresql-database-plugin")
        );
    }

    /// As OpenBao reports them, with the names and addresses of a test network.
    const UNKNOWN: &str = "OpenBao POST failed: 400 Bad Request error creating database object: error verifying connection: failed to connect to `user=postgres database=permesi`: hostname resolving error: lookup postgres-1 on 10.89.0.1:53: no such host";
    const SILENT: &str = "OpenBao POST failed: 400 Bad Request error creating database object: error verifying connection: failed to connect to `user=postgres database=permesi`: hostname resolving error: lookup postgres-1 on 10.89.0.1:53: read udp 10.89.0.3:51000->10.89.0.1:53: i/o timeout";

    #[tokio::test]
    async fn once_name_resolves_waits_for_the_name() {
        let mut errors = [UNKNOWN, SILENT].into_iter();
        let mut tries = 0;
        let result = once_name_resolves(Duration::from_secs(60), Duration::ZERO, || {
            tries += 1;
            let error = errors.next();
            async move {
                match error {
                    Some(error) => bail!(error),
                    None => Ok("configured"),
                }
            }
        })
        .await;
        assert_eq!(result.unwrap(), "configured");
        assert_eq!(tries, 3);
    }

    #[tokio::test]
    async fn once_name_resolves_gives_up_after_its_time() {
        let mut tries = 0;
        let start = Instant::now();
        let result: Result<()> =
            once_name_resolves(Duration::from_secs(1), Duration::from_millis(10), || {
                tries += 1;
                async { bail!(UNKNOWN) }
            })
            .await;
        assert_eq!(result.unwrap_err().to_string(), UNKNOWN);
        assert!(tries >= 2, "{tries} tries");
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    #[tokio::test]
    async fn once_name_resolves_fails_at_once_on_other_errors() {
        for error in [
            "failed to connect: 10.89.0.2:5432 (postgres-1): dial error: dial tcp 10.89.0.2:5432: i/o timeout",
            "failed to connect: 10.89.0.2:5432 (postgres-1): dial error: dial tcp 10.89.0.2:5432: connect: connection refused",
            "failed SASL auth: FATAL: password authentication failed for user \"postgres\" (SQLSTATE 28P01)",
            "OpenBao POST failed: 403 Forbidden permission denied",
        ] {
            let mut tries = 0;
            let result: Result<()> =
                once_name_resolves(Duration::from_secs(60), Duration::ZERO, || {
                    tries += 1;
                    async { bail!(error) }
                })
                .await;
            assert_eq!(result.unwrap_err().to_string(), error);
            assert_eq!(tries, 1, "{error}");
        }
    }

    /// The real server says `lookup` and the name when it cannot find one; what follows depends on the
    /// resolver of this computer. After a wrong password it says something else.
    #[tokio::test]
    async fn configure_database_connection_tells_a_missing_name_from_a_wrong_password() -> Result<()>
    {
        let network = crate::TestNetwork::new("openbao-database-name");
        let postgres = crate::postgres::PostgresContainer::start(network.name()).await?;
        let openbao = OpenBaoContainer::start(network.name()).await?;
        openbao
            .enable_secrets_engine("database", "database")
            .await?;
        let config = |url: String, password: &str| {
            DatabaseConfig::new(url, postgres.user(), password, vec!["app".to_string()])
        };
        let url = postgres.openbao_connection_url();
        let missing = config(
            url.replace(postgres.container_name(), "never-started"),
            postgres.password(),
        );
        let error = openbao
            .request(
                Method::POST,
                "/v1/database/config/app",
                Some(missing.as_value()),
                None,
            )
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("lookup never-started on "),
            "{error:#}"
        );

        let start = Instant::now();
        let error = openbao
            .configure_database_connection("app", &config(url.clone(), "wrong"))
            .await
            .unwrap_err();
        assert!(!is_unresolved_name(&error), "{error:#}");
        assert!(start.elapsed() < NAME_WAIT / 2, "a wrong password waited");

        openbao
            .configure_database_connection("app", &config(url, postgres.password()))
            .await
    }
}
