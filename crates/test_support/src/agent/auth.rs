//! The Agent's login methods, each reduced to what a fixture needs to run it for real.

use super::{AGENT_PORT, TOKEN_MAX_TTL, TOKEN_TTL};
use crate::openbao::OpenBaoContainer;
use anyhow::{Context, Result, ensure};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use reqwest::Method;
use serde_json::{Value, json};
use std::net::IpAddr;
use testcontainers::core::ExecCommand;

/// TLS listener for certificate logins; dev mode keeps its plain listener besides it.
const TLS_PORT: u16 = 8300;
const TLS_NAME: &str = "openbao.fixture.test";
/// Loopback port of the `TokenReview` stub inside the server container.
const REVIEW_PORT: u16 = 8400;

/// How the Agent logs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentAuth {
    AppRole,
    Cert,
    /// A real login whose `TokenReview` is answered by a stub instead of a cluster.
    Kubernetes,
}

struct Tls {
    ca: String,
    server: (String, String),
    client: (String, String),
}

/// Key material that must exist before the server starts.
pub(super) struct Materials {
    method: AgentAuth,
    tls: Option<Tls>,
}

/// What a login method needs while Agents run.
#[derive(Default)]
pub(super) struct Provisioned {
    /// Name in the server certificate, resolved to the server inside the Agent.
    pub(super) host: Option<(&'static str, IpAddr)>,
}

impl Materials {
    pub(super) fn new(method: AgentAuth) -> Result<Self> {
        let tls = (method == AgentAuth::Cert).then(certificates).transpose()?;
        Ok(Self { method, tls })
    }

    pub(super) fn server_files(&self) -> Vec<(String, Vec<u8>)> {
        let Some(tls) = &self.tls else {
            return Vec::new();
        };
        let config = format!(
            r#"listener "tcp" {{
  address = "0.0.0.0:{TLS_PORT}"
  tls_cert_file = "/fixture/server.pem"
  tls_key_file = "/fixture/server.key"
}}
"#
        );
        vec![
            ("server.hcl".to_string(), config.into_bytes()),
            ("server.pem".to_string(), tls.server.0.clone().into_bytes()),
            ("server.key".to_string(), tls.server.1.clone().into_bytes()),
        ]
    }

    /// Create the login role and the Agent's configuration and credentials.
    pub(super) async fn provision(
        self,
        openbao: &OpenBaoContainer,
        service: &str,
    ) -> Result<(Provisioned, Vec<(String, Vec<u8>)>)> {
        let token = json!({
            "token_policies": [format!("{service}-runtime"), format!("{service}-agent")],
            "token_no_default_policy": true,
            "token_ttl": TOKEN_TTL,
            "token_max_ttl": TOKEN_MAX_TTL,
        });
        let role = format!("{service}-agent");
        // With a cache, a restarted service gets its previous lease back while the token
        // is unchanged. The documented cert setup has one; the Helm charts do not.
        let (login, cache) = match self.tls {
            Some(tls) => (cert(openbao, tls, &role, &token).await?, "cache {}"),
            None if self.method == AgentAuth::Kubernetes => {
                (kubernetes(openbao, &role, &token).await?, "")
            }
            None => (approle(openbao, &role, &token).await?, ""),
        };
        let Login {
            server,
            method,
            mut files,
            provisioned,
        } = login;
        let config = format!(
            r#"vault {{
  {server}
}}
auto_auth {{
  {method}
}}
api_proxy {{
  use_auto_auth_token = true
}}
{cache}
listener "tcp" {{
  address = "0.0.0.0:{AGENT_PORT}"
  tls_disable = true
}}
"#
        );
        files.push(("agent.hcl".to_string(), config.into_bytes()));
        Ok((provisioned, files))
    }
}

/// One login method's part of the Agent configuration.
struct Login {
    /// Settings of the `vault` stanza.
    server: String,
    /// The `method` stanza.
    method: String,
    files: Vec<(String, Vec<u8>)>,
    provisioned: Provisioned,
}

fn plain_server(openbao: &OpenBaoContainer) -> String {
    format!(r#"address = "http://{}:8200""#, openbao.container_name())
}

async fn approle(openbao: &OpenBaoContainer, role: &str, token: &Value) -> Result<Login> {
    openbao.enable_auth("approle", "approle").await?;
    post(openbao, &format!("auth/approle/role/{role}"), token).await?;
    let role_id = openbao.read_role_id("approle", role).await?;
    let secret_id = openbao.create_secret_id("approle", role).await?;
    Ok(Login {
        server: plain_server(openbao),
        method: r#"method "approle" {
    mount_path = "auth/approle"
    config = {
      role_id_file_path = "/fixture/role-id"
      secret_id_file_path = "/fixture/secret-id"
      remove_secret_id_file_after_reading = false
    }
  }"#
        .to_string(),
        files: vec![
            ("role-id".to_string(), role_id.into_bytes()),
            ("secret-id".to_string(), secret_id.into_bytes()),
        ],
        provisioned: Provisioned::default(),
    })
}

async fn cert(openbao: &OpenBaoContainer, tls: Tls, role: &str, token: &Value) -> Result<Login> {
    openbao.enable_auth("cert", "cert").await?;
    let body = merge(token, json!({"certificate": tls.ca}))?;
    post(openbao, &format!("auth/cert/certs/{role}"), &body).await?;
    // Podman's Docker API does not report the address on a user-defined network.
    let address = openbao
        .container()
        .exec(ExecCommand::new(["hostname", "-i"]))
        .await?
        .stdout_to_vec()
        .await?;
    let address = String::from_utf8(address)?
        .split_whitespace()
        .next()
        .context("the server has no address")?
        .parse()?;
    Ok(Login {
        server: format!(
            r#"address = "https://{TLS_NAME}:{TLS_PORT}"
  ca_cert = "/fixture/ca.pem"
  client_cert = "/fixture/client.pem"
  client_key = "/fixture/client.key""#
        ),
        method: format!(
            r#"method "cert" {{
    mount_path = "auth/cert"
    config = {{
      name = "{role}"
      ca_cert = "/fixture/ca.pem"
      client_cert = "/fixture/client.pem"
      client_key = "/fixture/client.key"
    }}
  }}"#
        ),
        files: vec![
            ("ca.pem".to_string(), tls.ca.into_bytes()),
            ("client.pem".to_string(), tls.client.0.into_bytes()),
            ("client.key".to_string(), tls.client.1.into_bytes()),
        ],
        provisioned: Provisioned {
            host: Some((TLS_NAME, address)),
        },
    })
}

async fn kubernetes(openbao: &OpenBaoContainer, role: &str, token: &Value) -> Result<Login> {
    start_reviewer(openbao).await?;
    // OpenBao logs why it refused a Kubernetes login only at this level.
    post(openbao, "sys/loggers", &json!({"level": "debug"})).await?;
    openbao.enable_auth("kubernetes", "kubernetes").await?;
    let config = json!({
        "kubernetes_host": format!("http://127.0.0.1:{REVIEW_PORT}"),
        "disable_local_ca_jwt": true,
        // Required by OpenBao, unused for the plain HTTP stub.
        "kubernetes_ca_cert": certificates()?.ca,
    });
    post(openbao, "auth/kubernetes/config", &config).await?;
    let accounts = json!({
        "bound_service_account_names": ["fixture"],
        "bound_service_account_namespaces": ["fixture"],
    });
    let body = merge(token, accounts)?;
    post(openbao, &format!("auth/kubernetes/role/{role}"), &body).await?;
    Ok(Login {
        server: plain_server(openbao),
        method: format!(
            r#"method "kubernetes" {{
    mount_path = "auth/kubernetes"
    config = {{
      role = "{role}"
      token_path = "/fixture/jwt"
    }}
  }}"#
        ),
        files: vec![("jwt".to_string(), SERVICE_ACCOUNT_JWT.as_bytes().to_vec())],
        provisioned: Provisioned::default(),
    })
}

async fn post(openbao: &OpenBaoContainer, path: &str, body: &Value) -> Result<()> {
    openbao
        .request(
            Method::POST,
            &format!("/v1/{path}"),
            Some(body.clone()),
            None,
        )
        .await
        .map(|_| ())
}

fn merge(base: &Value, extra: Value) -> Result<Value> {
    let Value::Object(fields) = extra else {
        anyhow::bail!("not an object");
    };
    let mut base = base.clone();
    base.as_object_mut()
        .context("not an object")?
        .extend(fields);
    Ok(base)
}

/// A private CA with a server certificate for [`TLS_NAME`] and a client certificate.
fn certificates() -> Result<Tls> {
    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::new(Vec::new())?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_pem = ca.self_signed(&ca_key)?.pem();
    let issuer = Issuer::new(ca, ca_key);
    let issue = |name: &str, usage| -> Result<(String, String)> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![name.to_string()])?;
        params.extended_key_usages = vec![usage];
        Ok((params.signed_by(&key, &issuer)?.pem(), key.serialize_pem()))
    };
    Ok(Tls {
        ca: ca_pem,
        server: issue(TLS_NAME, ExtendedKeyUsagePurpose::ServerAuth)?,
        client: issue("agent.fixture.test", ExtendedKeyUsagePurpose::ClientAuth)?,
    })
}

/// Unsigned synthetic service-account token; the stubbed review vouches for it.
/// Claims: `system:serviceaccount:fixture:fixture` with UID `fixture-uid`.
const SERVICE_ACCOUNT_JWT: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUifQ.eyJpc3MiOiJmaXh0dXJlIiwic3ViIjoic3lzdGVtOnNlcnZpY2VhY2NvdW50OmZpeHR1cmU6Zml4dHVyZSIsImF1ZCI6WyJmaXh0dXJlIl0sImV4cCI6NDEwMjQ0NDgwMCwiaWF0IjoxNzAwMDAwMDAwLCJuYmYiOjE3MDAwMDAwMDAsImt1YmVybmV0ZXMuaW8iOnsibmFtZXNwYWNlIjoiZml4dHVyZSIsInNlcnZpY2VhY2NvdW50Ijp7Im5hbWUiOiJmaXh0dXJlIiwidWlkIjoiZml4dHVyZS11aWQifX19.Zml4dHVyZQ";

/// Reads one request to its end, so closing the connection cannot reset it, then answers.
const REVIEW_SCRIPT: &str = r#"cr=$(printf '\r')
length=0
while IFS= read -r line; do
  line=${line%"$cr"}
  [ -n "$line" ] || break
  case "$line" in [Cc]ontent-[Ll]ength:*) length=${line#*: } ;; esac
done
head -c "$length" >/dev/null
cat /tmp/review-response
"#;

/// Answer every `TokenReview` with success for the fixture account.
///
/// The stub runs inside the server container and listens on its loopback, so a login
/// depends on neither container name resolution nor the container network.
async fn start_reviewer(openbao: &OpenBaoContainer) -> Result<()> {
    let review = json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenReview",
        "status": {
            "authenticated": true,
            "audiences": ["fixture"],
            "user": {
                "username": "system:serviceaccount:fixture:fixture",
                "uid": "fixture-uid",
                "groups": ["system:serviceaccounts", "system:serviceaccounts:fixture"]
            }
        }
    })
    .to_string();
    let response = format!(
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{review}",
        review.len()
    );
    let start = format!(
        r#"set -e
printf '%s' "$1" >/tmp/review-response
printf '%s' "$2" >/tmp/review.sh
nc -lk -s 127.0.0.1 -p {REVIEW_PORT} -e sh /tmp/review.sh </dev/null >/dev/null 2>&1 &
for _ in $(seq 1 50); do
  if wget -q -T 2 -O /dev/null --post-data '{{}}' http://127.0.0.1:{REVIEW_PORT}/; then exit 0; fi
  sleep 0.1
done
exit 1"#
    );
    let mut started = openbao
        .container()
        .exec(ExecCommand::new([
            "sh",
            "-c",
            start.as_str(),
            "sh",
            response.as_str(),
            REVIEW_SCRIPT,
        ]))
        .await?;
    let output = started.stderr_to_vec().await?;
    ensure!(
        started.exit_code().await? == Some(0),
        "the TokenReview stub does not answer: {}",
        String::from_utf8_lossy(&output)
    );
    Ok(())
}
