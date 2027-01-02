//! Fresh PostgreSQL schemas and OpenBao `AppRoles` for actual service binaries.
//!
//! Flow Overview: create labeled containers, wait for local readiness, apply the
//! repository schemas, bootstrap least-privilege dynamic database roles and fresh
//! OPAQUE/key material. No fixture user, application access entry, session or grant is inserted.

use crate::{
    error::{Failure, Result, Safe, check},
    files::PrivateDir,
    podman::Podman,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, PgPool};
use std::time::Duration;
use test_support::{
    database_name::once_resolved,
    mailpit::{self, MailpitCapture},
};
use uuid::Uuid;

pub const POSTGRES_IMAGE: &str = "docker.io/library/postgres:19.0";
pub const OPENBAO_IMAGE: &str = "docker.io/openbao/openbao:2.7.4";
/// Cache lifetime used by every fixture replica during rotation checks.
pub const JWKS_CACHE_SECONDS: u64 = 2;
const REJECTED: &str = "OpenBao rejected isolated bootstrap configuration.";
/// OpenBao itself waits ten seconds or more for a resolver that doesn't answer.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);
const GENESIS_SQL: &str = include_str!("../../../db/sql/01_genesis.sql");
const GENESIS_CLIENT_SQL: &str = include_str!("../../../db/sql/seed_test_client.sql");
const PERMESI_SQL: &str = include_str!("../../../db/sql/02_permesi.sql");
const OWNERSHIP_SQL: &str = include_str!("../../../db/sql/bootstrap_ownership.sql");
const GENESIS_PARTITION_SQL: &str = include_str!("../../../db/sql/partitioning.sql");
const VERIFY_SQL: &str = include_str!("../../../db/sql/verify_permesi.sql");

/// Dynamic service credentials never implement Debug or Serialize.
pub struct AppRole {
    pub role: String,
    pub secret: String,
}

/// Only the owned stack's endpoint/credentials can be constructed by this bootstrap.
pub struct Infrastructure {
    openbao: OpenBao,
    pub permesi_dsn: String,
    pub genesis_dsn: String,
    pub admin_dsn: String,
    pub pool: PgPool,
    pub openbao_url: String,
    pub permesi_role: AppRole,
    pub genesis_role: AppRole,
    pub mail: MailpitCapture,
    pub smtp_port: u16,
}

impl Infrastructure {
    /// Provisions a fresh database and OpenBao; every asynchronous failure is scrubbed at this boundary.
    pub async fn start(
        engine: &mut Podman,
        files: &PrivateDir,
        ready_seconds: u64,
    ) -> Result<Self> {
        let password = Uuid::new_v4().simple().to_string();
        let root_token = random()?;
        let postgres_env = files.write(
            "postgres.env",
            format!("POSTGRES_PASSWORD={password}\n").as_bytes(),
        )?;
        let (postgres_name, pg_ports) = engine
            .container("postgres", POSTGRES_IMAGE, &postgres_env, &[5432])
            .await?;
        let openbao_env = files.write(
            "openbao.env",
            format!("BAO_DEV_ROOT_TOKEN_ID={root_token}\nBAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200\n")
                .as_bytes(),
        )?;
        let (_, openbao_ports) = engine
            .container("openbao", OPENBAO_IMAGE, &openbao_env, &[8200])
            .await?;
        let ([pg_port], [openbao_port]) = (pg_ports.as_slice(), openbao_ports.as_slice()) else {
            return Err(Failure::infrastructure(
                "Missing database or OpenBao listener.",
            ));
        };
        let mail_env = files.write(
            "mailpit.env",
            mailpit::OPTIONS
                .map(|(key, value)| format!("{key}={value}\n"))
                .concat()
                .as_bytes(),
        )?;
        let (_, mail_ports) = engine
            .container(
                "mailpit",
                &mailpit::image_ref(),
                &mail_env,
                &[mailpit::SMTP_PORT, mailpit::API_PORT],
            )
            .await?;
        let [smtp_port, mail_port] = mail_ports.as_slice() else {
            return Err(Failure::infrastructure("Missing private mail listeners."));
        };
        let mail = MailpitCapture::connect(*mail_port)
            .await
            .safe("Mail capture did not become ready.")?;
        let genesis_admin =
            format!("postgres://postgres:{password}@127.0.0.1:{pg_port}/postgres?sslmode=disable");
        let mut connection = wait_postgres(&genesis_admin, ready_seconds).await?;
        let (genesis_password, openbao_password) =
            bootstrap_service_schemas(&mut connection, &password, *pg_port).await?;
        let admin_dsn =
            format!("postgres://postgres:{password}@127.0.0.1:{pg_port}/permesi?sslmode=disable");
        let pool = PgPool::connect(&admin_dsn)
            .await
            .safe("Cannot open isolated assertion pool.")?;
        let verification_dsn = format!(
            "postgres://openbao_permesi:{openbao_password}@127.0.0.1:{pg_port}/permesi?sslmode=disable"
        );
        let mut verification = PgConnection::connect(&verification_dsn)
            .await
            .safe("Cannot connect to schema verification.")?;
        test_support::sql::execute_script(&mut verification, "verify_permesi.sql", VERIFY_SQL)
            .await
            .safe("Canonical runtime grants violate schema protections.")?;
        let openbao_base = format!("http://127.0.0.1:{openbao_port}");
        let openbao = OpenBao {
            base: openbao_base.clone(),
            token: root_token,
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()
                .safe("Cannot configure OpenBao bootstrap client.")?,
        };
        openbao.ready(ready_seconds).await?;
        let (genesis_role, permesi_role) = openbao
            .bootstrap(&postgres_name, &genesis_password, &openbao_password)
            .await?;
        Ok(Self {
            openbao,
            permesi_dsn: format!("postgres://127.0.0.1:{pg_port}/permesi?sslmode=disable"),
            genesis_dsn: format!("postgres://127.0.0.1:{pg_port}/genesis?sslmode=disable"),
            admin_dsn,
            pool,
            openbao_url: format!("{openbao_base}/v1/auth/approle/login"),
            permesi_role,
            genesis_role,
            mail,
            smtp_port: *smtp_port,
        })
    }

    /// Where a program of this run finds the owned OpenBao.
    pub fn openbao_address(&self) -> &str {
        &self.openbao.base
    }

    /// Configures the owned OpenBao as its administrator, for a case with a secret of its own.
    pub async fn openbao(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        self.openbao.request(method, path, body).await
    }

    /// Rotates only this run's newly provisioned key; production endpoints cannot be supplied.
    pub async fn rotate_oidc_key(&self) -> Result<()> {
        self.openbao
            .post("transit/permesi/keys/oidc-signing/rotate", json!({}))
            .await?;
        Ok(())
    }

    /// Fault injection changes only the owned runtime policy's signing path, preserving renewals.
    pub async fn signing_allowed(&self, allowed: bool) -> Result<()> {
        let path = "sys/policies/acl/permesi";
        let existing = self
            .openbao
            .request(reqwest::Method::GET, path, None)
            .await?;
        let policy = existing
            .pointer("/data/policy")
            .and_then(Value::as_str)
            .ok_or_else(|| Failure::harness("Missing isolated policy."))?;
        let from = if allowed {
            "path \"transit/permesi/sign/oidc-signing\" { capabilities=[\"deny\"] }"
        } else {
            "path \"transit/permesi/sign/oidc-signing\" { capabilities=[\"update\"] }"
        };
        let to = if allowed {
            "path \"transit/permesi/sign/oidc-signing\" { capabilities=[\"update\"] }"
        } else {
            "path \"transit/permesi/sign/oidc-signing\" { capabilities=[\"deny\"] }"
        };
        check(
            policy.matches(from).count() == 1,
            "Unexpected isolated signing policy.",
        )?;
        self.openbao
            .request(
                reqwest::Method::PUT,
                path,
                Some(json!({"policy":policy.replace(from,to)})),
            )
            .await?;
        Ok(())
    }
}

/// Applies the canonical schemas and ownership checks as the non-superuser service owners.
/// Only this run's new databases and roles are accepted; no existing stack is adopted.
async fn bootstrap_service_schemas(
    connection: &mut PgConnection,
    password: &str,
    pg_port: u16,
) -> Result<(String, String)> {
    let openbao_password = Uuid::new_v4().simple().to_string();
    let genesis_password = Uuid::new_v4().simple().to_string();
    for (database, owner, runtime, owner_password) in [
        (
            "genesis",
            "openbao_genesis",
            "genesis_runtime",
            &genesis_password,
        ),
        (
            "permesi",
            "openbao_permesi",
            "permesi_runtime",
            &openbao_password,
        ),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {owner} WITH LOGIN PASSWORD '{owner_password}' CREATEROLE;
                 ALTER ROLE {owner} SET createrole_self_grant = 'inherit';
                 CREATE ROLE {runtime} NOLOGIN;
                 GRANT {runtime} TO {owner} WITH ADMIN OPTION;"
        )))
        .execute(&mut *connection)
        .await
        .safe("Cannot bootstrap owned database roles.")?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {database} OWNER {owner}"
        )))
        .execute(&mut *connection)
        .await
        .safe("Cannot create owned service database.")?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "REVOKE ALL ON DATABASE {database} FROM PUBLIC"
        )))
        .execute(&mut *connection)
        .await
        .safe("Cannot restrict service database access.")?;
        let dsn = format!(
            "postgres://postgres:{password}@127.0.0.1:{pg_port}/{database}?sslmode=disable"
        );
        let mut schema = PgConnection::connect(&dsn)
            .await
            .safe("Cannot connect to owned service database.")?;
        ownership_pass(&mut schema).await?;
        apply_owned_schema(database, owner, owner_password, pg_port).await?;
        ownership_pass(&mut schema).await?;
    }
    Ok((genesis_password, openbao_password))
}

/// Catalog-only administrator passes pin lookup before touching owner-controlled databases.
async fn ownership_pass(connection: &mut PgConnection) -> Result<()> {
    sqlx::raw_sql("BEGIN; SET LOCAL search_path = pg_catalog, pg_temp;")
        .execute(&mut *connection)
        .await
        .safe("Cannot start ownership transaction.")?;
    test_support::sql::execute_script(connection, "bootstrap ownership", OWNERSHIP_SQL)
        .await
        .safe("Cannot verify non-superuser ownership.")?;
    sqlx::query("COMMIT")
        .execute(connection)
        .await
        .safe("Cannot commit ownership transaction.")?;
    Ok(())
}

/// Application schemas run in an actual owner login; RESET ROLE cannot restore an administrator.
async fn apply_owned_schema(database: &str, owner: &str, password: &str, port: u16) -> Result<()> {
    let dsn = format!("postgres://{owner}:{password}@127.0.0.1:{port}/{database}?sslmode=disable");
    let mut schema = PgConnection::connect(&dsn)
        .await
        .safe("Cannot authenticate schema owner.")?;
    sqlx::raw_sql("BEGIN; SET LOCAL search_path = public, pg_temp;")
        .execute(&mut schema)
        .await
        .safe("Cannot start owner schema transaction.")?;
    if database == "genesis" {
        for (label, sql) in [
            ("01_genesis.sql", GENESIS_SQL),
            ("partitioning.sql", GENESIS_PARTITION_SQL),
            ("seed_test_client.sql", GENESIS_CLIENT_SQL),
        ] {
            test_support::sql::execute_script(&mut schema, label, sql)
                .await
                .safe("Cannot apply owned Genesis schema.")?;
        }
    } else {
        test_support::sql::execute_script(&mut schema, "02_permesi.sql", PERMESI_SQL)
            .await
            .safe("Cannot apply owned Permesi schema.")?;
    }
    sqlx::query("COMMIT")
        .execute(&mut schema)
        .await
        .safe("Cannot commit owner schema transaction.")?;
    Ok(())
}

/// Uses OS entropy only; fixture seed cannot influence passwords, PKCE, CA keys or OpenBao seeds.
pub fn random() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).safe("Operating-system entropy is unavailable.")?;
    Ok(STANDARD.encode(bytes))
}

/// Retries only dependency readiness; authentication and scenario mutations are never retried.
async fn wait_postgres(dsn: &str, seconds: u64) -> Result<PgConnection> {
    tokio::time::timeout(Duration::from_secs(seconds), async {
        loop {
            if let Ok(connection) = PgConnection::connect(dsn).await {
                return connection;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .safe("Isolated PostgreSQL did not become ready.")
}

struct OpenBao {
    base: String,
    token: String,
    client: reqwest::Client,
}
impl OpenBao {
    /// Configures fresh signing and database authority for only the owned containers.
    async fn bootstrap(
        &self,
        postgres_name: &str,
        password: &str,
        openbao_password: &str,
    ) -> Result<(AppRole, AppRole)> {
        self.request(reqwest::Method::DELETE, "sys/mounts/secret", None)
            .await?;
        self.post(
            "sys/mounts/secret/permesi",
            json!({"type":"kv","options":{"version":"2"}}),
        )
        .await?;
        self.post("sys/auth/approle", json!({"type":"approle"}))
            .await?;
        self.post("sys/mounts/database", json!({"type":"database"}))
            .await?;
        for (mount, key, kind) in [
            ("transit/genesis", "genesis-signing", "ed25519"),
            ("transit/permesi", "totp", "chacha20-poly1305"),
        ] {
            self.post(&format!("sys/mounts/{mount}"), json!({"type":"transit"}))
                .await?;
            self.post(&format!("{mount}/keys/{key}"), json!({"type":kind}))
                .await?;
        }
        let metadata = self
            .request(
                reqwest::Method::GET,
                "transit/genesis/keys/genesis-signing",
                None,
            )
            .await?;
        let public = metadata
            .pointer("/data/keys/1/public_key")
            .and_then(Value::as_str)
            .ok_or_else(|| Failure::infrastructure("Genesis fixture has no Ed25519 public key"))?;
        self.post(
            "secret/permesi/data/admission-authority",
            json!({"options":{"cas":0},"data":{"minimum_version":1,"keys":{"1":public}}}),
        )
        .await?;
        self.post(
            "transit/permesi/keys/oidc-signing",
            json!({"type":"rsa-2048"}),
        )
        .await?;
        self.post(
            "secret/permesi/data/config",
            json!({"data":{"opaque_server_seed":random()?, "mfa_recovery_pepper":random()?}}),
        )
        .await?;
        self.post(
            "secret/permesi/data/email-outbox",
            json!({"data":{"active_kid":"scenario","keys":{"scenario":random()?}}}),
        )
        .await?;
        self.database("genesis", postgres_name, "genesis", "openbao_genesis", password, json!([
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
            "GRANT genesis_runtime TO \"{{name}}\";"
        ])).await?;
        self.database("permesi", postgres_name, "permesi", "openbao_permesi", openbao_password, json!([
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';", "GRANT permesi_runtime TO \"{{name}}\";"
        ])).await?;
        let genesis_role = self.role("genesis", "path \"transit/genesis/keys/genesis-signing\" { capabilities=[\"read\"] }\npath \"transit/genesis/sign/genesis-signing\" { capabilities=[\"update\"] }").await?;
        let permesi_role = self.role("permesi", "path \"secret/permesi/data/admission-authority\" { capabilities=[\"read\"] }\npath \"secret/permesi/data/config\" { capabilities=[\"read\"] }\npath \"secret/permesi/data/email-outbox\" { capabilities=[\"read\"] }\npath \"transit/permesi/keys/oidc-signing\" { capabilities=[\"read\"] }\npath \"transit/permesi/sign/oidc-signing\" { capabilities=[\"update\"] }\npath \"transit/permesi/datakey/plaintext/totp\" { capabilities=[\"update\"] }\npath \"transit/permesi/decrypt/totp\" { capabilities=[\"update\"] }").await?;
        Ok((genesis_role, permesi_role))
    }

    /// Waits for the owned dev OpenBao without printing its token or response body.
    async fn ready(&self, seconds: u64) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(seconds), async {
            loop {
                if let Ok(response) = self
                    .client
                    .get(format!("{}/v1/sys/health", self.base))
                    .send()
                    .await
                    && response.status().is_success()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .safe("Isolated OpenBao did not become ready.")
    }
    /// Sends a fixed bootstrap path; externally generated error values are discarded.
    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        self.request(reqwest::Method::POST, path, Some(body)).await
    }
    /// Reads only the isolated OpenBao; response values remain private, never report inputs.
    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        let mut request = self
            .client
            .request(method, format!("{}/v1/{path}", self.base))
            .header("X-Vault-Token", &self.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .safe("OpenBao bootstrap request failed.")?;
        check(response.status().is_success(), REJECTED)?;
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            Ok(Value::Null)
        } else {
            response
                .json()
                .await
                .safe("Invalid OpenBao bootstrap response.")
        }
    }
    /// OpenBao connects to the database at once, so this waits until it can look up `host`. Its answer
    /// only decides about another try and is then discarded.
    async fn database_config(&self, name: &str, host: &str, config: &Value) -> Result<()> {
        let url = format!("{}/v1/database/config/{name}", self.base);
        let answer = |(_, answer): &(Failure, String)| answer.clone();
        once_resolved(host, answer, || async {
            let failed = |_| {
                let failure = Failure::infrastructure("OpenBao bootstrap request failed.");
                (failure, String::new())
            };
            let response = self
                .client
                .post(&url)
                .timeout(LOOKUP_TIMEOUT)
                .header("X-Vault-Token", &self.token)
                .json(config)
                .send()
                .await
                .map_err(failed)?;
            if response.status().is_success() {
                return Ok(());
            }
            let answer = response.text().await.map_err(failed)?;
            Err((Failure::assertion(REJECTED), answer))
        })
        .await
        .map_err(|(failure, _)| failure)
    }
    /// Creates a least-privilege dynamic role against the owned database container, with explicit revocation.
    async fn database(
        &self,
        name: &str,
        host: &str,
        db: &str,
        user: &str,
        password: &str,
        statements: Value,
    ) -> Result<()> {
        let config = json!({"plugin_name":"postgresql-database-plugin", "allowed_roles":[name], "connection_url":format!("postgresql://{{{{username}}}}:{{{{password}}}}@{host}:5432/{db}?sslmode=disable"), "username":user,"password":password});
        self.database_config(name, host, &config).await?;
        self.post(&format!("database/roles/{name}"), json!({"db_name":name,"creation_statements":statements,"revocation_statements":["SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='{{name}}';", format!("REASSIGN OWNED BY \"{{{{name}}}}\" TO \"{user}\";"),"DROP OWNED BY \"{{name}}\";","DROP ROLE IF EXISTS \"{{name}}\";"], "default_ttl":"1h","max_ttl":"4h"})).await?;
        Ok(())
    }
    /// Issues a fresh `AppRole` secret; service children receive it in their private environment.
    async fn role(&self, name: &str, extra: &str) -> Result<AppRole> {
        let policy = format!(
            "path \"database/creds/{name}\" {{ capabilities=[\"read\"] }}\npath \"auth/token/renew-self\" {{ capabilities=[\"update\"] }}\npath \"sys/leases/renew\" {{ capabilities=[\"update\"] }}\n{extra}"
        );
        self.request(
            reqwest::Method::PUT,
            &format!("sys/policies/acl/{name}"),
            Some(json!({"policy":policy})),
        )
        .await?;
        self.post(
            &format!("auth/approle/role/{name}"),
            json!({"token_policies":[name],"token_ttl":"1h","token_max_ttl":"4h"}),
        )
        .await?;
        let role = self
            .request(
                reqwest::Method::GET,
                &format!("auth/approle/role/{name}/role-id"),
                None,
            )
            .await?;
        let secret = self
            .post(&format!("auth/approle/role/{name}/secret-id"), json!({}))
            .await?;
        Ok(AppRole {
            role: field(&role, "role_id")?,
            secret: field(&secret, "secret_id")?,
        })
    }
}

/// Extracts known OpenBao data keys without formatting the secret-bearing response on failure.
fn field(value: &Value, name: &str) -> Result<String> {
    value
        .get("data")
        .and_then(|data| data.get(name))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Failure::infrastructure("OpenBao response omitted required credentials."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode, routing::post};
    use std::sync::{Arc, Mutex};

    /// Configures a database at a server that gives these answers in turn and then agrees. Returns the
    /// result and how many requests came.
    async fn configured(answers: &[&str]) -> Result<(Result<()>, usize)> {
        let answers: Vec<String> = answers.iter().map(ToString::to_string).collect();
        let tries = Arc::new(Mutex::new(0_usize));
        let seen = tries.clone();
        let handler = post(move || {
            let answer = seen.lock().ok().and_then(|mut seen| {
                let answer = answers.get(*seen).cloned();
                *seen += 1;
                answer
            });
            async move {
                answer.map_or((StatusCode::NO_CONTENT, String::new()), |answer| {
                    let body = json!({"errors":[answer]}).to_string();
                    (StatusCode::BAD_REQUEST, body)
                })
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .safe("Cannot bind the OpenBao stand-in.")?;
        let address = listener
            .local_addr()
            .safe("The OpenBao stand-in has no address.")?;
        let router = Router::new().route("/v1/database/config/permesi", handler);
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let openbao = OpenBao {
            base: format!("http://{address}"),
            token: "synthetic".to_string(),
            client: reqwest::Client::new(),
        };
        let result = openbao
            .database_config("permesi", "postgres-1", &json!({}))
            .await;
        server.abort();
        let tries = tries.lock().map(|tries| *tries);
        Ok((result, tries.safe("The OpenBao stand-in failed.")?))
    }

    #[tokio::test]
    async fn database_config_waits_until_the_database_has_a_name() -> Result<()> {
        let (result, tries) = configured(&[
            "hostname resolving error: lookup postgres-1 on 10.89.0.1:53: server misbehaving",
            "hostname resolving error: lookup postgres-1 on 10.89.0.1:53: no such host",
        ])
        .await?;
        result?;
        check(tries == 3, "The configuration was not tried again.")
    }

    #[tokio::test]
    async fn database_config_fails_at_once_on_other_errors() -> Result<()> {
        for answer in [
            "dial error: dial tcp 10.89.0.2:5432: i/o timeout",
            "FATAL: password authentication failed for user",
            "lookup another-name on 10.89.0.1:53: server misbehaving",
        ] {
            let (result, tries) = configured(&[answer]).await?;
            let message = result.err().map(|failure| failure.message);
            check(message == Some(REJECTED), "The refusal was lost.")?;
            check(tries == 1, "A refusal was tried again.")?;
        }
        Ok(())
    }
}
