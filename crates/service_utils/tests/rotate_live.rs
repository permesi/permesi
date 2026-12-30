//! Credentials replaced under traffic, against a real `OpenBao` and `PostgreSQL`.
//!
//! The limits are seconds instead of hours. Several workers use the pool without a pause,
//! some inside transactions, while logins end and new ones take over. Any failed statement
//! fails the test: that is what replacing credentials instead of restarting promises.

use anyhow::{Context, Result, ensure};
use openbao_client::{OpenBaoTarget, OpenBaoTransport, kubernetes::KubernetesAuth};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use service_utils::{
    database::{ConnectionTarget, Logins, PoolConfig},
    globals::GlobalArgs,
    openbao::{
        database::database_creds,
        renew::ShutdownSignal,
        rotate::{Login, Rotation, keep},
    },
};
use sqlx::{Connection, PgConnection, PgPool};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use test_support::{
    TestNetwork,
    openbao::{DatabaseConfig, OpenBaoContainer},
    postgres::PostgresContainer,
    runtime,
};
use tokio::{sync::mpsc, task::JoinSet, time::timeout};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

const RENEWING: &str = r#"
path "auth/token/renew-self" { capabilities = ["update"] }
path "database/creds/genesis" { capabilities = ["read"] }
path "sys/leases/renew" { capabilities = ["update"] }
"#;
/// `OpenBao` refuses to renew a Kubernetes login once the pod's first token has expired.
const NOT_RENEWING: &str = r#"
path "database/creds/genesis" { capabilities = ["read"] }
path "sys/leases/renew" { capabilities = ["update"] }
"#;

struct Fixture {
    openbao: OpenBaoContainer,
    postgres: PostgresContainer,
    _network: TestNetwork,
}

impl Fixture {
    /// `OpenBao` issues database logins of this TTL and maximum age.
    async fn start(ttl: &str, max_ttl: &str) -> Result<Self> {
        runtime::ensure_container_runtime()?;
        let network = TestNetwork::new("rotate-live");
        let (postgres, openbao) = tokio::try_join!(
            PostgresContainer::start(network.name()),
            OpenBaoContainer::start(network.name())
        )?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        openbao.write_policy("renewing", RENEWING).await?;
        openbao.write_policy("not-renewing", NOT_RENEWING).await?;
        openbao
            .enable_secrets_engine("database", "database")
            .await?;
        let (_, password) = postgres.bootstrap_owner_passwords();
        openbao
            .configure_database_connection(
                "genesis",
                &DatabaseConfig::new(
                    postgres.openbao_connection_url_for_db("genesis"),
                    "openbao_genesis",
                    password,
                    vec!["genesis".to_string()],
                ),
            )
            .await?;
        let fixture = Self {
            openbao,
            postgres,
            _network: network,
        };
        fixture.issue_logins(ttl, max_ttl, "LOGIN").await?;
        Ok(fixture)
    }

    /// Change what `OpenBao` issues from now on; `attribute` is `LOGIN` or `NOLOGIN`.
    async fn issue_logins(&self, ttl: &str, max_ttl: &str, attribute: &str) -> Result<()> {
        self.openbao
            .create_database_role_with_revocation(
                "genesis",
                "genesis",
                &[
                    format!(r#"CREATE ROLE "{{{{name}}}}" WITH {attribute} PASSWORD '{{{{password}}}}' VALID UNTIL '{{{{expiration}}}}';"#),
                    r#"GRANT genesis_runtime TO "{{name}}";"#.to_string(),
                ],
                &[
                    "SELECT pg_terminate_backend(pg_stat_activity.pid) FROM pg_stat_activity WHERE pg_stat_activity.usename = '{{name}}';".to_string(),
                    r#"REVOKE genesis_runtime FROM "{{name}}";"#.to_string(),
                    r#"DROP ROLE IF EXISTS "{{name}}";"#.to_string(),
                ],
                ttl,
                max_ttl,
            )
            .await
    }

    /// Database logins `OpenBao` created and has not dropped.
    async fn logins(&self) -> Result<Vec<String>> {
        let mut admin = PgConnection::connect(&self.postgres.admin_dsn()).await?;
        Ok(
            sqlx::query_scalar("SELECT rolname::text FROM pg_roles WHERE rolname LIKE 'v-%'")
                .fetch_all(&mut admin)
                .await?,
        )
    }

    /// Start as a service does, with `token` from its first login. `origin` answers the next.
    async fn service(
        &self,
        token: String,
        seconds: u64,
        login: Login,
        origin: &str,
    ) -> Result<Service> {
        let transport = OpenBaoTransport::from_target(
            "rotate-live-test",
            OpenBaoTarget::parse(self.openbao.base_url())?,
        )?;
        let mut globals = GlobalArgs::new(origin.to_string(), transport);
        globals.set_token(SecretString::from(token));
        globals.set_token_lease(seconds, tokio::time::Instant::now());
        database_creds(&mut globals, "genesis").await?;
        let target = ConnectionTarget::parse(
            &format!(
                "postgres://127.0.0.1:{}/genesis?sslmode=disable",
                self.postgres.host_port()
            ),
            false,
        )?
        .with_credentials(
            &globals.openbao_db_username,
            globals.openbao_db_password.expose_secret(),
        );
        let logins = Logins::default();
        let pool = PoolConfig::new(
            4,
            2,
            Duration::from_secs(2),
            Duration::from_secs(30),
            Duration::from_mins(5),
        )?
        .connect_with_logins(target, "rotate-live", &logins)
        .await?;
        let (tx, signals) = mpsc::unbounded_channel();
        keep(
            &globals,
            tx,
            Rotation {
                login,
                database_role: "genesis",
                pool: pool.clone(),
                logins: logins.clone(),
            },
        )?;
        Ok(Service {
            globals,
            pool,
            logins,
            signals,
        })
    }

    async fn login_exists(&self, user: &str) -> Result<bool> {
        let mut admin = PgConnection::connect(&self.postgres.admin_dsn()).await?;
        Ok(
            sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_roles WHERE rolname=$1)")
                .bind(user)
                .fetch_one(&mut admin)
                .await?,
        )
    }
}

struct Service {
    globals: GlobalArgs,
    pool: PgPool,
    logins: Logins,
    signals: mpsc::UnboundedReceiver<ShutdownSignal>,
}

impl Service {
    /// Use the pool without a pause for `time`, and return the database logins it used.
    async fn work(&mut self, time: Duration) -> Result<BTreeSet<String>> {
        let users = Arc::new(Mutex::new(BTreeSet::new()));
        let end = tokio::time::Instant::now() + time;
        let mut workers = JoinSet::new();
        for worker in 0..6 {
            let (pool, users) = (self.pool.clone(), Arc::clone(&users));
            workers.spawn(async move {
                while tokio::time::Instant::now() < end {
                    let user: String = if worker % 2 == 0 {
                        sqlx::query_scalar("SELECT current_user::text")
                            .fetch_one(&pool)
                            .await?
                    } else {
                        let mut transaction = service_utils::database::begin(&pool).await?;
                        sqlx::query("SELECT pg_sleep(0.3)")
                            .execute(&mut *transaction)
                            .await?;
                        let user = sqlx::query_scalar("SELECT current_user::text")
                            .fetch_one(&mut *transaction)
                            .await?;
                        transaction.commit().await?;
                        user
                    };
                    users
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(user);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                anyhow::Ok(())
            });
        }
        while let Some(worker) = workers.join_next().await {
            worker?.context("a statement failed while credentials changed")?;
        }
        if let Ok(signal) = self.signals.try_recv() {
            anyhow::bail!("the service was asked to restart: {signal}");
        }
        let users = users.lock().unwrap_or_else(PoisonError::into_inner).clone();
        Ok(users)
    }
}

/// The pod's token file and the answer to each login with it.
struct Kubernetes {
    server: MockServer,
    jwt: PathBuf,
}

impl Kubernetes {
    async fn start(answer: ResponseTemplate) -> Result<Self> {
        let server = MockServer::start().await;
        Mock::given(path("/v1/auth/kubernetes/login"))
            .respond_with(answer)
            .mount(&server)
            .await;
        let jwt = std::env::temp_dir().join(format!("rotate-live-{}", uuid::Uuid::new_v4()));
        std::fs::write(&jwt, "header.payload.signature")?;
        Ok(Self { server, jwt })
    }

    fn login(&self) -> Login {
        Login::Kubernetes {
            config: KubernetesAuth {
                mount: "kubernetes".to_string(),
                role: "genesis".to_string(),
                token_path: self.jwt.clone(),
            },
            user_agent: "rotate-live-test",
        }
    }
}

impl Drop for Kubernetes {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.jwt);
    }
}

/// `AppRole` signs in once. Its token lasts while it is renewed, and only the database login
/// changes when it reaches its maximum age, here twice.
#[tokio::test]
async fn database_login_changes_without_a_failed_statement() -> Result<()> {
    let fixture = Fixture::start("12s", "30s").await?;
    let token = fixture.openbao.create_token(&["renewing"], "20s").await?;
    let mut service = fixture
        .service(
            token.clone(),
            20,
            Login::AppRole,
            fixture.openbao.base_url(),
        )
        .await?;
    let first = service.globals.openbao_db_username.clone();

    let users = service.work(Duration::from_secs(66)).await?;

    ensure!(
        users.contains(&first) && users.len() >= 3,
        "logins: {}",
        users.len()
    );
    ensure!(
        !fixture.login_exists(&first).await?,
        "the first login is still there"
    );
    ensure!(
        service.globals.openbao_token.current().expose_secret() == token,
        "the token must stay, nothing can follow it"
    );
    Ok(())
}

/// A Kubernetes login that can no longer be renewed is followed by another one, and every
/// holder of the token gets the new one.
#[tokio::test]
async fn kubernetes_login_is_repeated_when_renewing_is_refused() -> Result<()> {
    let fixture = Fixture::start("60s", "10m").await?;
    let next = fixture.openbao.create_token(&["renewing"], "5m").await?;
    let kubernetes = Kubernetes::start(ResponseTemplate::new(200).set_body_json(json!({
        "auth": {"client_token": next, "lease_duration": 300, "renewable": true}
    })))
    .await?;
    let first = fixture
        .openbao
        .create_token(&["not-renewing"], "30s")
        .await?;
    let mut service = fixture
        .service(first, 30, kubernetes.login(), &kubernetes.server.uri())
        .await?;
    let user = service.globals.openbao_db_username.clone();

    // Longer than the first token lives; its database login ends with it.
    let users = service.work(Duration::from_secs(40)).await?;

    ensure!(users.len() == 2, "expected two logins, got {}", users.len());
    ensure!(
        !fixture.login_exists(&user).await?,
        "the login outlived its token"
    );
    ensure!(
        service.globals.openbao_token.current().expose_secret() == next,
        "the shared token was not replaced"
    );
    Ok(())
}

/// Without new credentials the service still asks for the restart while the old ones work.
#[tokio::test]
async fn refused_login_ends_in_a_restart_while_the_old_one_works() -> Result<()> {
    let fixture = Fixture::start("60s", "10m").await?;
    let kubernetes = Kubernetes::start(ResponseTemplate::new(403)).await?;
    let first = fixture
        .openbao
        .create_token(&["not-renewing"], "20s")
        .await?;
    let mut service = fixture
        .service(
            first.clone(),
            20,
            kubernetes.login(),
            &kubernetes.server.uri(),
        )
        .await?;

    let signal = timeout(Duration::from_secs(20), service.signals.recv())
        .await
        .context("no restart was requested before the token ended")?
        .context("the renewal ended silently")?;

    ensure!(
        matches!(signal, ShutdownSignal::TokenRenewalFailed(Some(_))),
        "{signal}"
    );
    let asked = kubernetes.server.received_requests().await;
    ensure!(
        asked.is_some_and(|requests| !requests.is_empty()),
        "the service never tried to log in again"
    );
    let user: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&service.pool)
        .await?;
    ensure!(user == service.globals.openbao_db_username);
    ensure!(service.globals.openbao_token.current().expose_secret() == first);
    Ok(())
}

/// A database that refuses the new login must not make every attempt ask for another one.
/// The service keeps the login it got and uses it as soon as it works.
#[tokio::test]
async fn refused_database_login_is_tried_again_instead_of_replaced() -> Result<()> {
    let fixture = Fixture::start("60s", "10m").await?;
    let next = fixture.openbao.create_token(&["renewing"], "5m").await?;
    let kubernetes = Kubernetes::start(ResponseTemplate::new(200).set_body_json(json!({
        "auth": {"client_token": next, "lease_duration": 300, "renewable": true}
    })))
    .await?;
    let first = fixture
        .openbao
        .create_token(&["not-renewing"], "80s")
        .await?;
    let mut service = fixture
        .service(
            first.clone(),
            80,
            kubernetes.login(),
            &kubernetes.server.uri(),
        )
        .await?;
    let user = service.globals.openbao_db_username.clone();
    fixture.issue_logins("60s", "10m", "NOLOGIN").await?;

    // The token is due after about 20 s and the restart after 40 s. The attempts to replace it
    // begin about 5 s after the first refusal and follow each other closely at first.
    let users = service.work(Duration::from_secs(29)).await?;
    ensure!(
        users == BTreeSet::from([user.clone()]),
        "an unusable login was used"
    );
    ensure!(service.globals.openbao_token.current().expose_secret() == first);
    let issued: Vec<_> = fixture
        .logins()
        .await?
        .into_iter()
        .filter(|login| *login != user)
        .collect();
    let [waiting] = issued.as_slice() else {
        anyhow::bail!("expected one new login, got {}", issued.len());
    };
    let asked = kubernetes.server.received_requests().await.map(|r| r.len());
    ensure!(asked == Some(1), "asked for {asked:?} OpenBao logins");

    let mut admin = PgConnection::connect(&fixture.postgres.admin_dsn()).await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"ALTER ROLE "{waiting}" LOGIN"#
    )))
    .execute(&mut admin)
    .await?;
    let users = service.work(Duration::from_secs(9)).await?;
    ensure!(users.contains(waiting), "the login was not tried again");
    ensure!(service.globals.openbao_token.current().expose_secret() == next);
    Ok(())
}

/// The pool reads its login before it connects. A connection that began with the old login
/// and is ready only after the switch must not be handed out.
#[tokio::test]
async fn connection_opened_with_the_replaced_login_is_refused() -> Result<()> {
    let fixture = Fixture::start("5m", "10m").await?;
    let token = fixture.openbao.create_token(&["renewing"], "5m").await?;
    let service = fixture
        .service(token, 300, Login::AppRole, fixture.openbao.base_url())
        .await?;
    let old = service.pool.connect_options();
    let mut next = service.globals.clone();
    database_creds(&mut next, "genesis").await?;
    let busy = service.pool.acquire().await?;
    service
        .logins
        .replace(
            &service.pool,
            &next.openbao_db_username,
            &next.openbao_db_password,
        )
        .await?;
    let user = || sqlx::query_scalar::<_, String>("SELECT session_user::text");
    // No connection of the old login is handed out from the first moment on.
    let mut held = service.pool.acquire().await?;
    ensure!(user().fetch_one(&mut *held).await? == next.openbao_db_username);

    // What a slow connection attempt would still do.
    let current = service.pool.connect_options();
    service.pool.set_connect_options((*old).clone());
    let refused = service.pool.acquire().await;
    ensure!(
        matches!(refused, Err(sqlx::Error::PoolTimedOut)),
        "a connection of the replaced login was handed out"
    );
    service.pool.set_connect_options((*current).clone());
    drop((busy, held));
    ensure!(user().fetch_one(&service.pool).await? == next.openbao_db_username);
    Ok(())
}
