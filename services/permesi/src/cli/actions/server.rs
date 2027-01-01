use crate::{
    api,
    cli::{commands::auth::FrontendUrls, globals::GlobalArgs},
    openbao,
};
use anyhow::{Context, Result, anyhow};
use secrecy::{ExposeSecret, SecretString};
use service_utils::{database::PoolConfig, openbao::rotate::Login};
use std::time::Duration;
use tracing::{debug, info};
use url::Url;

pub struct Args {
    pub public_limits: service_utils::work_limit::Limits,
    pub protocol_limits: service_utils::work_limit::Limits,

    pub registration: crate::api::handlers::auth::registration::Policy,
    pub(crate) human_check: Option<crate::api::handlers::auth::human_check::Settings>,
    pub(crate) providers: crate::api::handlers::auth::providers::Settings,
    pub email_delivery: api::email::DeliveryConfig,
    pub(crate) metrics_addr: Option<service_utils::metrics_listener::MetricsAddr>,
    pub auth_operations: crate::api::handlers::auth::operations::OperationsConfig,
    pub listen: service_utils::tls::ListenAddr,
    pub socket_path: Option<String>,
    pub dsn: String,
    /// The checked connection the pool makes; `dsn` is kept only to be shown.
    pub database: service_utils::database::ConnectionTarget,
    pub db_pool: PoolConfig,
    pub http: service_utils::http_limits::HttpLimits,
    pub oauth: crate::oauth::config::OAuthConfig,
    pub application_changes: api::mutation::MutationPolicy,
    pub max_machines: crate::oauth::machines::MaxMachines,
    pub public_identity: std::sync::Arc<crate::public_identity::PublicIdentityConfig>,
    pub openbao_url: String,
    pub openbao_target: openbao_client::OpenBaoTarget,
    pub openbao_kubernetes: Option<openbao_client::kubernetes::KubernetesAuth>,
    pub openbao_role_id: Option<String>,
    pub openbao_secret_id: Option<String>,
    pub openbao_wrapped_token: Option<String>,
    pub admission_refresh: Duration,
    pub admission_max_age: Duration,
    pub admission_iat_leeway: i64,
    pub admission_issuer: String,
    pub admission_audience: Option<String>,
    pub tls_pem_bundle: Option<String>,
    pub frontend_urls: FrontendUrls,
    pub cors_allowed_origins: Vec<String>,
    pub email_token_ttl_seconds: i64,
    pub email_resend_cooldown_seconds: i64,
    pub password_reset: Option<api::handlers::auth::ResetWindow>,
    pub session_ttl_seconds: i64,
    pub max_sessions: i64,
    pub known_browser_ttl_seconds: i64,
    pub email_outbox_poll_seconds: u64,
    pub email_outbox_batch_size: usize,
    pub email_outbox_backoff_base_seconds: u64,
    pub email_outbox_backoff_max_seconds: u64,
    pub passkeys: crate::webauthn::PasskeyConfig,
    pub activity_retention: api::handlers::auth::activity::Retention,
    pub mfa_challenge_max_attempts: i32,
    pub mfa_required: bool,
    pub opaque_server_id: String,
    pub opaque_login_ttl_seconds: u64,
    pub opaque_exchange_timeout_ms: i64,
    pub auth_max_pending_states: usize,
    pub auth_rate_limit_window_seconds: i64,
    pub auth_rate_limit_ip_attempts: i64,
    pub auth_rate_limit_account_attempts: i64,
    pub auth_rate_limit_account_total: i64,
    pub auth_rate_limit_longest_block: i64,
    pub platform_admin_ttl_seconds: i64,
    pub platform_recent_auth_seconds: i64,
    pub openbao_kv_mount: String,
    pub openbao_kv_path: String,
    pub openbao_transit_mount: String,
}

/// Formats only settings that are safe in a log. The struct holds the database DSN, the
/// `AppRole` `RoleID` and `SecretID`, a wrapped token and an OpenBao URL that may carry
/// userinfo, so nothing is derived: a field has to be listed here to appear at all.
impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args")
            .field("listen", &format_args!("{}", self.listen))
            .field("socket_path", &self.socket_path)
            .field("openbao_mode", &self.openbao_target.mode())
            .field("tls", &self.tls_pem_bundle.is_some())
            .finish_non_exhaustive()
    }
}

/// Start with Agent, `AppRole`, or the explicitly selected Kubernetes login.
/// Kubernetes token renewal uses the existing fail-closed shutdown; a supervisor
/// restart reads the current JWT and reacquires all credentials, without hot replacement.
/// # Errors
/// Returns an error if OpenBao login fails, DB credentials cannot be fetched, or the server fails to start.
pub async fn execute(args: Args) -> Result<()> {
    configure_tls_paths(&args);

    let issuer = args.admission_issuer.clone();
    let audience = args
        .admission_audience
        .clone()
        .unwrap_or_else(|| "permesi".to_string());
    let openbao_addr =
        openbao_base_url(&args.openbao_url).unwrap_or_else(|_| args.openbao_url.clone());
    log_startup_args(&args, &issuer, &audience, &openbao_addr);

    let openbao_transport = openbao_client::OpenBaoTransport::from_target(
        crate::APP_USER_AGENT,
        args.openbao_target.clone(),
    )?;
    let mut globals = GlobalArgs::new(args.openbao_url.clone(), openbao_transport);
    globals.openbao_transit_mount = args.openbao_transit_mount.clone();

    let token_requested_at = tokio::time::Instant::now();
    if let Some(config) = &args.openbao_kubernetes {
        let (token, lease) = openbao_client::kubernetes::kubernetes_login(
            crate::APP_USER_AGENT,
            &globals.openbao_url,
            config,
        )
        .await?;
        globals.set_token(token);
        globals.set_token_lease(lease, token_requested_at);
    } else if args.openbao_target.is_tcp() {
        let openbao_role_id = args
            .openbao_role_id
            .as_deref()
            .ok_or_else(|| anyhow!("OpenBao role-id is required for TCP mode"))?;
        let login_url = openbao::approle_login_url(&globals.openbao_url)?;
        // If openbao wrapped token try to unwrap, otherwise use secret-id.
        let (openbao_token, lease) = if let Some(wrapped) = &args.openbao_wrapped_token {
            let openbao_session_id = openbao::unwrap(&globals.openbao_url, wrapped).await?;
            openbao::approle_login(&login_url, &openbao_session_id, openbao_role_id).await?
        } else {
            let secret_id = args
                .openbao_secret_id
                .as_deref()
                .ok_or_else(|| anyhow!("OpenBao secret-id is required"))?;
            openbao::approle_login(&login_url, secret_id, openbao_role_id).await?
        };

        globals.set_token(SecretString::from(openbao_token));
        globals.set_token_lease(lease, token_requested_at);
    }

    let admission_verifier = start_admission_verifier(&args, &globals, issuer, audience);

    // Get database username and password from OpenBao
    openbao::database::database_creds(&mut globals)
        .await
        .context("Could not get database username and password")?;

    debug!("Global args: {:?}", globals);

    // The credentials OpenBao issued go onto the connection that was checked at
    // startup; the DSN is not parsed again and cannot supply its own.
    let database = args.database.clone().with_credentials(
        &globals.openbao_db_username,
        globals.openbao_db_password.expose_secret(),
    );

    let app_config = build_app_config(&args, openbao_addr);

    api::new(
        args.listen,
        args.socket_path,
        database,
        &globals,
        admission_verifier,
        app_config,
    )
    .await
}

/// How the running service gets new credentials when OpenBao no longer extends the old ones.
fn openbao_login(args: &Args) -> Login {
    match &args.openbao_kubernetes {
        Some(config) => Login::Kubernetes {
            config: config.clone(),
            user_agent: crate::APP_USER_AGENT,
        },
        None if args.openbao_target.is_tcp() => Login::AppRole,
        None => Login::Agent,
    }
}

/// Start the admission verifier with the operator's settings. It is separate from
/// `execute`, which needs a live OpenBao, so a test can confirm that each setting,
/// the clock-skew allowance in particular, reaches the verifier that judges tokens.
fn start_admission_verifier(
    args: &Args,
    globals: &GlobalArgs,
    issuer: String,
    audience: String,
) -> std::sync::Arc<api::handlers::AdmissionVerifier> {
    api::handlers::AdmissionVerifier::start(
        globals,
        &args.openbao_kv_mount,
        args.admission_refresh,
        args.admission_max_age,
        issuer,
        audience,
        args.admission_iat_leeway,
    )
}

fn build_app_config(args: &Args, openbao_addr: String) -> api::AppConfig {
    let mut auth_config =
        api::handlers::auth::AuthConfig::from_frontend(args.frontend_urls.clone())
            .with_registration(args.registration.clone())
            .with_operations(args.auth_operations.clone())
            .with_cors_allowed_origins(args.cors_allowed_origins.clone())
            .with_email_token_ttl_seconds(args.email_token_ttl_seconds)
            .with_resend_cooldown_seconds(args.email_resend_cooldown_seconds)
            .with_session_ttl_seconds(args.session_ttl_seconds)
            .with_max_sessions(args.max_sessions)
            .with_known_browser_ttl_seconds(args.known_browser_ttl_seconds)
            .with_passkeys(args.passkeys.clone())
            .with_mfa_challenge_max_attempts(args.mfa_challenge_max_attempts)
            .with_mfa_required(args.mfa_required)
            .with_opaque_server_id(args.opaque_server_id.clone())
            .with_opaque_login_ttl_seconds(args.opaque_login_ttl_seconds)
            .with_opaque_exchange_timeout_ms(args.opaque_exchange_timeout_ms)
            .with_auth_max_pending_states(args.auth_max_pending_states)
            .with_rate_limit(
                args.auth_rate_limit_window_seconds,
                args.auth_rate_limit_ip_attempts,
                args.auth_rate_limit_account_attempts,
            )
            .with_rate_limit_account_total(args.auth_rate_limit_account_total)
            .with_rate_limit_longest_block(args.auth_rate_limit_longest_block);

    auth_config.password_reset = args.password_reset;
    auth_config.human_check.clone_from(&args.human_check);
    auth_config.providers.clone_from(&args.providers);
    tracing::info!(
        configured = args.human_check.is_some(),
        "human check on signup, resend and password reset"
    );
    tracing::info!(
        enabled = args.password_reset.is_some(),
        "password reset by email"
    );
    let admin_config = api::handlers::auth::AdminConfig::new(openbao_addr)
        .with_openbao_policy("permesi-operators".to_string())
        .with_admin_ttl_seconds(args.platform_admin_ttl_seconds)
        .with_recent_auth_seconds(args.platform_recent_auth_seconds);

    let email_config = api::email::EmailWorkerConfig::new()
        .with_poll_interval_seconds(args.email_outbox_poll_seconds)
        .with_batch_size(args.email_outbox_batch_size)
        .with_backoff_base_seconds(args.email_outbox_backoff_base_seconds)
        .with_backoff_max_seconds(args.email_outbox_backoff_max_seconds);

    let kv_config = api::OpenBaoKvConfig {
        mount: args.openbao_kv_mount.clone(),
        path: args.openbao_kv_path.clone(),
    };

    api::AppConfig {
        public_limits: args.public_limits,
        protocol_limits: args.protocol_limits,
        auth: auth_config,
        admin: admin_config,
        email: email_config,
        email_delivery: args.email_delivery.clone(),
        activity_retention: args.activity_retention,
        metrics_addr: args.metrics_addr,
        kv: kv_config,
        database: args.db_pool,
        openbao_login: openbao_login(args),
        http: args.http,
        oauth: args.oauth.clone(),
        application_changes: args.application_changes,
        max_machines: args.max_machines,
        public_identity: std::sync::Arc::clone(&args.public_identity),
    }
}

/// Logs the effective configuration once at startup. Addresses are reduced to what is
/// safe to show and credentials appear only as "set" or not: this block is written at
/// `INFO` on every start and is the line operators most often paste into a ticket.
fn log_startup_args(args: &Args, issuer: &str, audience: &str, openbao_addr: &str) {
    let mode = match args.openbao_target {
        openbao_client::OpenBaoTarget::Tcp { .. } => "Direct Access (TCP)",
        openbao_client::OpenBaoTarget::AgentProxy { .. } => "Agent (Sidecar)",
    };

    let listen_addr = if let Some(sock) = &args.socket_path {
        format!("unix:{sock}")
    } else {
        format!("tcp:{}", args.listen)
    };

    let mut entries = vec![
        ("listen", listen_addr),
        ("dsn", service_utils::database::loggable_dsn(&args.dsn)),
        ("db_pool", args.db_pool.to_string()),
        ("http_limits", args.http.to_string()),
        (
            "openbao_url",
            openbao_client::loggable_url(&args.openbao_url),
        ),
        ("openbao_addr", openbao_client::loggable_url(openbao_addr)),
        ("openbao_mode", mode.to_string()),
        (
            "openbao_auth_method",
            if args.openbao_kubernetes.is_some() {
                "kubernetes"
            } else if args.openbao_target.is_tcp() {
                "approle"
            } else {
                "agent"
            }
            .to_string(),
        ),
        (
            "openbao_role_id_set",
            args.openbao_role_id.is_some().to_string(),
        ),
        (
            "openbao_secret_id_set",
            args.openbao_secret_id.is_some().to_string(),
        ),
        (
            "openbao_wrapped_token_set",
            args.openbao_wrapped_token.is_some().to_string(),
        ),
        ("openbao_policy", "permesi-operators".to_string()),
        (
            "tls_pem_bundle",
            args.tls_pem_bundle
                .clone()
                .unwrap_or_else(|| "none".to_string()),
        ),
        ("admission_issuer", issuer.to_string()),
        ("admission_audience", audience.to_string()),
        ("frontend_origin", args.frontend_urls.origin().to_owned()),
        ("cors_allowed_origins", args.cors_allowed_origins.join(", ")),
        (
            "email_token_ttl_seconds",
            args.email_token_ttl_seconds.to_string(),
        ),
        (
            "email_resend_cooldown_seconds",
            args.email_resend_cooldown_seconds.to_string(),
        ),
        ("session_ttl_seconds", args.session_ttl_seconds.to_string()),
        ("max_sessions_per_account", args.max_sessions.to_string()),
        (
            "mfa_challenge_max_attempts",
            args.mfa_challenge_max_attempts.to_string(),
        ),
        (
            "email_outbox_poll_seconds",
            args.email_outbox_poll_seconds.to_string(),
        ),
        (
            "email_outbox_batch_size",
            args.email_outbox_batch_size.to_string(),
        ),
        (
            "email_outbox_backoff_base_seconds",
            args.email_outbox_backoff_base_seconds.to_string(),
        ),
        (
            "email_outbox_backoff_max_seconds",
            args.email_outbox_backoff_max_seconds.to_string(),
        ),
    ];
    entries.extend(auth_startup_entries(args));
    log_entries("Startup configuration", &entries);
}

/// Return non-secret authentication limits for the startup configuration log.
fn auth_startup_entries(args: &Args) -> [(&'static str, String); 11] {
    [
        ("opaque_server_id", args.opaque_server_id.clone()),
        (
            "opaque_login_ttl_seconds",
            args.opaque_login_ttl_seconds.to_string(),
        ),
        (
            "opaque_exchange_timeout_ms",
            args.opaque_exchange_timeout_ms.to_string(),
        ),
        (
            "auth_max_pending_states",
            args.auth_max_pending_states.to_string(),
        ),
        (
            "auth_rate_limit_window_seconds",
            args.auth_rate_limit_window_seconds.to_string(),
        ),
        (
            "auth_rate_limit_ip_attempts",
            args.auth_rate_limit_ip_attempts.to_string(),
        ),
        (
            "auth_rate_limit_account_attempts",
            args.auth_rate_limit_account_attempts.to_string(),
        ),
        (
            "auth_rate_limit_account_total",
            args.auth_rate_limit_account_total.to_string(),
        ),
        (
            "auth_rate_limit_longest_block_seconds",
            args.auth_rate_limit_longest_block.to_string(),
        ),
        (
            "platform_admin_ttl_seconds",
            args.platform_admin_ttl_seconds.to_string(),
        ),
        (
            "platform_recent_auth_seconds",
            args.platform_recent_auth_seconds.to_string(),
        ),
    ]
}

fn log_entries(title: &str, entries: &[(&str, String)]) {
    let max_key_len = entries.iter().map(|(key, _)| key.len()).max().unwrap_or(0);
    let mut message = format!("{}\n\n{title}:", permesi_banner());
    for (key, value) in entries {
        let padding = " ".repeat(max_key_len.saturating_sub(key.len()));
        let _ =
            std::fmt::Write::write_fmt(&mut message, format_args!("\n  {key}:{padding} {value}"));
    }
    info!("{message}");
}

fn short_commit(hash: &str) -> String {
    let trimmed = hash.trim();
    if trimmed.len() > 7 {
        trimmed[..7].to_string()
    } else {
        trimmed.to_string()
    }
}

fn permesi_banner() -> String {
    let short_hash = short_commit(crate::GIT_COMMIT_HASH);
    PERMESI_BANNER.replace(
        "{VERSION}",
        &format!(" - {} - {}", env!("CARGO_PKG_VERSION"), short_hash),
    )
}

const PERMESI_BANNER: &str = r"
   *     *
 *   * *   *
   *  *  *
    \ | /
     \|/
  ----+----  P E R M E S I {VERSION}
     /|\
    / | \
   *  *  *
 *   * *   *
   *     *";

fn openbao_base_url(url: &str) -> Result<String> {
    let parsed = Url::parse(url).context("Invalid OpenBao URL")?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("OpenBao URL missing host"))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("OpenBao URL missing port"))?;
    Ok(format!("{}://{}:{}", parsed.scheme(), host, port))
}

/// Install the inbound HTTPS bundle only when the service uses a TLS listener.
fn configure_tls_paths(args: &Args) {
    if let Some(bundle_path) = &args.tls_pem_bundle {
        crate::tls::set_runtime_paths(crate::tls::TlsPaths::new(bundle_path.into(), None));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Operator overrides must reach the actual production configuration builder.
    #[test]
    fn server_auth_config_preserves_configured_exchange_deadline() -> anyhow::Result<()> {
        let mut args = default_args()?;
        args.opaque_exchange_timeout_ms = 5000;
        let config = build_app_config(&args, "http://localhost:8200".into());
        assert_eq!(config.auth.opaque_exchange_timeout_ms(), 5000);
        Ok(())
    }

    /// `--admission-iat-leeway-seconds` must reach the verifier the server runs with.
    #[tokio::test]
    async fn server_starts_the_admission_verifier_with_the_configured_iat_leeway()
    -> anyhow::Result<()> {
        // Nothing listens here; the verifier's background reader only fails to refresh.
        let url = "http://127.0.0.1:1";
        let transport = openbao_client::OpenBaoTransport::from_target(
            crate::APP_USER_AGENT,
            openbao_client::OpenBaoTarget::parse(url)?,
        )?;
        let globals = GlobalArgs::new(url.to_string(), transport);
        for leeway in [0, 7, 30] {
            let mut args = default_args()?;
            args.admission_iat_leeway = leeway;
            let verifier =
                start_admission_verifier(&args, &globals, "issuer".into(), "audience".into());
            assert_eq!(verifier.iat_leeway_seconds(), leeway);
        }
        Ok(())
    }

    /// The application state is `Debug`. The OpenBao address it holds is the operator's
    /// own text when that could not be reduced to an origin, and must not be printed.
    #[test]
    fn app_config_debug_output_drops_address_credentials() -> anyhow::Result<()> {
        let args = default_args()?;
        for address in [
            "https://bao-user:bao-password@openbao.internal:8200/?bao_token=bao-query-value",
            "https://bao-user:bao-password@openbao.internal:notaport/?bao_token=bao-query-value",
        ] {
            let config = build_app_config(&args, address.to_string());
            let shown = format!("{config:?} {config:#?}");
            for secret in ["bao-user", "bao-password", "bao-query-value", "bao_token"] {
                assert!(!shown.contains(secret), "{secret} in {address}");
            }
        }
        Ok(())
    }

    /// Startup arguments are sometimes formatted in diagnostics and test output; none of
    /// their credentials may come out.
    #[test]
    fn args_debug_output_names_no_credential() -> anyhow::Result<()> {
        let mut args = default_args()?;
        args.dsn = "postgres://dsn-user:dsn-password@db.internal:5432/permesi".to_string();
        args.openbao_url = "https://bao-user:bao-password@openbao.internal:8200".to_string();
        args.openbao_role_id = Some("role-id-value".to_string());
        args.openbao_secret_id = Some("secret-id-value".to_string());
        args.openbao_wrapped_token = Some("wrapped-token-value".to_string());
        let direct = format!("{args:?}");
        let shown = format!(
            "{direct} {:#?}",
            crate::cli::actions::Action::Server(Box::new(args))
        );
        for secret in [
            "dsn-password",
            "dsn-user",
            "db.internal",
            "bao-password",
            "role-id-value",
            "secret-id-value",
            "wrapped-token-value",
        ] {
            assert!(!shown.contains(secret), "{secret}");
        }
        assert!(shown.contains("listen: 8080") && shown.contains(".."));
        Ok(())
    }

    /// The startup block is written at `INFO` on every start. It shows where the service
    /// connects, never a credential: not the DSN password in either position, not the
    /// address's userinfo or query string, and not the `RoleID`.
    #[tokio::test]
    async fn startup_log_names_no_credential() -> anyhow::Result<()> {
        let mut args = default_args()?;
        args.dsn =
            "postgres://dsn-user:dsn-password@db.internal:5432/permesi?password=dsn-query-password"
                .to_string();
        args.openbao_url =
            "https://bao-user:bao-password@openbao.internal:8200/?bao_token=bao-query-value"
                .to_string();
        args.openbao_role_id = Some("role-id-value".to_string());
        args.openbao_secret_id = Some("secret-id-value".to_string());
        args.openbao_wrapped_token = Some("wrapped-token-value".to_string());
        let logs = test_support::logs::capture_until("Startup configuration", || async {
            // Both the resolved address and the fallback used when it cannot be resolved.
            let resolved = openbao_base_url(&args.openbao_url).unwrap_or_default();
            log_startup_args(&args, "issuer", "audience", &resolved);
            log_startup_args(&args, "issuer", "audience", &args.openbao_url);
        })
        .await?;
        assert!(logs.contains("https://openbao.internal:8200"));
        assert!(logs.contains("db.internal:5432/permesi"));
        assert!(logs.contains("openbao_role_id_set"));
        for secret in [
            "dsn-password",
            "dsn-query-password",
            "bao-user",
            "bao-password",
            "bao-query-value",
            "bao_token",
            "role-id-value",
            "secret-id-value",
            "wrapped-token-value",
        ] {
            assert!(!logs.contains(secret), "{secret}");
        }
        Ok(())
    }

    fn default_args() -> anyhow::Result<Args> {
        Ok(Args {
            public_limits: service_utils::work_limit::Limits::new(20, 20, 5)?,
            protocol_limits: service_utils::work_limit::Limits::new(20, 20, 5)?,
            public_identity: std::sync::Arc::new(
                crate::public_identity::PublicIdentityConfig::for_tests(),
            ),
            registration: crate::api::handlers::auth::registration::Policy::default(),
            human_check: None,
            providers: crate::api::handlers::auth::providers::Settings::defaults(),
            email_delivery: api::email::fixtures::delivery(1)?,
            metrics_addr: None,
            listen: service_utils::tls::ListenAddr::new(None, 8080)?,
            socket_path: None,
            dsn: "postgres://user:pass@localhost:5432/db".to_string(),
            database: service_utils::database::ConnectionTarget::parse(
                "postgres://localhost/db",
                false,
            )?,
            db_pool: PoolConfig::new(
                10,
                2,
                std::time::Duration::from_secs(3),
                std::time::Duration::from_mins(10),
                std::time::Duration::from_mins(30),
            )?,
            http: service_utils::http_limits::HttpLimits::new(
                std::time::Duration::from_mins(1),
                std::time::Duration::from_secs(10),
                std::time::Duration::from_secs(20),
            )?,
            openbao_url: "http://localhost:8200".to_string(),
            openbao_target: openbao_client::OpenBaoTarget::Tcp {
                base_url: "http://localhost:8200".to_string(),
            },
            openbao_kubernetes: None,
            openbao_role_id: None,
            openbao_secret_id: None,
            openbao_wrapped_token: None,
            admission_refresh: Duration::from_secs(15),
            admission_max_age: Duration::from_secs(60),
            admission_iat_leeway: 5,
            oauth: crate::oauth::config::OAuthConfig::for_tests(),
            application_changes: api::mutation::MutationPolicy::for_tests(),
            max_machines: crate::oauth::machines::MaxMachines::default(),
            admission_issuer: "https://genesis.permesi.test".to_string(),
            admission_audience: None,
            tls_pem_bundle: None,
            frontend_urls: FrontendUrls::parse("https://permesi.example.com".to_owned())?,
            cors_allowed_origins: vec![],
            email_token_ttl_seconds: 300,
            email_resend_cooldown_seconds: 60,
            password_reset: None,
            session_ttl_seconds: 3600,
            max_sessions: 50,
            known_browser_ttl_seconds: 7_776_000,
            email_outbox_poll_seconds: 10,
            email_outbox_batch_size: 100,
            email_outbox_backoff_base_seconds: 2,
            email_outbox_backoff_max_seconds: 60,
            passkeys: crate::webauthn::PasskeyConfig::new(
                "permesi.example.com".into(),
                "Permesi".into(),
                vec!["https://permesi.example.com".into()],
                std::time::Duration::from_secs(300),
                false,
            )?,
            activity_retention: api::handlers::auth::activity::Retention::from_days(90)?,
            mfa_challenge_max_attempts: crate::cli::commands::DEFAULT_MFA_CHALLENGE_MAX_ATTEMPTS,
            mfa_required: false,
            opaque_server_id: "server-id".to_string(),
            opaque_login_ttl_seconds: 60,
            opaque_exchange_timeout_ms: 1000,
            auth_max_pending_states: 1_000,
            auth_operations: crate::api::handlers::auth::operations::OperationsConfig::defaults(),
            auth_rate_limit_window_seconds: 600,
            auth_rate_limit_ip_attempts: 100,
            auth_rate_limit_account_attempts: 10,
            auth_rate_limit_account_total: 50,
            auth_rate_limit_longest_block: 14_400,
            platform_admin_ttl_seconds: 3600,
            platform_recent_auth_seconds: 60,
            openbao_kv_mount: "kv".to_string(),
            openbao_kv_path: "config".to_string(),
            openbao_transit_mount: "transit/permesi".to_string(),
        })
    }

    #[test]
    fn test_tls_mode_sets_tls_paths() -> anyhow::Result<()> {
        let mut args = default_args()?;
        args.tls_pem_bundle = Some("/tmp/bundle.pem".to_string());

        configure_tls_paths(&args);

        let paths = crate::tls::runtime_paths();
        assert!(paths.is_ok(), "TLS paths should be configured in TLS mode");
        Ok(())
    }
}
