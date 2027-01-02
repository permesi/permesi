//! HTTP API router and server lifecycle for Permesi.
//!
//! `new` loads configuration secrets from OpenBao, connects the PostgreSQL pool,
//! builds the per-module state (auth, admin, TOTP, `WebAuthn`), and serves the
//! router over TLS or a Unix socket until a shutdown is requested.
//!
//! Flow Overview:
//! 1) Start the OpenBao token/lease renewers, which send a `ShutdownSignal` when
//!    renewal fails so the process fails closed.
//! 2) Build state and the public router, then start the email outbox worker
//!    and, when configured, serve telemetry on its own loopback listener.
//! 3) Serve until SIGTERM/SIGINT or a fail-closed signal starts a drain bounded
//!    by `shutdown::DRAIN_TIMEOUT`.
//! 4) Cancel the email worker and bound its drain before closing PostgreSQL.
//!    A delivery interrupted after claim commit leaves a durable lease that another
//!    worker can recover on expiry; network delivery never holds a SQL transaction.
//!
//! A platform-requested stop returns `Ok` (clean exit); a fail-closed stop
//! returns an error so the supervisor restarts the process with fresh OpenBao
//! credentials.

use crate::{
    api::handlers::{auth, health, root},
    cli::globals::GlobalArgs,
    openbao, tls,
    totp::{DekManager, TotpService},
    webauthn::{PasskeyService, SecurityKeyService},
};
use anyhow::{Context, Result, anyhow};
use axum::{
    Router,
    http::{
        HeaderName, Method,
        header::{AUTHORIZATION, CONTENT_TYPE},
    },
    routing::{get, options},
};
use service_utils::{
    api_error,
    database::{Logins, PoolConfig},
    openbao::rotate::{self, Login, Rotation},
    request_id, shutdown,
};
use std::{future::IntoFuture, sync::Arc, time::Duration};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::info;
use url::Url;
use utoipa_axum::router::OpenApiRouter;
// Keep these internal to the crate while allowing CLI/server wiring to reference them.
pub(crate) mod email;
pub(crate) mod handlers;
pub(crate) mod metrics;
// OpenAPI router wiring and route registration live in openapi.rs.
mod avatar_host;
mod browser;
mod ingress;
pub mod mutation;
mod openapi;
mod request_limits;
mod state;
pub(crate) mod timestamp;
mod traffic;

#[doc(hidden)]
pub use email::external_smtp_smoke;
pub use openapi::openapi;
pub use state::AppState;

/// Build the API router with all documented routes registered.
///
/// The router still needs its [`AppState`]; `build_router` supplies it with `with_state`.
#[must_use]
pub fn router() -> OpenApiRouter<AppState> {
    openapi::api_router()
}

/// Installs error fallbacks before privacy policy so unsupported methods cannot bypass it.
/// No response may be cached unless its handler says so; admin metadata never.
pub(crate) fn with_response_policy<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    api_error::with_error_envelope(router)
        .layer(axum::middleware::map_response(handlers::prevent_cache))
}

/// Configuration for OpenBao KV-v2 configuration secrets.
#[derive(Debug, Clone)]
pub struct OpenBaoKvConfig {
    /// Mount path of the KV-v2 engine.
    pub mount: String,
    /// Path to the configuration secret.
    pub path: String,
}

/// Comprehensive application configuration.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub public_limits: service_utils::work_limit::Limits,
    pub protocol_limits: service_utils::work_limit::Limits,
    /// Auth module configuration.
    pub auth: auth::AuthConfig,
    /// Admin module configuration.
    pub admin: auth::AdminConfig,
    /// Email module configuration.
    pub email: email::EmailWorkerConfig,
    /// Explicit outbox/SMTP transport with bounded durable claims.
    pub(crate) email_delivery: email::DeliveryConfig,
    /// How long sign-in activity and its IP addresses are kept.
    pub activity_retention: auth::activity::Retention,
    /// Where Prometheus reads the metrics; never part of the public router.
    pub(crate) metrics_addr: Option<service_utils::metrics_listener::MetricsAddr>,
    /// OpenBao KV module configuration.
    pub kv: OpenBaoKvConfig,
    /// PostgreSQL pool shape shared by handlers and the email outbox worker.
    pub database: PoolConfig,
    /// How to get new OpenBao credentials while running.
    pub openbao_login: Login,
    /// Request, header-read and shutdown-drain deadlines.
    pub http: service_utils::http_limits::HttpLimits,
    /// Opt-in OAuth issuer and bounded transaction lifetimes.
    pub oauth: crate::oauth::config::OAuthConfig,
    /// Deadlines of application changes, independent of OAuth protocol configuration.
    pub application_changes: mutation::MutationPolicy,
    /// How many machines one application may have.
    pub max_machines: crate::oauth::machines::MaxMachines,
    /// Public identity profiles and universal avatar configuration.
    pub public_identity: Arc<crate::public_identity::PublicIdentityConfig>,
}

/// Require a usable OIDC signing key, and the issuer the
/// applications in this database were created for.
async fn init_oauth(
    config: &crate::oauth::config::OAuthConfig,
    globals: &GlobalArgs,
    pool: &sqlx::PgPool,
) -> Result<Arc<crate::oauth::oidc::OAuthState>> {
    crate::oauth::application::verify_issuer(pool, &config.issuer).await?;
    let oauth_state = Arc::new(crate::oauth::oidc::OAuthState::new(config.clone(), globals));
    oauth_state
        .jwks()
        .await
        .context("OIDC signing key is unavailable or invalid")?;

    Ok(oauth_state)
}

/// Connect the pool and keep the OpenBao credentials behind it valid. `shutdown` gets a signal
/// when only a restart can still do that.
async fn open_database(
    config: &AppConfig,
    database: service_utils::database::ConnectionTarget,
    globals: &GlobalArgs,
    shutdown: mpsc::UnboundedSender<openbao::renew::ShutdownSignal>,
) -> Result<sqlx::PgPool> {
    let logins = Logins::default();
    let pool = config
        .database
        .connect_with_logins(database, env!("CARGO_PKG_NAME"), &logins)
        .await?;
    rotate::keep(
        globals,
        shutdown,
        Rotation {
            login: config.openbao_login.clone(),
            database_role: "permesi",
            pool: pool.clone(),
            logins,
        },
    )?;
    Ok(pool)
}

/// Start the server
/// # Errors
/// Return error if failed to start the server
pub async fn new(
    listen: tls::ListenAddr,
    socket_path: Option<String>,
    database: service_utils::database::ConnectionTarget,
    globals: &GlobalArgs,
    admission: Arc<handlers::AdmissionVerifier>,
    mut config: AppConfig,
) -> Result<()> {
    let (shutdown_tx, rx) = mpsc::unbounded_channel();

    // Resolve SMTP and avatar bucket credentials before the pool opens and renewal starts.
    let pool = Box::pin(async {
        let (mail, mount) = (&mut config.email_delivery, &config.kv.mount);
        mail.load_smtp_credentials(globals, mount).await?;
        let identity = &config.public_identity;
        config.public_identity = Arc::new(identity.load_avatar_credentials(globals, mount).await?);
        if let Some(check) = &mut config.auth.human_check {
            check.load_secret(globals, mount).await?;
        }
        open_database(&config, database, globals, shutdown_tx.clone()).await
    })
    .await?;

    let secrets = openbao::kv::read_config_secrets(globals, &config.kv.mount, &config.kv.path)
        .await
        .context("Failed to load configuration secrets from OpenBao")?;

    let (mail_keys, email_metrics) = Box::pin(initialize_mail(globals, &pool, &mut config)).await?;
    let auth_state = build_auth_state(&config, &pool, &secrets, globals)?;
    let admin_state = Arc::new(
        auth::AdminState::new(
            config.admin.clone(),
            pool.clone(),
            globals.openbao_transport.clone(),
        )
        .context("Failed to initialize admin state")?,
    );

    let totp_service = initialize_totp(globals, &pool).await?;
    handlers::public_profile::schema::verify_schema(&pool).await?;
    auth::activity::verify_schema(&pool).await?;

    // Initialize Security Keys (WebAuthn)
    let security_key_service =
        init_security_key_service(&config.auth, pool.clone(), &secrets.opaque_server_seed)?;

    // Initialize Passkeys (preview mode supported via env)
    let passkey_service =
        init_passkey_service(&config.auth, pool.clone(), &secrets.opaque_server_seed)?;

    let observation =
        service_utils::health::Observation::monitor(pool.clone(), shutdown_tx.clone(), || async {
            true
        });
    let requests = service_utils::http_metrics::HttpMetrics::new("permesi");
    let traffic = traffic::Traffic::new(
        Arc::clone(&requests),
        Arc::clone(&admission),
        observation.clone(),
        pool.options().get_max_connections(),
    );
    let state = AppState {
        requests: Arc::clone(&requests),
        request_limits: request_limits::RequestLimits::new(
            config.public_limits,
            config.protocol_limits,
        )?,
        public_identity_budget: shared_budget(config.protocol_limits),
        avatar_storage_budget: avatar_budget(config.protocol_limits),
        avatar_mutation_budget: avatar_budget(config.protocol_limits),
        management_budget: shared_budget(config.protocol_limits),
        machine_budgets: request_limits::MachineBudgets::new(config.protocol_limits)?,
        observation,
        traffic,
        application_changes: config.application_changes,
        max_machines: config.max_machines,
        oauth: init_oauth(&config.oauth, globals, &pool).await?,
        auth: auth_state,
        admin: admin_state,
        admission,
        shutdown: shutdown_tx,
        pool: pool.clone(),
        totp: totp_service,
        security_keys: Arc::new(security_key_service),
        passkeys: Arc::new(passkey_service),
        public_identity: Arc::clone(&config.public_identity),
    };
    let app = build_router(&state, config.http)?;

    let workers = CancellationToken::new();
    let _stop_workers = workers.clone().drop_guard();
    follow_operator_settings(&state, &workers).await?;

    // Only SMTP consumes durable claims. The listener never waits on the relay.
    let avatar_worker = handlers::public_profile::spawn_avatar_cleanup_worker(
        pool.clone(),
        config.public_identity,
        workers.child_token(),
    );
    let others = spawn_workers(&state, config.activity_retention, &workers)?;
    let email_worker = email::spawn_outbox_worker(
        pool.clone(),
        config.email_delivery,
        config.email,
        mail_keys,
        Arc::clone(&email_metrics),
        workers.child_token(),
    )?;

    let operations = state.auth.config().operations().clone();
    let iam = serve_iam(app, socket_path, listen, rx, config.http, operations);
    serve_with_workers(
        metrics::Listener::new(config.metrics_addr, &pool, &email_metrics, requests),
        iam,
        workers,
        email_worker,
        avatar_worker,
        others,
    )
    .await
}

fn build_auth_state(
    config: &AppConfig,
    pool: &sqlx::PgPool,
    secrets: &openbao::kv::ConfigSecrets,
    globals: &GlobalArgs,
) -> Result<Arc<auth::AuthState>> {
    let auth_config = &config.auth;
    let providers = auth::providers::Providers::new(
        config.oauth.issuer.clone(),
        auth_config.providers.clone(),
        globals.clone(),
        auth::SubjectKey::derive(&secrets.opaque_server_seed)?,
    )?;
    let opaque_state = auth::OpaqueState::from_seed(
        secrets.opaque_server_seed,
        auth_config.opaque_server_id().to_string(),
        Duration::from_secs(auth_config.opaque_login_ttl_seconds()),
        auth_config.auth_max_pending_states(),
    );
    let mfa_config = initialize_mfa(
        auth_config.mfa_required(),
        secrets.mfa_recovery_pepper.clone(),
    )?;
    let human_check = auth_config
        .human_check
        .as_ref()
        .map(|check| {
            auth::human_check::HumanCheck::new(check, auth_config.cors_allowed_origins(), pool)
        })
        .transpose()?;
    let state = auth::AuthState::new(
        auth_config.clone(),
        opaque_state,
        Arc::new(auth::RateLimiter::postgres(
            pool.clone(),
            auth::RateLimitConfig::new(
                auth_config.rate_limit_window_seconds(),
                auth_config.rate_limit_ip_attempts(),
                auth_config.rate_limit_account_attempts(),
            )
            .with_account_total(auth_config.rate_limit_account_total())
            .with_longest_block(auth_config.rate_limit_longest_block()),
            auth::SubjectKey::derive(&secrets.opaque_server_seed)?,
        )),
        mfa_config,
    );
    Ok(Arc::new(
        state
            .with_human_check(human_check)
            .with_providers(providers),
    ))
}

/// Workers that run whatever the configuration says, with the name to log when one won't stop.
type Workers = [(&'static str, JoinHandle<()>); 3];

/// Start the traffic, activity retention and logout workers after validating their inputs.
fn spawn_workers(
    state: &AppState,
    retention: auth::activity::Retention,
    stop: &CancellationToken,
) -> Result<Workers> {
    let logout = crate::oauth::logout::Courier::new(state.pool.clone(), Arc::clone(&state.oauth))?;
    let activity =
        auth::activity::spawn_purge_worker(state.pool.clone(), retention, stop.child_token());
    let traffic = Arc::clone(&state.traffic).spawn(Arc::clone(&state.admin), stop.child_token());
    Ok([
        ("sign-in activity cleanup", activity),
        ("sign-out messages", logout.spawn(stop.child_token())),
        ("traffic history", traffic),
    ])
}

/// Read operator settings before the first request and keep them fresh until shutdown.
async fn follow_operator_settings(state: &AppState, workers: &CancellationToken) -> Result<()> {
    Arc::clone(&state.request_limits)
        .start(&state.pool, workers)
        .await?;
    auth::network_bans::start(&state.pool, Arc::clone(&state.auth), workers).await?;
    auth::human_check::start(&state.pool, Arc::clone(&state.auth), workers).await
}

async fn serve_with_workers(
    metrics: metrics::Listener<'_>,
    iam: impl std::future::Future<Output = Result<()>>,
    workers: CancellationToken,
    email_worker: JoinHandle<()>,
    avatar_worker: Option<JoinHandle<()>>,
    others: Workers,
) -> Result<()> {
    let served = metrics.serve_alongside(iam, workers, email_worker, avatar_worker, others);
    Box::pin(served).await
}

async fn serve_iam(
    app: Router,
    socket_path: Option<String>,
    listen: tls::ListenAddr,
    rx: mpsc::UnboundedReceiver<openbao::renew::ShutdownSignal>,
    http: service_utils::http_limits::HttpLimits,
    operations: auth::operations::OperationsConfig,
) -> Result<()> {
    match socket_path {
        Some(path) => serve_socket(app, path, rx, http.drain_timeout()).await,
        None => serve_tls(app, listen, rx, http, operations).await,
    }
}

/// A replica without its cached TOTP key could not enrol or verify until restart.
/// Require the key before reporting service readiness.
async fn initialize_totp(globals: &GlobalArgs, pool: &sqlx::PgPool) -> Result<TotpService> {
    let dek_manager = DekManager::new(globals.clone());
    dek_manager
        .init(pool)
        .await
        .context("Failed to initialize TOTP DEK manager")?;
    Ok(TotpService::new(
        dek_manager,
        pool.clone(),
        "Permesi".to_string(),
    ))
}

/// Required MFA fails closed before startup if recovery configuration is unavailable.
fn initialize_mfa(required: bool, pepper: Vec<u8>) -> Result<auth::mfa::MfaConfig> {
    let mfa_config = auth::mfa::MfaConfig::new()
        .with_required(required)
        .with_recovery_pepper(Arc::from(pepper));

    if mfa_config.required() && mfa_config.recovery_pepper().is_none() {
        return Err(anyhow!(
            "MFA is required but recovery pepper is missing from OpenBao configuration"
        ));
    }

    Ok(mfa_config)
}

/// The revision `db/sql/02_permesi.sql` records. Raise both with the first schema change after
/// a release.
const SCHEMA_REVISION: i32 = 12;

/// Refuses a database that lacks what this version writes to. Otherwise the service would
/// report ready and then fail every application change, user deletion and avatar upload.
async fn check_schema(pool: &sqlx::PgPool) -> Result<()> {
    let current: bool = sqlx::query_scalar(
        "SELECT COALESCE(has_table_privilege(to_regclass('public.application_audit_log'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.user_deletion_audit_log'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.user_profile_audit_log'),'INSERT'),false)
            AND EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.auth_rate_limits')
                AND contype='c' AND pg_get_constraintdef(oid) LIKE '%machine_token_client%')
            AND EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.platform_operator_audit_log')
                AND contype='c' AND pg_get_constraintdef(oid) LIKE '%untrust_passkey%')
            AND EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.email_outbox')
                AND contype='c' AND pg_get_constraintdef(oid) LIKE '%security_notice%')
            AND EXISTS (SELECT FROM pg_trigger WHERE tgrelid=to_regclass('public.email_outbox')
                AND tgname='email_history' AND tgenabled IN ('O','A'))
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.users')
                AND attname='opaque_registration_record' AND NOT attnotnull)
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.sign_in_activity')
                AND attname='country' AND NOT attisdropped)
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.auth_rate_limits')
                AND attname='blocked_until' AND NOT attisdropped)
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.identity_providers')
                AND attname='address' AND NOT attisdropped)
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.user_sessions')
                AND attname='local_auth_at' AND NOT attisdropped)
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.user_sessions')
                AND attname='proved_at' AND NOT attisdropped)
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.totp_credentials')
                AND attname='locked_until' AND NOT attisdropped)
            AND EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('public.user_avatars')
                AND contype='c' AND pg_get_constraintdef(oid) LIKE '%image/webp%')
            AND COALESCE(has_table_privilege(to_regclass('public.schema_revisions'),'SELECT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.user_public_keys'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.human_check_events'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.email_registration_events'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.network_bans'),'SELECT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.network_limits'),'SELECT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.network_blocks'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.identity_provider_audit_log'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.user_identities'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.provider_exchanges'),'DELETE'),false)
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.provider_exchanges')
                AND attname='human' AND NOT attisdropped)
            AND COALESCE(has_table_privilege(to_regclass('public.user_origins'),'INSERT'),false)
            AND COALESCE(has_table_privilege(to_regclass('public.entry_rules'),'INSERT'),false)
            AND EXISTS (SELECT FROM pg_attribute WHERE attrelid=to_regclass('public.oauth_clients')
                AND attname='auth_method' AND attnotnull AND NOT attisdropped)
            AND COALESCE(has_table_privilege(to_regclass('public.application_machine_secrets'),'INSERT'),false)
            AND COALESCE(has_function_privilege(to_regprocedure('public.end_lost_entry(uuid,bigint)'),'EXECUTE'),false)",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        current,
        "the database schema is older than this version: stop Permesi and apply db/sql/upgrade_permesi.sql, or db/sql/02_permesi.sql if the database is still empty"
    );
    let revision: Option<i32> = sqlx::query_scalar("SELECT max(revision) FROM schema_revisions")
        .fetch_one(pool)
        .await?;
    anyhow::ensure!(
        revision >= Some(SCHEMA_REVISION),
        "the database schema has revision {}, this version needs {SCHEMA_REVISION}: stop Permesi and apply db/sql/upgrade_permesi.sql",
        revision.map_or_else(|| "none".to_owned(), |revision| revision.to_string())
    );
    Ok(())
}

/// Validate the mail key ring and capacity policy and share telemetry before starting mail I/O.
async fn initialize_mail(
    globals: &GlobalArgs,
    pool: &sqlx::PgPool,
    config: &mut AppConfig,
) -> Result<(
    Arc<email::payload::KeyRing>,
    Arc<email::metrics::EmailMetrics>,
)> {
    let mail_keys = Arc::new(openbao::kv::read_mail_keys(globals, &config.kv.mount).await?);
    config.auth.mail_writer = Some(config.email_delivery.writer(Arc::clone(&mail_keys)));
    // First, so that an older database gets the message that names the upgrade.
    check_schema(pool).await?;
    config.email_delivery.initialize(pool).await?;
    let metrics = Arc::new(email::metrics::EmailMetrics::default());
    config.auth.email_metrics = Some(Arc::clone(&metrics));
    Ok((mail_keys, metrics))
}

/// The default deadlines, for tests that build the served router.
#[cfg(test)]
pub(crate) fn test_http_limits() -> Result<service_utils::http_limits::HttpLimits> {
    service_utils::http_limits::HttpLimits::new(
        Duration::from_mins(1),
        Duration::from_secs(10),
        Duration::from_secs(20),
    )
}

/// Assemble the served router: documented routes, `/`, `OPTIONS /health`, the JSON
/// error envelope, CORS, shared state, and request correlation (outermost, so every
/// response carries it).
///
/// With a dedicated avatar origin, public images move to their own router, chosen by the
/// requested host.
fn build_router(state: &AppState, http: service_utils::http_limits::HttpLimits) -> Result<Router> {
    let allowed_origins = frontend_origins(state.auth.config().cors_allowed_origins())?;
    let boundary = std::sync::Arc::new(browser::Boundary::new(
        allowed_origins.clone(),
        state.auth.config().session_cookie_secure(),
    ));
    let cors = CorsLayer::new()
        .allow_headers([
            CONTENT_TYPE,
            AUTHORIZATION,
            HeaderName::from_static("x-permesi-zero-token"),
        ])
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        // Browsers navigate to the authorization pages; no script may read them (RFC 9700).
        .allow_origin(AllowOrigin::predicate(move |origin, request| {
            allowed_origins
                .iter()
                .any(|allowed| origin == allowed.as_str())
                && !request.uri.path().starts_with("/authorize")
        }))
        // Tells the console how long to wait after a refusal.
        .expose_headers([
            axum::http::header::RETRY_AFTER,
            auth::network_limits::RAISABLE,
        ])
        .allow_credentials(true)
        .max_age(Duration::from_hours(24));

    // Build the router from OpenAPI-wired routes, then extend it with non-doc routes like `/` and
    // preflight-only `OPTIONS /health`. The spec stays in openapi.rs for the `openapi` binary.
    let serve_main = |routes: OpenApiRouter<AppState>| {
        let (routes, _openapi) = routes.split_for_parts();
        let routes = routes
            .route("/", get(root::root))
            .route("/health", options(health::health));
        serve_routes(
            routes,
            state,
            http,
            Some(cors),
            std::sync::Arc::clone(&boundary),
        )
    };
    let Some(avatar_origin) = state.public_identity.avatar_origin().cloned() else {
        return Ok(serve_main(router()));
    };
    // Images carry their own wildcard CORS headers; the credentialed policy stays on main.
    let (avatar_routes, _openapi) = openapi::public_avatar_routes().split_for_parts();
    let avatars = serve_routes(
        avatar_routes,
        state,
        http,
        None,
        std::sync::Arc::clone(&boundary),
    );
    Ok(avatar_host::split(
        avatar_origin,
        serve_main(openapi::main_router()),
        avatars,
        &state.requests,
    ))
}

/// Wrap routes in the policies every served surface needs: work budgets, the request
/// deadline, the JSON error envelope, the browser boundary, verified client addresses,
/// request correlation and the request metrics.
fn serve_routes(
    routes: Router<AppState>,
    state: &AppState,
    http: service_utils::http_limits::HttpLimits,
    cors: Option<CorsLayer>,
    boundary: std::sync::Arc<browser::Boundary>,
) -> Router {
    // The request deadline sits inside the envelope, so its `503` is a JSON error too.
    // Bodies are complete before a work slot is taken; the later route layer runs first.
    let readers = std::sync::Arc::new(ingress::BodyReaders::new(
        openapi::MAX_JSON_BODY_BYTES,
        state.oauth.config.tokens.max_body_bytes,
        http.header_read_timeout(),
    ));
    let routes = routes
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            limit_public_work,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            readers,
            ingress::read_body_first,
        ));
    let bounded = http.bound_requests(routes).layer(axum::middleware::from_fn(
        handlers::token::deadline_response,
    ));
    let mut routes = with_response_policy(bounded).layer(axum::middleware::from_fn_with_state(
        std::sync::Arc::clone(&state.auth),
        auth::network_bans::refuse_banned,
    ));
    // Error responses get the JSON envelope inside CORS, so browsers can read them.
    if let Some(cors) = cors {
        routes = routes.layer(cors);
    }
    let app = routes
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            boundary,
            browser::enforce,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.auth.config().operations().clone(),
            auth::operations::verified_peer,
        ));
    state
        .requests
        .observe(request_id::with_request_correlation(app))
}

/// The OAuth endpoints and the session checks around them. They have their own work budget and
/// their own places for reading bodies. It authorizes nothing.
fn is_protocol_route(path: &str) -> bool {
    matches!(
        path,
        "/token"
            | "/revoke"
            | "/introspect"
            | "/userinfo"
            | "/jwks.json"
            | "/.well-known/jwks.json"
            | "/.well-known/openid-configuration"
            | "/.well-known/oauth-authorization-server"
            | "/v1/auth/session"
            | "/v1/auth/logout"
            | "/authorize"
            | "/authorize/resume"
            | "/authorize/consent"
            | "/v1/auth/authorization-provider"
            | "/v1/auth/authorization"
            | "/v1/auth/authorization/decline"
    )
}

/// Routes required to complete local or provider sign-in and reopen the operator console.
fn is_sign_in_route(path: &str) -> bool {
    matches!(
        path,
        "/v1/auth/settings"
            | "/v1/auth/authorization-provider"
            | "/v1/auth/authorization"
            | "/v1/auth/authorization/decline"
            | "/v1/auth/session"
            | "/v1/auth/logout"
            | "/v1/auth/opaque/login/start"
            | "/v1/auth/opaque/login/finish"
            | "/v1/auth/passkey/login/start"
            | "/v1/auth/passkey/login/finish"
            | "/v1/auth/providers"
            | "/v1/auth/provider/{provider}/login"
            | "/v1/auth/provider/{provider}/callback"
            | "/v1/auth/opaque/reauth/start"
            | "/v1/auth/opaque/reauth/finish"
            | "/v1/auth/passkey/reauth/start"
            | "/v1/auth/passkey/reauth/finish"
    ) || path.starts_with("/v1/auth/mfa/")
}

/// The budget of a `/token` request that a machine sends for itself. One with a secret in the form is
/// answered here: it is refused whatever the secret is, and programs that send it do so right after
/// a first try, so it must not cost them the places or the attempts of a good request.
fn machine_budget<'a>(
    state: &'a AppState,
    path: &str,
    request: &axum::extract::Request,
) -> Result<Option<&'a service_utils::work_limit::Budget>, axum::response::Response> {
    let form = request
        .extensions()
        .get::<handlers::token::TokenForm>()
        .filter(|form| path == "/token" && form.is_machine());
    let Some(form) = form else {
        return Ok(None);
    };
    let budgets = state.machine_budgets.as_ref();
    let Some(refusal) = form.secret_in_form() else {
        return Ok(Some(&budgets.work));
    };
    let client = ingress::client_address(request.headers());
    Err(match budgets.secret_in_form.enter_for(client) {
        Some(_) => refusal,
        None => handlers::token::limited_response(),
    })
}

fn shared_budget(
    limits: service_utils::work_limit::Limits,
) -> Arc<service_utils::work_limit::Budget> {
    Arc::new(service_utils::work_limit::Budget::new(limits))
}

/// Reading and writing images depends on the image storage and can take long, so a request that
/// finds every place taken is refused at once.
fn avatar_budget(
    limits: service_utils::work_limit::Limits,
) -> Arc<service_utils::work_limit::Budget> {
    shared_budget(limits.without_waiting())
}

/// Shed work before invoking handlers, acquiring a database connection or signing.
/// Route selection uses the router's matched path, independent of caller headers. One client
/// network gets only its share of a budget, so a flood from it leaves the others working.
/// When only the places are taken, the request may wait a moment. The request deadline ends that
/// wait too, and usually so does a caller that goes away, because both drop this future.
async fn limit_public_work(
    axum::extract::State(state): axum::extract::State<AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use crate::oauth::{machines::grant, tokens::TokenError};
    use axum::response::IntoResponse;
    let path = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or("", |p| p.as_str());
    let machine = match machine_budget(&state, path, &request) {
        Ok(machine) => machine,
        Err(refused) => return refused,
    };
    let budget = match path {
        _ if let Some(budget) = machine => budget,
        "/live" | "/ready" | "/health" | "/" => return next.run(request).await,
        _ if is_protocol_route(path) => &state.request_limits.protocol,
        // Separate authenticated owner avatar mutations (/v1/me/avatar) from anonymous
        // public avatar delivery (/a/*) so public reads cannot block owner uploads/deletions,
        // and neither can starve management or public profile budgets.
        "/v1/me/avatar" => state.avatar_mutation_budget.as_ref(),
        _ if path.starts_with("/a/") => state.avatar_storage_budget.as_ref(),
        _ if [
            "/v1/admin",
            "/v1/auth/admin",
            "/v1/me",
            "/v1/applications",
            "/v1/users",
        ]
        .iter()
        .any(|prefix| {
            path == *prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|tail| tail.starts_with('/'))
        }) =>
        {
            state.management_budget.as_ref()
        }
        handlers::public_profile::keys::KEY_FILE_ROUTE => state.public_identity_budget.as_ref(),
        _ if path.starts_with("/{profile}/") => state.public_identity_budget.as_ref(),
        _ => &state.request_limits.public,
    };
    let client = ingress::client_address(request.headers());
    // The reserve comes before the wait, so that signing in does not queue behind other requests,
    // and once more after it, because another sign-in may have held it only for a moment.
    let reserve = || {
        (is_sign_in_route(path) && budget.reduced())
            .then(|| state.request_limits.sign_in.enter_for(client))
            .flatten()
    };
    let permit = match budget.enter_for(client).or_else(reserve) {
        Some(permit) => Some(permit),
        None => budget.enter_or_wait(client).await.or_else(reserve),
    };
    let Some(_permit) = permit else {
        tracing::debug!(route = path, "public work rejected");
        if machine.is_some() {
            grant::count(Err(TokenError::Limited(1)));
        }
        if handlers::token::answers_in_oauth_format(path) {
            return handlers::token::limited_response();
        }
        return (
            [("Cache-Control", "no-store"), ("Retry-After", "1")],
            api_error::ApiError::from_status(axum::http::StatusCode::TOO_MANY_REQUESTS),
        )
            .into_response();
    };
    next.run(request).await
}

/// Serve the API over a Unix socket, cleaning up the socket file on shutdown.
///
/// SIGTERM/SIGINT and fail-closed signals both drain for at most `drain`, less if a
/// further signal arrives; only a fail-closed signal is returned as an error.
///
/// # Errors
/// Returns an error if the socket cannot be created, permissions cannot be set,
/// the server fails, or a fail-closed shutdown signal is received.
async fn serve_socket(
    app: Router,
    path: String,
    mut shutdown_rx: mpsc::UnboundedReceiver<openbao::renew::ShutdownSignal>,
    drain: Duration,
) -> Result<()> {
    let path = std::path::PathBuf::from(path);
    let (listener, socket_file) = service_utils::unix_socket::bind(&path).await?;

    let shutdown_reason = Arc::new(Mutex::new(None));
    let drain_started = CancellationToken::new();

    info!("Listening on unix:{}", path.display());
    let cutoff = shutdown::Cutoff::new();
    let socket_server = axum::serve(
        listener,
        cutoff.guard(app.layer(axum::Extension(auth::operations::UnixPeer))),
    )
    .with_graceful_shutdown({
        let drain_started = drain_started.clone();
        async move { drain_started.cancelled().await }
    });
    // Start draining while keeping the renewal channel available for shorter deadlines.
    let drain_deadline = async {
        let reason = shutdown::requested(&mut shutdown_rx).await;
        *shutdown_reason.lock().await = reason;
        drain_started.cancel();
        let reason = shutdown::drain_ended(drain, &mut shutdown_rx, reason).await;
        *shutdown_reason.lock().await = reason;
    };
    let served = tokio::select! {
        result = socket_server.into_future() => result.context("Unix socket server failed"),
        () = drain_deadline => Ok(()),
    };
    // axum's connection tasks outlive the server future dropped above. Abandon the
    // requests still in a handler, so none runs on into worker and pool shutdown.
    cutoff.cut();

    socket_file.remove();
    served?;
    if let Some(signal) = shutdown_reason.lock().await.take() {
        return Err(signal.into());
    }
    Ok(())
}

/// Serve the API over TLS using OpenBao-issued certificates.
///
/// Without `--listen-addr` the listener prefers a dual-stack IPv6 socket so one bind can accept both
/// IPv6 and IPv4 traffic. Hosts without usable IPv6 support fall back to an
/// IPv4 wildcard listener.
///
/// SIGTERM/SIGINT and fail-closed signals both start a graceful drain bounded by the
/// configured drain time, and cut short by a further signal; only a fail-closed signal
/// is returned as an error. A connection that does not deliver a request within the
/// header read timeout is closed.
///
/// # Errors
/// Returns an error if TLS configuration or the server fails to start, or a
/// fail-closed shutdown signal is received.
async fn serve_tls(
    app: Router,
    listen: tls::ListenAddr,
    mut shutdown_rx: mpsc::UnboundedReceiver<openbao::renew::ShutdownSignal>,
    http: service_utils::http_limits::HttpLimits,
    operations: auth::operations::OperationsConfig,
) -> Result<()> {
    let rustls_config = tls::load_server_config()?;
    let tls_config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(rustls_config));
    let (listener, listen_addr) = listen.bind()?;
    let handle = axum_server::Handle::new();

    let shutdown_reason = Arc::new(Mutex::new(None));
    let cutoff = shutdown::Cutoff::new();
    let app = cutoff.guard(app);

    tokio::spawn({
        let handle = handle.clone();
        let shutdown_reason = shutdown_reason.clone();
        async move {
            let reason = shutdown::requested(&mut shutdown_rx).await;
            *shutdown_reason.lock().await = reason;
            handle.graceful_shutdown(None);
            let reason =
                shutdown::drain_ended(http.drain_timeout(), &mut shutdown_rx, reason).await;
            *shutdown_reason.lock().await = reason;
            // The drain is over: abandon what is still in a handler, then close.
            cutoff.cut();
            handle.shutdown();
        }
    });

    let tls_paths = crate::tls::runtime_paths()?;
    info!(
        "TLS enabled; bundle loaded from {}",
        tls_paths.pem_bundle_path().display()
    );
    info!("Listening on https://{listen_addr}");

    let server = axum_server::from_tcp_rustls(listener, tls_config)
        .context("Failed to configure TLS server from pre-bound TCP listener")?;
    http.bound_connections(server, move |peer| operations.trusts(Some(peer), false))
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await?;

    if let Some(signal) = shutdown_reason.lock().await.take() {
        return Err(signal.into());
    }

    Ok(())
}

fn frontend_origins(urls: &[String]) -> Result<Vec<String>> {
    urls.iter()
        .map(|url| {
            let parsed =
                Url::parse(url).with_context(|| format!("Invalid frontend base URL: {url}"))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| anyhow!("Frontend base URL must include a valid host: {url}"))?;
            let port = parsed
                .port()
                .map_or_else(String::new, |port| format!(":{port}"));
            Ok(format!("{}://{}{}", parsed.scheme(), host, port))
        })
        .collect()
}

/// Constructs shared hardware-key state with the validated ceremony TTL and deadlines.
fn init_security_key_service(
    auth: &auth::AuthConfig,
    pool: sqlx::PgPool,
    seed: &[u8; 32],
) -> Result<SecurityKeyService> {
    Ok(SecurityKeyService::new(
        pool,
        auth.webauthn_rp_id(),
        &auth.webauthn_allowed_origins()?,
        seed,
        i64::try_from(
            auth.passkeys()
                .context("missing WebAuthn configuration")?
                .challenge_ttl()
                .as_secs(),
        )?,
        auth.auth_max_pending_states(),
        auth.opaque_exchange_timeout_ms(),
    )?
    .with_operations(auth.operations().clone()))
}

/// Constructs shared passkey storage using only the validated runtime policy and OpenBao seed.
fn init_passkey_service(
    auth_config: &auth::AuthConfig,
    pool: sqlx::PgPool,
    seed: &[u8; 32],
) -> Result<PasskeyService> {
    let passkey_config = auth_config
        .passkeys()
        .context("missing passkey configuration")?
        .clone();
    PasskeyService::new(
        passkey_config,
        auth_config.auth_max_pending_states(),
        pool,
        seed,
        auth_config.opaque_exchange_timeout_ms(),
    )
    .map(|service| service.with_operations(auth_config.operations().clone()))
    .context("Failed to initialize Passkey service")
}

#[cfg(test)]
mod tests {
    use super::serve_socket;
    use crate::openbao::renew::ShutdownSignal;
    use anyhow::{Context, Result};
    use axum::Router;
    use std::fs;
    use tokio::{
        sync::mpsc,
        time::{Duration, sleep, timeout},
    };
    use ulid::Ulid;

    /// Tests that listen for OS signals share the process: a SIGTERM sent by one
    /// reaches every listener, so they must not overlap.
    static OS_SIGNAL_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn protocol_routes_cover_the_oauth_endpoints_only() {
        for path in [
            "/token",
            "/revoke",
            "/introspect",
            "/userinfo",
            "/authorize/consent",
        ] {
            assert!(super::is_protocol_route(path), "{path}");
        }
        for path in [
            "/v1/applications",
            "/v1/me",
            "/v1/auth/opaque/login/start",
            "",
        ] {
            assert!(!super::is_protocol_route(path), "{path}");
        }
    }

    /// A worker that does not stop in time is stopped, not left running: once
    /// `stop_worker` returns, it never reaches the work it was waiting to do. Dropping
    /// the handle used to detach it, and it went on while the pool was closing.
    /// Takes the real four seconds of the stop deadline.
    #[tokio::test]
    async fn a_worker_past_its_stop_deadline_never_runs_again() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let (release, held) = tokio::sync::oneshot::channel::<()>();
        let ran_on = Arc::new(AtomicBool::new(false));
        let worker = tokio::spawn({
            let ran_on = ran_on.clone();
            async move {
                let _ = held.await;
                ran_on.store(true, Ordering::SeqCst);
            }
        });
        // Bounded, so a regression fails here instead of hanging the test run.
        timeout(
            Duration::from_secs(10),
            service_utils::shutdown::stop_worker("test", worker),
        )
        .await
        .context("stop_worker waited for a worker that was never stopped")?;
        // Whatever the worker was waiting for arrives now; it must not act on it.
        let _ = release.send(());
        tokio::task::yield_now().await;
        sleep(Duration::from_millis(200)).await;
        assert!(
            !ran_on.load(Ordering::SeqCst),
            "the worker ran after stop_worker returned"
        );
        Ok(())
    }

    const DRAIN: Duration = Duration::from_secs(20);

    /// A request that never finishes holds its connection open. The drain then lasts as
    /// long as configured and no longer, where it used to be a fixed 30 seconds. When it
    /// ends the request is abandoned: its handler used to live on in the server's
    /// connection task and could finish, and answer, after the service had moved on to
    /// stopping its workers and closing the pool.
    #[tokio::test]
    async fn serve_socket_stops_waiting_for_a_stuck_request_at_the_drain_limit() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            sync::Notify,
        };
        struct OnDrop(Arc<AtomicBool>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let dir = std::env::temp_dir().join(format!("permesi-{}", Ulid::generate()));
        fs::create_dir_all(&dir).context("create temp dir failed")?;
        let socket_path = dir.join("permesi.sock");
        let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (dropped, completed) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let app = Router::new().route(
            "/stuck",
            axum::routing::get({
                let (entered, release) = (entered.clone(), release.clone());
                let (dropped, completed) = (dropped.clone(), completed.clone());
                move || async move {
                    let _abandoned = OnDrop(dropped);
                    entered.notify_one();
                    release.notified().await;
                    completed.store(true, Ordering::SeqCst);
                    "done"
                }
            }),
        );

        let (tx, rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(serve_socket(
            app,
            socket_path.to_string_lossy().to_string(),
            rx,
            Duration::from_secs(1),
        ));
        timeout(Duration::from_secs(2), async {
            while !socket_path.exists() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("the socket never appeared")?;
        let mut client = tokio::net::UnixStream::connect(&socket_path).await?;
        client
            .write_all(b"GET /stuck HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        timeout(Duration::from_secs(5), entered.notified())
            .await
            .context("the request never reached its handler")?;

        let started = std::time::Instant::now();
        let expiry = tokio::time::Instant::now() + Duration::from_mins(1);
        let _ = tx.send(ShutdownSignal::TokenRenewalFailed(Some(expiry)));
        let result = timeout(Duration::from_secs(10), server)
            .await
            .context("the server kept draining past its limit")??;
        assert!(
            result.is_err(),
            "a fail-closed stop is reported as an error"
        );
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
            "the drain lasted {waited:?}"
        );

        // The handler is dropped at the cutoff. Letting it go on afterwards changes
        // nothing: it no longer exists, and the caller is not told it succeeded.
        timeout(Duration::from_secs(5), async {
            while !dropped.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("the handler outlived the drain limit")?;
        release.notify_one();
        let mut reply = Vec::new();
        let _ = timeout(Duration::from_secs(2), client.read_to_end(&mut reply)).await;
        let reply = String::from_utf8_lossy(&reply);
        assert!(!completed.load(Ordering::SeqCst), "the handler finished");
        assert!(
            !reply.contains("200 OK") && !reply.contains("done"),
            "the caller got the handler's answer: {reply}"
        );
        drop(client);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn serve_socket_returns_error_on_shutdown_signal() -> Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let dir = std::env::temp_dir().join(format!("permesi-{}", Ulid::generate()));
        fs::create_dir_all(&dir).context("create temp dir failed")?;
        let socket_path = dir.join("permesi.sock");

        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            sleep(Duration::from_millis(50)).await;
            let _ = tx.send(ShutdownSignal::TokenRenewalFailed(None));
        });

        let result = serve_socket(
            Router::new(),
            socket_path.to_string_lossy().to_string(),
            rx,
            DRAIN,
        )
        .await;
        assert!(result.is_err(), "expected shutdown error");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn serve_socket_exits_cleanly_on_sigterm() -> Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        // Hold a SIGTERM listener so the signal can never use the default action
        // and kill the test binary, even before the server installs its own.
        let _guard = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let dir = std::env::temp_dir().join(format!("permesi-{}", Ulid::generate()));
        fs::create_dir_all(&dir).context("create temp dir failed")?;
        let socket_path = dir.join("permesi.sock");
        let socket_path_wait = socket_path.clone();

        let (_tx, rx) = mpsc::unbounded_channel::<ShutdownSignal>();
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(1), async {
                while !socket_path_wait.exists() {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            // Let the server poll its shutdown future so its handler is registered.
            sleep(Duration::from_millis(100)).await;
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &std::process::id().to_string()])
                .status();
        });

        let result = timeout(
            Duration::from_secs(5),
            serve_socket(
                Router::new(),
                socket_path.to_string_lossy().to_string(),
                rx,
                DRAIN,
            ),
        )
        .await
        .context("server did not stop after SIGTERM")?;
        assert!(
            result.is_ok(),
            "SIGTERM must be a clean shutdown: {result:?}"
        );
        assert!(
            !socket_path.exists(),
            "expected socket file to be removed on shutdown"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn serve_socket_removes_file_on_shutdown() -> Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let dir = std::env::temp_dir().join(format!("permesi-{}", Ulid::generate()));
        fs::create_dir_all(&dir).context("create temp dir failed")?;
        let socket_path = dir.join("permesi.sock");
        let socket_path_wait = socket_path.clone();

        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(1), async {
                while !socket_path_wait.exists() {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            let _ = tx.send(ShutdownSignal::TokenRenewalFailed(None));
        });

        let result = serve_socket(
            Router::new(),
            socket_path.to_string_lossy().to_string(),
            rx,
            DRAIN,
        )
        .await;
        assert!(result.is_err(), "expected shutdown error");
        assert!(
            !socket_path.exists(),
            "expected socket file to be removed on shutdown"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A route with no deadline of its own, waiting on a database that accepts the
    /// connection and never answers, is answered at the request timeout with the JSON
    /// `503`. Without the server-wide limit it would hold its connection until the
    /// pool's acquire timeout, 30 seconds here.
    #[tokio::test]
    async fn served_router_answers_a_stalled_request_at_the_request_timeout() -> Result<()> {
        use axum::{
            body::Body,
            http::{Request, StatusCode},
        };
        use tower::ServiceExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let silent = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_secs(30))
            .connect_lazy(&format!("postgres://127.0.0.1:{port}/permesi"))?;
        let limits = service_utils::http_limits::HttpLimits::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )?;
        let app = super::build_router(&super::AppState::for_tests(pool)?, limits)?;
        let token = crate::api::auth::generate_session_token()?;

        let started = std::time::Instant::now();
        let response = app
            .oneshot(
                Request::get("/v1/me")
                    .header("cookie", format!("__Host-permesi_session={token}"))
                    .body(Body::empty())?,
            )
            .await?;
        let waited = started.elapsed();
        silent.abort();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            waited >= Duration::from_millis(900) && waited < Duration::from_secs(10),
            "the request was answered after {waited:?}"
        );
        let envelope = error_envelope(response).await?;
        assert_eq!(envelope.error.code, "dependency_unavailable");
        Ok(())
    }

    /// The full router composed exactly as the server composes it, with inert state.
    fn served_app() -> Result<Router> {
        let pool =
            sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
        super::build_router(
            &super::AppState::for_tests(pool)?,
            super::test_http_limits()?,
        )
    }

    async fn error_envelope(
        response: axum::response::Response,
    ) -> Result<service_utils::api_error::ErrorEnvelope> {
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some("application/json")
        );
        assert!(response.headers().contains_key("x-request-id"));
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    #[tokio::test]
    async fn served_router_answers_unknown_routes_with_envelope() -> Result<()> {
        use tower::ServiceExt;
        let response = served_app()?
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/does-not-exist")
                    .body(axum::body::Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), axum::http::StatusCode::NOT_FOUND);
        assert_eq!(error_envelope(response).await?.error.code, "not_found");
        Ok(())
    }

    /// The pages for a person in a browser arrive as HTML, with the headers that keep them harmless.
    /// Any other error stays JSON, also one that repeats submitted markup.
    #[tokio::test]
    async fn served_router_shows_its_own_error_pages_only() -> Result<()> {
        use axum::http::StatusCode;
        use tower::ServiceExt;
        let get = async |uri: &str| {
            let request = axum::http::Request::get(uri).body(axum::body::Body::empty())?;
            Ok::<_, anyhow::Error>(served_app()?.oneshot(request).await?)
        };
        for (uri, title) in [
            (
                "/authorize?client_id=%3Cb%3Emarker&client_id=x",
                "Sign-in can't start",
            ),
            (
                "/authorize/resume?request_id=%3Cb%3Emarker",
                "Authorization unavailable",
            ),
        ] {
            let response = get(uri).await?;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            for (name, value) in [
                ("content-type", "text/html; charset=utf-8"),
                (
                    "content-security-policy",
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
                ),
                ("x-frame-options", "DENY"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("cache-control", "no-store"),
            ] {
                let sent = response.headers().get(name).context(name)?;
                assert_eq!(sent, value, "{uri} {name}");
            }
            assert!(response.headers().contains_key("x-request-id"));
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024).await?;
            let body = String::from_utf8(body.to_vec())?;
            assert!(body.starts_with("<!doctype html>"), "{body}");
            assert!(body.contains(&format!("<h1>{title}</h1>")), "{body}");
            assert!(!body.contains("marker"), "{body}");
        }
        let refused = get("/v1/applications/%3Cb%3Emarker").await?;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error_envelope(refused).await?.error.code, "invalid_request");
        Ok(())
    }

    #[tokio::test]
    async fn served_router_wraps_handler_errors_and_keeps_cors() -> Result<()> {
        use tower::ServiceExt;
        // Signup start without a zero token fails before touching the database.
        let response = served_app()?
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/auth/opaque/signup/start")
                    .header("content-type", "application/json")
                    .header("origin", "https://permesi.dev")
                    .body(axum::body::Body::from(
                        r#"{"email":"user@example.com","registration_request":"AA"}"#,
                    ))?,
            )
            .await?;
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .and_then(|value| value.to_str().ok()),
            Some("https://permesi.dev")
        );
        let envelope = error_envelope(response).await?;
        assert_eq!(envelope.error.code, "invalid_request");
        assert_eq!(envelope.error.message, "Missing zero token");
        Ok(())
    }

    /// No answer may be stored unless its handler says so, and only navigation reaches the
    /// authorization pages: a script of the console must not be able to read them.
    #[tokio::test]
    async fn served_router_forbids_caching_and_scripts_on_authorize() -> Result<()> {
        use tower::ServiceExt;
        for (path, readable) in [("/v1/applications", true), ("/authorize", false)] {
            let response = served_app()?
                .oneshot(
                    axum::http::Request::get(path)
                        .header("origin", "https://permesi.dev")
                        .body(axum::body::Body::empty())?,
                )
                .await?;
            let headers = response.headers();
            assert_eq!(
                headers
                    .get("cache-control")
                    .map(axum::http::HeaderValue::as_bytes),
                Some(b"no-store".as_slice()),
                "{path}"
            );
            assert_eq!(
                headers
                    .get("x-content-type-options")
                    .map(axum::http::HeaderValue::as_bytes),
                Some(b"nosniff".as_slice()),
                "{path}"
            );
            assert_eq!(
                headers.contains_key("access-control-allow-origin"),
                readable,
                "{path}"
            );
        }
        Ok(())
    }

    /// Passkey login parses its body before any other check, so the served router's
    /// `WebAuthn` body cap and credential typing are observable without a database.
    #[tokio::test]
    async fn served_router_caps_and_types_passkey_finish_bodies() -> Result<()> {
        use axum::http::StatusCode;
        use tower::ServiceExt;
        let finish = |content_type: Option<&str>, body: Vec<u8>| {
            let mut request = axum::http::Request::builder()
                .method("POST")
                .uri("/v1/auth/passkey/login/finish");
            if let Some(value) = content_type {
                request = request.header("content-type", value);
            }
            request.body(axum::body::Body::from(body))
        };
        let padding = "A".repeat(super::handlers::MAX_WEBAUTHN_JSON_BYTES);
        let oversized =
            serde_json::to_vec(&serde_json::json!({"auth_id": "x", "response": {"id": padding}}))?;
        let response = served_app()?
            .oneshot(finish(Some("application/json"), oversized)?)
            .await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // A body the old `Bytes` handler accepted without a content type is now refused.
        let untyped = br#"{"auth_id":"x","response":{}}"#.to_vec();
        let response = served_app()?.oneshot(finish(None, untyped)?).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // A credential that does not fit the webauthn-rs type is a plain 400 that does not
        // quote the attacker-supplied value back.
        let hostile = br#"{"auth_id":"x","response":{"id":"<script>","rawId":7}}"#.to_vec();
        let response = served_app()?
            .oneshot(finish(Some("application/json"), hostile)?)
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let envelope = error_envelope(response).await?;
        assert_eq!(envelope.error.message, "Invalid WebAuthn response");
        Ok(())
    }

    /// Public saturation must leave authenticated management and session checks reachable.
    #[tokio::test]
    async fn public_saturation_preserves_session_management_and_health() -> Result<()> {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let pool =
            sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
        let mut state = super::AppState::for_tests(pool)?;
        state.request_limits = super::request_limits::RequestLimits::new(
            service_utils::work_limit::Limits::new(1, 1, 1)?,
            service_utils::work_limit::Limits::new(100, 100, 20)?,
        )?;
        state.management_budget = std::sync::Arc::new(service_utils::work_limit::Budget::new(
            service_utils::work_limit::Limits::new(1024, 1024, 1)?,
        ));
        let management = state.management_budget.clone();
        let _busy = state
            .request_limits
            .public
            .enter()
            .ok_or_else(|| anyhow::anyhow!("missing fixture permit"))?;
        let app = super::build_router(&state, super::test_http_limits()?)?;
        for (method, uri, expected) in [
            ("POST", "/v1/auth/opaque/signup/start", 429),
            ("GET", "/v1/auth/session", 204),
            ("GET", "/v1/applications", 401),
            ("GET", "/live", 200),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(response.status().as_u16(), expected, "{uri}");
        }
        let _management_busy = management
            .enter()
            .ok_or_else(|| anyhow::anyhow!("missing management fixture permit"))?;
        for (uri, expected) in [
            ("/v1/applications", 429),
            ("/v1/auth/session", 204),
            ("/live", 200),
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(uri).body(Body::empty())?)
                .await?;
            assert_eq!(response.status().as_u16(), expected, "{uri}");
        }
        Ok(())
    }

    /// A request gets the place that becomes free in time. While it waits, signing in has its
    /// reserve and the other budgets answer.
    #[tokio::test]
    async fn saturated_budget_serves_a_request_that_waited() -> Result<()> {
        use axum::{
            body::Body,
            http::{Request, StatusCode},
        };
        use std::sync::Arc;
        use tower::ServiceExt;
        let pool =
            sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
        let mut state = super::AppState::for_tests(pool)?;
        let limits = service_utils::work_limit::Limits::new(1024, 1024, 1)?
            .with_waiting(Duration::from_millis(500), 4)?;
        state.request_limits = super::request_limits::RequestLimits::new(limits, limits)?;
        let limits = Arc::clone(&state.request_limits);
        limits.public.set_rate(std::num::NonZeroU32::new(512));
        let busy = limits.public.enter().context("missing fixture permit")?;
        let app = super::build_router(&state, super::test_http_limits()?)?;
        let ask = |method: &str, uri: &str| -> Result<_> {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())?;
            Ok(app.clone().oneshot(request))
        };
        let waiter = tokio::spawn(ask("POST", "/v1/auth/opaque/signup/start")?);
        tokio::time::sleep(Duration::from_millis(50)).await;
        for (method, uri) in [
            ("POST", "/v1/auth/opaque/login/start"),
            ("GET", "/v1/auth/session"),
            ("GET", "/v1/applications"),
        ] {
            let status = ask(method, uri)?.await?.status();
            assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "{uri}");
        }
        assert!(!waiter.is_finished(), "refused or served without a place");
        drop(busy);
        assert_ne!(waiter.await??.status(), StatusCode::TOO_MANY_REQUESTS);

        let _busy = limits.public.enter().context("missing fixture permit")?;
        let response = ask("POST", "/v1/auth/opaque/signup/start")?.await?;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key("retry-after"));

        // Another sign-in holds the reserve for a moment. It is asked again after the wait.
        let reserve = limits.sign_in.enter().context("missing reserve permit")?;
        let login = tokio::spawn(ask("POST", "/v1/auth/opaque/login/start")?);
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(reserve);
        assert_ne!(login.await??.status(), StatusCode::TOO_MANY_REQUESTS);
        Ok(())
    }

    #[tokio::test]
    async fn avatar_budget_refuses_at_once() -> Result<()> {
        let limits = service_utils::work_limit::Limits::new(8, 8, 1)?
            .with_waiting(Duration::from_millis(500), 4)?;
        let budget = super::avatar_budget(limits);
        let _busy = budget.enter().context("missing fixture permit")?;
        let wait = tokio::time::timeout(Duration::from_millis(250), budget.enter_or_wait(None));
        assert!(wait.await.context("waited for a place")?.is_none());
        Ok(())
    }

    #[test]
    fn frontend_origins_parses_multiple_urls() -> Result<()> {
        let urls = vec![
            "https://permesi.dev".to_string(),
            "https://k8s.permesi.dev".to_string(),
            "https://www.permesi.dev".to_string(),
        ];
        let origins = super::frontend_origins(&urls)?;
        assert_eq!(
            origins,
            vec![
                "https://permesi.dev",
                "https://k8s.permesi.dev",
                "https://www.permesi.dev",
            ]
        );
        Ok(())
    }

    /// Real browser preflights must permit the existing OAuth replacement APIs
    /// only for configured origins, preserving credentialed-session boundaries.
    #[tokio::test]
    async fn served_router_allows_oauth_put_preflight_only_for_trusted_origins() -> Result<()> {
        use tower::ServiceExt;
        for origin in ["https://permesi.dev", "https://untrusted.example"] {
            let response = served_app()?
                .oneshot(
                    axum::http::Request::builder()
                        .method("OPTIONS")
                        .uri("/v1/applications/11111111-1111-4111-8111-111111111111/clients/22222222-2222-4222-8222-222222222222/redirect-uris")
                        .header("origin", origin)
                        .header("access-control-request-method", "PUT")
                        .header("access-control-request-headers", "content-type")
                        .body(axum::body::Body::empty())?,
                )
                .await?;
            let headers = response.headers();
            if origin == "https://permesi.dev" {
                assert!(response.status().is_success());
                assert_eq!(
                    headers
                        .get("access-control-allow-origin")
                        .and_then(|value| value.to_str().ok()),
                    Some(origin)
                );
                assert_eq!(
                    headers
                        .get("access-control-allow-credentials")
                        .and_then(|value| value.to_str().ok()),
                    Some("true")
                );
                let methods = headers
                    .get("access-control-allow-methods")
                    .context("missing allowed methods")?
                    .to_str()?;
                assert!(methods.split(',').any(|method| method.trim() == "PUT"));
            } else {
                assert!(!headers.contains_key("access-control-allow-origin"));
            }
        }
        Ok(())
    }

    #[test]
    fn frontend_origins_strips_paths_and_ports() -> Result<()> {
        let urls = vec![
            "https://permesi.dev/some/path".to_string(),
            "http://localhost:3000".to_string(),
        ];
        let origins = super::frontend_origins(&urls)?;
        assert_eq!(
            origins,
            vec!["https://permesi.dev", "http://localhost:3000"]
        );
        Ok(())
    }

    #[test]
    fn frontend_origins_rejects_invalid_url() {
        let urls = vec!["not-a-url".to_string()];
        assert!(super::frontend_origins(&urls).is_err());
    }

    /// Request body of a client that never finishes sending it.
    struct Stalled;

    impl axum::body::HttpBody for Stalled {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>>
        {
            std::task::Poll::Pending
        }
    }

    /// When the outer request deadline wins, OAuth clients still get the RFC 6749 error
    /// string, not the API envelope, whose `error` member is an object.
    #[tokio::test]
    async fn oauth_endpoints_keep_their_error_format_when_the_request_deadline_expires()
    -> anyhow::Result<()> {
        let pool =
            sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://127.0.0.1:1/permesi")?;
        let second = std::time::Duration::from_secs(1);
        let limits = service_utils::http_limits::HttpLimits::new(second, second, second)?;
        let mut state = super::AppState::for_tests(pool)?;
        std::sync::Arc::get_mut(&mut state.oauth)
            .ok_or_else(|| anyhow::anyhow!("OAuth state is shared"))?
            .config
            .issuer = "https://auth.example.com".to_owned();
        let app = super::build_router(&state, limits)?;
        for path in ["/token", "/revoke", "/introspect"] {
            let request = axum::http::Request::post(path)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::new(Stalled))?;
            let started = std::time::Instant::now();
            let response = tower::ServiceExt::oneshot(app.clone(), request).await?;
            assert!(
                started.elapsed() >= second,
                "{path} must reach the deadline"
            );
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
            for (name, value) in [
                ("cache-control", "no-store"),
                ("pragma", "no-cache"),
                ("content-type", "application/json"),
            ] {
                assert_eq!(
                    response
                        .headers()
                        .get(name)
                        .map(axum::http::HeaderValue::as_bytes),
                    Some(value.as_bytes()),
                    "{path} {name}"
                );
            }
            let body = axum::body::to_bytes(response.into_body(), 4096).await?;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body)?,
                serde_json::json!({"error": "temporarily_unavailable"}),
                "{path}"
            );
        }
        Ok(())
    }
}
