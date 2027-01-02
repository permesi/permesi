//! Auth state, configuration, and `OPAQUE` server setup.
//!
//! This module defines the central `AuthState` and `OpaqueState` structures
//! used across all authentication handlers. It handles OPAQUE registration
//! configuration. The OPAQUE setup and shared encrypted exchange store are defined
//! in `opaque::exchange`; this module owns no pending login cache.

use anyhow::{Result, anyhow};
use opaque_ke::{CipherSuite, key_exchange::tripledh::TripleDh};
use std::sync::Arc;
use url::Url;

use crate::cli::commands::auth::FrontendUrls;

use super::{mfa::MfaConfig, rate_limit::RateLimiter};

const DEFAULT_TOKEN_TTL_SECONDS: i64 = 30 * 60;
const DEFAULT_RESEND_COOLDOWN_SECONDS: i64 = 60;
const DEFAULT_OPAQUE_LOGIN_TTL_SECONDS: u64 = 5 * 60;
const DEFAULT_AUTH_MAX_PENDING_STATES: usize = 10_000;
const DEFAULT_SESSION_TTL_SECONDS: i64 = 12 * 60 * 60;
const DEFAULT_KNOWN_BROWSER_TTL_SECONDS: i64 = 90 * 24 * 60 * 60;
const DEFAULT_RATE_LIMIT_WINDOW_SECONDS: i64 = 10 * 60;
const DEFAULT_RATE_LIMIT_IP_ATTEMPTS: i64 = 100;
const DEFAULT_RATE_LIMIT_ACCOUNT_ATTEMPTS: i64 = 10;
const DEFAULT_RATE_LIMIT_ACCOUNT_TOTAL: i64 = 50;
const DEFAULT_RATE_LIMIT_LONGEST_BLOCK_SECONDS: i64 = 4 * 60 * 60;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub(crate) password_reset: Option<ResetWindow>,
    /// Present only when the deployment set a site key; startup adds the secret.
    pub(crate) human_check: Option<super::human_check::Settings>,
    pub(crate) providers: super::providers::Settings,
    pub(crate) mail_writer: Option<crate::api::email::producer::MailWriter>,
    /// Shared per-replica email counters; startup sets it, fixtures leave it unset.
    pub(crate) email_metrics: Option<std::sync::Arc<crate::api::email::metrics::EmailMetrics>>,
    registration: super::registration::Policy,
    operations: super::operations::OperationsConfig,
    frontend_urls: FrontendUrls,
    /// All allowed CORS origins (includes the primary frontend origin).
    cors_allowed_origins: Vec<String>,
    email_token_ttl_seconds: i64,
    resend_cooldown_seconds: i64,
    session_ttl_seconds: i64,
    max_sessions: i64,
    known_browser_ttl_seconds: i64,
    opaque_kv_mount: String,
    opaque_server_id: String,
    opaque_login_ttl_seconds: u64,
    opaque_exchange_timeout_ms: i64,
    auth_max_pending_states: usize,
    rate_limit_window_seconds: i64,
    rate_limit_ip_attempts: i64,
    rate_limit_account_attempts: i64,
    rate_limit_account_total: i64,
    rate_limit_longest_block: i64,
    passkeys: Option<crate::webauthn::PasskeyConfig>,
    mfa_challenge_max_attempts: i32,
    mfa_required: bool,
    webauthn_rp_id: String,
    webauthn_rp_origin: String,
}

/// Present only when mailbox password rotation was explicitly enabled at dispatch.
#[derive(Clone, Copy, Debug)]
pub struct ResetWindow {
    pub(crate) ttl: i64,
    pub(crate) cooldown: i64,
    /// `mailbox` counts per network: a total per mailbox would let strangers use it up.
    pub(crate) quota: super::registration::MailQuota,
}

impl AuthConfig {
    /// Records purpose-specific retirements only after the owning transaction commits.
    pub(crate) fn record_cancelled(
        &self,
        purpose: crate::api::email::payload::Purpose,
        count: u64,
    ) {
        if let Some(metrics) = &self.email_metrics {
            metrics.record(purpose, crate::api::email::metrics::Event::Cancelled, count);
        }
    }

    /// Build unit fixtures through the same parser used at service startup.
    #[cfg(test)]
    #[must_use]
    pub fn new(frontend: String) -> Self {
        let urls = FrontendUrls::parse(frontend)
            .unwrap_or_else(|error| unreachable!("invalid fixture frontend: {error}"));
        Self::from_frontend(urls)
    }

    /// Use only the validated origin for CORS and relying-party defaults.
    pub(crate) fn from_frontend(frontend_urls: FrontendUrls) -> Self {
        let rp_id = frontend_urls.host().to_owned();
        let rp_origin = frontend_urls.origin().to_owned();
        Self {
            mail_writer: None,
            email_metrics: None,
            password_reset: None,
            human_check: None,
            providers: super::providers::Settings::defaults(),
            registration: super::registration::Policy::default(),
            operations: super::operations::OperationsConfig::defaults(),
            cors_allowed_origins: vec![rp_origin.clone()],
            frontend_urls,
            email_token_ttl_seconds: DEFAULT_TOKEN_TTL_SECONDS,
            resend_cooldown_seconds: DEFAULT_RESEND_COOLDOWN_SECONDS,
            session_ttl_seconds: DEFAULT_SESSION_TTL_SECONDS,
            max_sessions: crate::cli::commands::auth::DEFAULT_MAX_SESSIONS,
            known_browser_ttl_seconds: DEFAULT_KNOWN_BROWSER_TTL_SECONDS,
            opaque_kv_mount: "secret/permesi".to_string(),
            // Required configuration: startup always sets it.
            opaque_server_id: String::new(),
            opaque_login_ttl_seconds: DEFAULT_OPAQUE_LOGIN_TTL_SECONDS,
            // The server always sets it from its arguments.
            #[cfg(not(test))]
            opaque_exchange_timeout_ms: crate::cli::commands::DEFAULT_OPAQUE_EXCHANGE_TIMEOUT_MS,
            #[cfg(test)]
            opaque_exchange_timeout_ms: crate::cli::commands::PATIENT_TIMEOUT_MS,
            auth_max_pending_states: DEFAULT_AUTH_MAX_PENDING_STATES,
            rate_limit_window_seconds: DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
            rate_limit_ip_attempts: DEFAULT_RATE_LIMIT_IP_ATTEMPTS,
            rate_limit_account_attempts: DEFAULT_RATE_LIMIT_ACCOUNT_ATTEMPTS,
            rate_limit_account_total: DEFAULT_RATE_LIMIT_ACCOUNT_TOTAL,
            rate_limit_longest_block: DEFAULT_RATE_LIMIT_LONGEST_BLOCK_SECONDS,
            passkeys: None,
            mfa_challenge_max_attempts: crate::cli::commands::DEFAULT_MFA_CHALLENGE_MAX_ATTEMPTS,
            mfa_required: false,
            webauthn_rp_id: rp_id,
            webauthn_rp_origin: rp_origin,
        }
    }

    /// Installs validated signup-only admission and bounded persistence policy.
    pub(crate) fn with_registration(mut self, policy: super::registration::Policy) -> Self {
        self.registration = policy;
        self
    }

    /// Server-owned signup policy; it never changes existing login identity semantics.
    pub(crate) fn registration(&self) -> &super::registration::Policy {
        &self.registration
    }

    /// Installs dispatch-validated `WebAuthn` configuration; no runtime environment parsing.
    #[must_use]
    pub fn with_operations(mut self, config: super::operations::OperationsConfig) -> Self {
        self.operations = config;
        self
    }

    /// Shared admission and transport trust policy, resolved before server startup.
    pub(crate) fn operations(&self) -> &super::operations::OperationsConfig {
        &self.operations
    }

    /// Installs dispatch-validated `WebAuthn` configuration; no runtime environment parsing.
    #[must_use]
    pub fn with_passkeys(mut self, config: crate::webauthn::PasskeyConfig) -> Self {
        self.passkeys = Some(config);
        self
    }

    /// Sets whether every new session must enroll or pass MFA. The value comes from
    /// clap, so an unparseable setting fails startup instead of disabling the policy.
    #[must_use]
    pub fn with_mfa_required(mut self, required: bool) -> Self {
        self.mfa_required = required;
        self
    }

    /// Whether MFA is mandatory for new sessions.
    #[must_use]
    pub fn mfa_required(&self) -> bool {
        self.mfa_required
    }

    /// Sets the dispatch-validated terminal failure limit stored with each new MFA challenge.
    #[must_use]
    pub fn with_mfa_challenge_max_attempts(mut self, limit: i32) -> Self {
        self.mfa_challenge_max_attempts = limit;
        self
    }

    /// The failure limit persisted at challenge issuance, stable across replicas and restarts.
    pub(crate) const fn mfa_challenge_max_attempts(&self) -> i32 {
        self.mfa_challenge_max_attempts
    }

    /// Retrieves explicit `WebAuthn` policy, required in production server construction.
    pub(crate) fn passkeys(&self) -> Option<&crate::webauthn::PasskeyConfig> {
        self.passkeys.as_ref()
    }

    #[must_use]
    pub fn with_email_token_ttl_seconds(mut self, seconds: i64) -> Self {
        self.email_token_ttl_seconds = seconds;
        self
    }

    #[must_use]
    pub fn with_resend_cooldown_seconds(mut self, seconds: i64) -> Self {
        self.resend_cooldown_seconds = seconds;
        self
    }

    /// Browsers an account can be signed in with at once.
    #[must_use]
    pub fn with_max_sessions(mut self, sessions: i64) -> Self {
        self.max_sessions = sessions;
        self
    }

    #[must_use]
    pub fn with_session_ttl_seconds(mut self, seconds: i64) -> Self {
        self.session_ttl_seconds = seconds;
        self
    }

    /// How long a browser that signed in keeps its own password attempts.
    #[must_use]
    pub fn with_known_browser_ttl_seconds(mut self, seconds: i64) -> Self {
        self.known_browser_ttl_seconds = seconds;
        self
    }

    #[must_use]
    pub fn known_browser_ttl_seconds(&self) -> i64 {
        self.known_browser_ttl_seconds
    }

    #[must_use]
    pub fn with_opaque_kv_mount(mut self, mount: String) -> Self {
        self.opaque_kv_mount = mount;
        self
    }

    #[must_use]
    pub fn with_opaque_server_id(mut self, server_id: String) -> Self {
        self.opaque_server_id = server_id;
        self
    }

    #[must_use]
    pub fn with_opaque_login_ttl_seconds(mut self, seconds: u64) -> Self {
        self.opaque_login_ttl_seconds = seconds;
        self
    }

    /// Set the database lock/statement deadline; CLI dispatch and the exchange store validate it.
    #[must_use]
    pub fn with_opaque_exchange_timeout_ms(mut self, milliseconds: i64) -> Self {
        self.opaque_exchange_timeout_ms = milliseconds;
        self
    }

    #[must_use]
    pub fn with_auth_max_pending_states(mut self, max_pending_states: usize) -> Self {
        self.auth_max_pending_states = max_pending_states;
        self
    }

    #[must_use]
    pub fn with_rate_limit(
        mut self,
        window_seconds: i64,
        ip_attempts: i64,
        account_attempts: i64,
    ) -> Self {
        self.rate_limit_window_seconds = window_seconds;
        self.rate_limit_ip_attempts = ip_attempts;
        self.rate_limit_account_attempts = account_attempts;
        self
    }

    /// Password guesses against one account from all networks together.
    #[must_use]
    pub fn with_rate_limit_account_total(mut self, account_total: i64) -> Self {
        self.rate_limit_account_total = account_total;
        self
    }

    /// Longest block of a network that keeps going over its limit.
    #[must_use]
    pub fn with_rate_limit_longest_block(mut self, seconds: i64) -> Self {
        self.rate_limit_longest_block = seconds;
        self
    }

    #[must_use]
    pub fn with_webauthn_rp_id(mut self, rp_id: String) -> Self {
        self.webauthn_rp_id = rp_id;
        self
    }

    #[must_use]
    pub fn with_webauthn_rp_origin(mut self, rp_origin: String) -> Self {
        self.webauthn_rp_origin = rp_origin;
        self
    }

    /// Override the set of allowed CORS origins, always including the primary frontend origin.
    #[must_use]
    pub fn with_cors_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.cors_allowed_origins = origins;
        if !self
            .cors_allowed_origins
            .iter()
            .any(|origin| origin == self.frontend_origin())
        {
            self.cors_allowed_origins
                .insert(0, self.frontend_origin().to_owned());
        }
        self
    }

    #[must_use]
    pub fn webauthn_rp_id(&self) -> &str {
        &self.webauthn_rp_id
    }

    #[must_use]
    pub fn webauthn_rp_origin(&self) -> &str {
        &self.webauthn_rp_origin
    }

    /// Return normalized `WebAuthn` origins that are valid for the configured RP ID.
    ///
    /// `WebAuthn` only permits origins whose host is the RP ID itself or a
    /// subdomain of it, so unrelated CORS origins are intentionally excluded.
    ///
    /// # Errors
    /// Returns an error if a configured origin is not a valid URL or no origin
    /// matches the configured RP ID trust boundary.
    pub(crate) fn webauthn_allowed_origins(&self) -> Result<Vec<String>> {
        let mut allowed_origins = Vec::new();
        let mut candidates = self.cors_allowed_origins.clone();
        candidates.push(self.webauthn_rp_origin.clone());

        for candidate in candidates {
            let normalized = normalize_origin(&candidate)?;
            let parsed = Url::parse(&normalized)?;
            let host = parsed
                .host_str()
                .ok_or_else(|| anyhow!("WebAuthn origin must include a host: {normalized}"))?;

            if origin_matches_rp_id(host, &self.webauthn_rp_id)
                && !allowed_origins.contains(&normalized)
            {
                allowed_origins.push(normalized);
            }
        }

        if allowed_origins.is_empty() {
            return Err(anyhow!(
                "No configured WebAuthn origins match RP ID {}",
                self.webauthn_rp_id
            ));
        }

        Ok(allowed_origins)
    }

    #[must_use]
    pub fn opaque_kv_mount(&self) -> &str {
        &self.opaque_kv_mount
    }

    #[must_use]
    pub fn opaque_server_id(&self) -> &str {
        &self.opaque_server_id
    }

    #[must_use]
    pub fn opaque_login_ttl_seconds(&self) -> u64 {
        self.opaque_login_ttl_seconds
    }

    /// Bound each exchange lock and SQL statement without changing pooled-session defaults.
    #[must_use]
    pub fn opaque_exchange_timeout_ms(&self) -> i64 {
        self.opaque_exchange_timeout_ms
    }

    #[must_use]
    pub fn auth_max_pending_states(&self) -> usize {
        self.auth_max_pending_states
    }

    #[must_use]
    pub fn rate_limit_window_seconds(&self) -> i64 {
        self.rate_limit_window_seconds
    }

    #[must_use]
    pub fn rate_limit_ip_attempts(&self) -> i64 {
        self.rate_limit_ip_attempts
    }

    #[must_use]
    pub fn rate_limit_account_attempts(&self) -> i64 {
        self.rate_limit_account_attempts
    }

    #[must_use]
    pub fn rate_limit_account_total(&self) -> i64 {
        self.rate_limit_account_total
    }

    #[must_use]
    pub fn rate_limit_longest_block(&self) -> i64 {
        self.rate_limit_longest_block
    }

    /// Origin used by the configured frontend, without the mail-link prefix.
    pub(crate) fn frontend_origin(&self) -> &str {
        self.frontend_urls.origin()
    }

    /// Validated full base; only email link composition may use its prefix.
    pub(super) fn mail_base_url(&self) -> &str {
        self.frontend_urls.mail_base()
    }

    pub(crate) fn cors_allowed_origins(&self) -> &[String] {
        &self.cors_allowed_origins
    }

    pub(super) fn email_token_ttl_seconds(&self) -> i64 {
        self.email_token_ttl_seconds
    }

    pub(super) fn resend_cooldown_seconds(&self) -> i64 {
        self.resend_cooldown_seconds
    }

    pub(super) fn max_sessions(&self) -> i64 {
        self.max_sessions
    }

    pub(super) fn session_ttl_seconds(&self) -> i64 {
        self.session_ttl_seconds
    }

    pub(crate) fn session_cookie_secure(&self) -> bool {
        self.frontend_origin().starts_with("https://")
    }
}

fn normalize_origin(origin: &str) -> Result<String> {
    let parsed = Url::parse(origin)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Origin must include a host: {origin}"))?;
    let port = parsed
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    Ok(format!("{}://{}{}", parsed.scheme(), host, port))
}

fn origin_matches_rp_id(host: &str, rp_id: &str) -> bool {
    host == rp_id || host.ends_with(&format!(".{rp_id}"))
}

/// OPAQUE cipher suite used by the permesi server.
///
/// Backend and browser share a pinned upstream revision and current crypto traits.
/// The deterministic setup RNG and suite parameters must preserve stored records
/// and transcripts across upgrades; fixed byte fixtures enforce that boundary.
pub(super) struct OpaqueSuite;

impl CipherSuite for OpaqueSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = argon2::Argon2<'static>;
}

pub use super::opaque::exchange::OpaqueState;

pub struct AuthState {
    config: AuthConfig,
    opaque: OpaqueState,
    rate_limiter: Arc<RateLimiter>,
    mfa: MfaConfig,
    network_bans: super::network_bans::NetworkBans,
    human_check: Option<super::human_check::HumanCheck>,
    providers: Option<super::providers::Providers>,
}

impl AuthState {
    pub fn new(
        config: AuthConfig,
        opaque: OpaqueState,
        rate_limiter: Arc<RateLimiter>,
        mfa: MfaConfig,
    ) -> Self {
        Self {
            config,
            opaque,
            rate_limiter,
            mfa,
            network_bans: super::network_bans::NetworkBans::default(),
            human_check: None,
            providers: None,
        }
    }

    /// Adds the check that some unauthenticated requests need.
    #[must_use]
    pub(crate) fn with_human_check(
        mut self,
        check: Option<super::human_check::HumanCheck>,
    ) -> Self {
        self.human_check = check;
        self
    }

    /// Adds sign-in providers. They need an issuer address, so a server without one has none.
    #[must_use]
    pub(crate) fn with_providers(mut self, providers: super::providers::Providers) -> Self {
        self.providers = Some(providers);
        self
    }

    /// Counts attempts for real, which most tests leave out.
    #[cfg(test)]
    pub(super) fn with_rate_limiter(mut self, limiter: RateLimiter) -> Self {
        self.rate_limiter = Arc::new(limiter);
        self
    }

    /// The same server after an operator changed who may sign up.
    #[cfg(test)]
    pub(super) fn with_signup_policy(mut self, policy: super::registration::Policy) -> Self {
        self.config.registration = policy;
        self
    }

    /// The same server after an operator made the second factor mandatory.
    #[cfg(test)]
    pub(super) fn with_required_mfa(mut self) -> Self {
        self.mfa = self.mfa.with_required(true);
        self
    }

    pub(crate) fn providers(&self) -> Option<&super::providers::Providers> {
        self.providers.as_ref()
    }

    pub(crate) fn human_check(&self) -> Option<&super::human_check::HumanCheck> {
        self.human_check.as_ref()
    }

    #[must_use]
    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    #[must_use]
    pub fn opaque(&self) -> &OpaqueState {
        &self.opaque
    }

    pub(crate) fn network_bans(&self) -> &super::network_bans::NetworkBans {
        &self.network_bans
    }

    pub(crate) fn rate_limiter(&self) -> &RateLimiter {
        self.rate_limiter.as_ref()
    }

    #[must_use]
    pub fn mfa(&self) -> &MfaConfig {
        &self.mfa
    }
}

#[cfg(test)]
mod tests {
    use super::super::rate_limit::RateLimiter;
    use super::{AuthConfig, AuthState, OpaqueState};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn auth_config_defaults_and_overrides() {
        let config = AuthConfig::new("https://permesi.dev".to_string());

        assert_eq!(config.frontend_origin(), "https://permesi.dev");
        assert_eq!(
            config.email_token_ttl_seconds(),
            super::DEFAULT_TOKEN_TTL_SECONDS
        );
        assert_eq!(
            config.resend_cooldown_seconds(),
            super::DEFAULT_RESEND_COOLDOWN_SECONDS
        );
        assert_eq!(config.opaque_kv_mount(), "secret/permesi");
        assert_eq!(
            config.opaque_login_ttl_seconds(),
            super::DEFAULT_OPAQUE_LOGIN_TTL_SECONDS
        );
        assert_eq!(
            config.auth_max_pending_states(),
            super::DEFAULT_AUTH_MAX_PENDING_STATES
        );
        assert_eq!(
            config.rate_limit_window_seconds(),
            super::DEFAULT_RATE_LIMIT_WINDOW_SECONDS
        );
        assert_eq!(
            config.rate_limit_ip_attempts(),
            super::DEFAULT_RATE_LIMIT_IP_ATTEMPTS
        );
        assert_eq!(
            config.rate_limit_account_attempts(),
            super::DEFAULT_RATE_LIMIT_ACCOUNT_ATTEMPTS
        );

        let config = config
            .with_email_token_ttl_seconds(120)
            .with_resend_cooldown_seconds(30)
            .with_opaque_kv_mount("kv-v2".to_string())
            .with_opaque_server_id("api.test".to_string())
            .with_opaque_login_ttl_seconds(42)
            .with_auth_max_pending_states(123)
            .with_rate_limit(90, 12, 4);

        assert_eq!(config.email_token_ttl_seconds(), 120);
        assert_eq!(config.resend_cooldown_seconds(), 30);
        assert_eq!(config.opaque_kv_mount(), "kv-v2");
        assert_eq!(config.opaque_server_id(), "api.test");
        assert_eq!(config.opaque_login_ttl_seconds(), 42);
        assert_eq!(config.auth_max_pending_states(), 123);
        assert_eq!(config.rate_limit_window_seconds(), 90);
        assert_eq!(config.rate_limit_ip_attempts(), 12);
        assert_eq!(config.rate_limit_account_attempts(), 4);
    }

    #[test]
    fn opaque_state_exposes_server_id_bytes() {
        let state = OpaqueState::from_seed(
            [42u8; 32],
            "opaque.test".to_string(),
            Duration::from_secs(5),
            10,
        );
        assert_eq!(state.server_id(), b"opaque.test");
        assert_eq!(state.login_ttl(), Duration::from_secs(5));
    }

    #[test]
    fn auth_state_constructs_with_noop_rate_limiter() {
        let config = AuthConfig::new("https://permesi.dev".to_string());
        let opaque = OpaqueState::from_seed(
            [7u8; 32],
            "auth.permesi.dev".to_string(),
            Duration::from_secs(5),
            10,
        );
        let limiter = Arc::new(RateLimiter::noop());
        let state = AuthState::new(config, opaque, limiter, super::MfaConfig::new());
        assert_eq!(state.opaque().server_id(), b"auth.permesi.dev");
    }

    #[test]
    fn cors_defaults_to_frontend_origin_without_mail_prefix() {
        let config = AuthConfig::new("https://permesi.dev/console".to_string());
        assert_eq!(
            config.cors_allowed_origins(),
            &["https://permesi.dev".to_string()]
        );
    }

    #[test]
    fn cors_with_empty_origins_keeps_frontend() {
        let config =
            AuthConfig::new("https://permesi.dev".to_string()).with_cors_allowed_origins(vec![]);
        assert_eq!(
            config.cors_allowed_origins(),
            &["https://permesi.dev".to_string()]
        );
    }

    #[test]
    fn cors_with_extra_origins() {
        let config =
            AuthConfig::new("https://permesi.dev".to_string()).with_cors_allowed_origins(vec![
                "https://k8s.permesi.dev".to_string(),
                "https://www.permesi.dev".to_string(),
            ]);
        let origins = config.cors_allowed_origins();
        assert!(origins.contains(&"https://permesi.dev".to_string()));
        assert!(origins.contains(&"https://k8s.permesi.dev".to_string()));
        assert!(origins.contains(&"https://www.permesi.dev".to_string()));
    }

    #[test]
    fn cors_does_not_duplicate_frontend() {
        let config =
            AuthConfig::new("https://permesi.dev".to_string()).with_cors_allowed_origins(vec![
                "https://permesi.dev".to_string(),
                "https://k8s.permesi.dev".to_string(),
            ]);
        let count = config
            .cors_allowed_origins()
            .iter()
            .filter(|o| *o == "https://permesi.dev")
            .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn webauthn_allowed_origins_include_rp_subdomains() -> anyhow::Result<()> {
        let config =
            AuthConfig::new("https://permesi.dev".to_string()).with_cors_allowed_origins(vec![
                "https://k8s.permesi.dev".to_string(),
                "https://www.permesi.dev".to_string(),
            ]);

        let origins = config.webauthn_allowed_origins()?;

        assert!(origins.contains(&"https://permesi.dev".to_string()));
        assert!(origins.contains(&"https://k8s.permesi.dev".to_string()));
        assert!(origins.contains(&"https://www.permesi.dev".to_string()));
        Ok(())
    }

    #[test]
    fn webauthn_allowed_origins_filter_unrelated_hosts() -> anyhow::Result<()> {
        let config =
            AuthConfig::new("https://permesi.dev".to_string()).with_cors_allowed_origins(vec![
                "https://k8s.permesi.dev".to_string(),
                "https://example.com".to_string(),
            ]);

        let origins = config.webauthn_allowed_origins()?;

        assert!(origins.contains(&"https://permesi.dev".to_string()));
        assert!(origins.contains(&"https://k8s.permesi.dev".to_string()));
        assert!(!origins.contains(&"https://example.com".to_string()));
        Ok(())
    }
}
