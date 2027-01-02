//! Shared state for the permesi HTTP router.
//!
//! Every long-lived dependency a handler needs is a field of [`AppState`], and
//! the router is finished with `with_state`. A handler that asks for a
//! dependency the router does not provide is therefore a compile error, where a
//! missing `Extension` layer used to surface as a runtime 500 on that route.
//!
//! `#[derive(FromRef)]` lets each handler extract only the parts it uses
//! (`State<PgPool>`, `State<Arc<AuthState>>`, ...), so handler signatures stay
//! narrow and tests can route a handler with any smaller state type that
//! provides the same parts. Per-request values, such as the server-issued
//! `RequestId`, remain request extensions.

use crate::{
    api::handlers::{
        AdmissionVerifier,
        auth::{AdminState, AuthState},
    },
    openbao::renew::ShutdownSignal,
    totp::TotpService,
    webauthn::{PasskeyService, SecurityKeyService},
};
use axum::extract::FromRef;
use sqlx::PgPool;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Dependencies shared by every permesi route.
#[derive(Clone, FromRef)]
pub struct AppState {
    /// Counts what the served routers answer.
    #[from_ref(skip)]
    pub requests: Arc<service_utils::http_metrics::HttpMetrics>,
    /// Replica-local adjustable public and protocol budgets.
    pub(crate) request_limits: Arc<super::request_limits::RequestLimits>,
    #[from_ref(skip)]
    pub public_identity_budget: Arc<service_utils::work_limit::Budget>,
    #[from_ref(skip)]
    pub avatar_storage_budget: Arc<service_utils::work_limit::Budget>,
    #[from_ref(skip)]
    pub avatar_mutation_budget: Arc<service_utils::work_limit::Budget>,
    #[from_ref(skip)]
    pub management_budget: Arc<service_utils::work_limit::Budget>,
    /// Token requests of machines, which never take the places of people who sign in.
    #[from_ref(skip)]
    pub(crate) machine_budgets: Arc<super::request_limits::MachineBudgets>,

    /// Last bounded background readiness observation.
    pub observation: service_utils::health::Observation,
    /// Bounded traffic history, shared with the replica sampler.
    pub(crate) traffic: Arc<super::traffic::Traffic>,
    /// Operator limits for application mutation handlers and their transactions.
    pub application_changes: super::mutation::MutationPolicy,
    /// How many machines one application may have.
    pub max_machines: crate::oauth::machines::MaxMachines,
    /// OPAQUE, session, MFA, and rate-limit state for the auth endpoints.
    pub auth: Arc<AuthState>,
    /// Shared OAuth policy and OpenBao verification key source.
    pub oauth: Arc<crate::oauth::oidc::OAuthState>,
    /// Platform-admin elevation state.
    pub admin: Arc<AdminState>,
    /// Admission (zero) token verifier backed by the Genesis PASERK keyset.
    pub admission: Arc<AdmissionVerifier>,
    /// Fail-closed shutdown channel used by readiness probes.
    pub shutdown: mpsc::UnboundedSender<ShutdownSignal>,
    /// Shared PostgreSQL pool.
    pub pool: PgPool,
    /// TOTP enrollment and verification.
    pub totp: TotpService,
    /// Security-key (second factor) `WebAuthn` flows.
    pub security_keys: Arc<SecurityKeyService>,
    /// Passkey (primary credential) `WebAuthn` flows.
    pub passkeys: Arc<PasskeyService>,
    /// Public identity profiles and universal avatar configuration.
    pub public_identity: Arc<crate::public_identity::PublicIdentityConfig>,
}

#[cfg(test)]
impl AppState {
    /// Build a complete state with inert defaults for router tests.
    ///
    /// Nothing here contacts OpenBao or the network: the OpenBao transport points at an
    /// unused address and `pool` may be lazy. Tests override the parts they exercise
    /// with struct-update syntax, e.g. `AppState { auth, ..AppState::for_tests(pool)? }`.
    pub(crate) fn for_tests(pool: PgPool) -> anyhow::Result<Self> {
        use crate::{
            api::handlers::auth::{
                AdminConfig, AuthConfig, OpaqueState, RateLimiter, mfa::MfaConfig,
            },
            cli::globals::GlobalArgs,
            totp::DekManager,
            webauthn::PasskeyConfig,
        };
        use std::time::Duration;

        let openbao_url = "http://127.0.0.1:1".to_string();
        let transport = openbao_client::OpenBaoTransport::from_target(
            crate::APP_USER_AGENT,
            openbao_client::OpenBaoTarget::Tcp {
                base_url: openbao_url.clone(),
            },
        )?;
        let origins = vec!["https://permesi.dev".to_string()];
        let mut auth_config = AuthConfig::new("https://permesi.dev".to_string())
            .with_registration(crate::api::handlers::auth::registration::Policy::development());
        auth_config.mail_writer = Some(crate::api::email::fixtures::writer());

        let globals = GlobalArgs::new(openbao_url.clone(), transport.clone());
        let test_limits = service_utils::work_limit::Limits::new(100, 100, 20)?;
        let budget = || Arc::new(service_utils::work_limit::Budget::new(test_limits));
        let requests = service_utils::http_metrics::HttpMetrics::new("permesi");
        let observation = service_utils::health::Observation::default();
        let admission = Self::test_admission()?;
        let traffic = super::traffic::Traffic::new(
            Arc::clone(&requests),
            Arc::clone(&admission),
            observation.clone(),
            pool.options().get_max_connections(),
        );
        Ok(Self {
            request_limits: super::request_limits::RequestLimits::new(test_limits, test_limits)?,
            requests,
            public_identity_budget: budget(),
            avatar_storage_budget: budget(),
            avatar_mutation_budget: budget(),
            management_budget: budget(),
            machine_budgets: super::request_limits::MachineBudgets::new(test_limits)?,
            observation,
            traffic,
            application_changes: super::mutation::MutationPolicy::for_tests(),
            max_machines: crate::oauth::machines::MaxMachines::default(),
            oauth: Arc::new(crate::oauth::oidc::OAuthState::new(
                crate::oauth::config::OAuthConfig::for_tests(),
                &globals,
            )),
            auth: Arc::new(AuthState::new(
                auth_config,
                OpaqueState::from_seed(
                    [1u8; 32],
                    "auth.permesi.dev".to_string(),
                    Duration::from_secs(30),
                    10_000,
                ),
                Arc::new(RateLimiter::noop()),
                MfaConfig::new(),
            )),
            admin: Arc::new(AdminState::new(
                AdminConfig::new(openbao_url.clone()),
                pool.clone(),
                transport.clone(),
            )?),
            admission,
            shutdown: mpsc::unbounded_channel().0,
            totp: TotpService::new(
                DekManager::new(GlobalArgs::new(openbao_url, transport)),
                pool.clone(),
                "Permesi".to_string(),
            ),
            security_keys: Arc::new(SecurityKeyService::new(
                pool.clone(),
                "permesi.dev",
                &origins,
                &[1; 32],
                300,
                100,
                crate::cli::commands::PATIENT_TIMEOUT_MS,
            )?),
            passkeys: Arc::new(PasskeyService::new(
                PasskeyConfig::new(
                    "permesi.dev".to_string(),
                    "Permesi".to_string(),
                    origins,
                    Duration::from_mins(5),
                    false,
                )?,
                100,
                pool.clone(),
                &[1; 32],
                crate::cli::commands::PATIENT_TIMEOUT_MS,
            )?),
            pool,
            public_identity: Arc::new(crate::public_identity::PublicIdentityConfig::for_tests()),
        })
    }
    /// Supply a local test keyset without a background OpenBao reader.
    fn test_admission() -> anyhow::Result<Arc<AdmissionVerifier>> {
        use admission_token::{PaserkKey, PaserkKeySet};

        let key = PaserkKey::from_ed25519_public_key_bytes(&[7u8; 32])?;
        let keyset = PaserkKeySet {
            version: "v4".to_string(),
            purpose: "public".to_string(),
            active_kid: key.kid.clone(),
            keys: vec![key],
        };
        Ok(Arc::new(AdmissionVerifier::new(
            keyset,
            "https://genesis.test".to_string(),
            "permesi".to_string(),
        )))
    }
}
