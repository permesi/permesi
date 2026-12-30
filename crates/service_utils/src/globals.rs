//! Global runtime arguments and state.
//!
//! This module defines the `GlobalArgs` struct, which serves as a container for
//! shared application state derived from command-line arguments and runtime
//! initialization.
//!
//! It primarily holds:
//! - OpenBao connectivity configuration (`OpenBaoTransport`, `openbao_url`, `openbao_token`).
//! - Dynamic database credentials (`openbao_db_username`, `openbao_db_password`, lease info).
//!
//! This struct is passed around to various subsystems (API handlers, background tasks)
//! to provide access to these shared resources.

use crate::openbao::{agent_token::AgentToken, token::ServiceToken};
use openbao_client::OpenBaoTransport;
use secrecy::SecretString;
use tokio::time::Instant;

/// Container for global runtime arguments and shared state.
#[derive(Clone)]
pub struct GlobalArgs {
    /// The base URL of the OpenBao server.
    pub openbao_url: String,
    /// The configured transport for communicating with OpenBao (TCP or Agent).
    pub openbao_transport: OpenBaoTransport,
    /// The current OpenBao authentication token (if using TCP mode). Clones of these
    /// arguments share it, so a new login reaches all of them.
    pub openbao_token: ServiceToken,
    /// Lease (in seconds) the token was issued with at login; zero when unknown.
    pub openbao_token_lease_duration: u64,
    /// Start of the token request used to bound its initial validity.
    pub(crate) openbao_token_requested_at: Option<Instant>,
    /// The OpenBao Transit secrets engine mount path.
    pub openbao_transit_mount: String,
    /// The lease ID for the current database credentials.
    pub openbao_db_lease_id: String,
    /// The duration (in seconds) of the current database lease.
    pub openbao_db_lease_duration: u64,
    /// Start of the database credential request used to bound its initial validity.
    pub(crate) openbao_db_requested_at: Option<Instant>,
    /// In Agent mode, the Agent token that owns the database lease.
    pub(crate) openbao_agent_token: Option<AgentToken>,
    /// The dynamic database username issued by OpenBao.
    pub openbao_db_username: String,
    /// The dynamic database password issued by OpenBao.
    pub openbao_db_password: SecretString,
}

impl GlobalArgs {
    /// Create a new `GlobalArgs` instance with initial OpenBao configuration.
    ///
    /// The database fields and token are initialized to default/empty values
    /// and should be populated during the startup sequence (e.g., via `database_creds`
    /// or `approle_login`).
    #[must_use]
    pub fn new(vurl: String, transport: OpenBaoTransport) -> Self {
        Self {
            openbao_url: vurl,
            openbao_transport: transport,
            openbao_token: ServiceToken::default(),
            openbao_token_lease_duration: 0,
            openbao_token_requested_at: None,
            openbao_transit_mount: String::new(),
            openbao_db_lease_id: String::new(),
            openbao_db_lease_duration: 0,
            openbao_db_requested_at: None,
            openbao_agent_token: None,
            openbao_db_username: String::new(),
            openbao_db_password: SecretString::default(),
        }
    }

    /// Store the OpenBao token of the login at startup.
    pub fn set_token(&mut self, token: SecretString) {
        self.openbao_token = token.into();
    }

    /// Record the lease a login issued the token with, so the renewal task knows
    /// how long it may keep retrying if OpenBao is unreachable right after startup.
    pub fn set_token_lease(&mut self, seconds: u64, requested: Instant) {
        self.openbao_token_lease_duration = seconds;
        self.openbao_token_requested_at = Some(requested);
    }
}

impl std::fmt::Debug for GlobalArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GlobalArgs")
            .field(
                "openbao_url",
                &openbao_client::loggable_url(&self.openbao_url),
            )
            .field("openbao_transport", &self.openbao_transport)
            .field("openbao_token", &"***")
            .field(
                "openbao_token_lease_duration",
                &self.openbao_token_lease_duration,
            )
            .field(
                "openbao_token_requested_at",
                &self.openbao_token_requested_at,
            )
            .field("openbao_transit_mount", &self.openbao_transit_mount)
            .field("openbao_db_lease_id", &"***")
            .field("openbao_db_lease_duration", &self.openbao_db_lease_duration)
            .field("openbao_db_requested_at", &self.openbao_db_requested_at)
            .field(
                "openbao_agent_token",
                &self.openbao_agent_token.as_ref().map(|_| "***"),
            )
            .field("openbao_db_username", &self.openbao_db_username)
            .field("openbao_db_password", &"***")
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use openbao_client::OpenBaoTarget;
    use secrecy::ExposeSecret;

    #[test]
    fn test_global_args() {
        let vurl = "https://localhost:8200".to_string();
        let target = OpenBaoTarget::parse(&vurl).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        let args = GlobalArgs::new(vurl, transport);
        assert_eq!(args.openbao_url, "https://localhost:8200");
        assert_eq!(args.openbao_token.current().expose_secret(), "");
    }

    /// The globals are formatted at `DEBUG` on every start. The OpenBao address may carry
    /// proxy credentials or a token, and none of it, nor a token or password, may show.
    #[test]
    fn global_args_debug_output_names_no_credential() {
        let url = "https://proxy-user:proxy-password@openbao.internal:8200/?proxy_token=query-token-value";
        let target = OpenBaoTarget::parse(url).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        let mut args = GlobalArgs::new(url.to_string(), transport);
        args.set_token(SecretString::from("client-token-value".to_string()));
        args.openbao_db_password = SecretString::from("database-password-value".to_string());
        args.openbao_db_lease_id = "database-lease-value".to_string();
        let shown = format!("{args:?} {args:#?}");
        assert!(shown.contains("https://openbao.internal:8200/"));
        for secret in [
            "proxy-user",
            "proxy-password",
            "query-token-value",
            "proxy_token",
            "client-token-value",
            "database-password-value",
            "database-lease-value",
        ] {
            assert!(!shown.contains(secret), "{secret}");
        }
    }
}
