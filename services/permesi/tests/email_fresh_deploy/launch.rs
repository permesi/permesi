//! The candidate's command line: one valid configuration and the deliberate departures from it.
//!
//! Flow Overview: a launch names the relay endpoint and database, then applies tweaks that
//! replace, add or remove exactly one flag of the valid argument list. Every setting still
//! travels through the shipped clap and dispatch checks; nothing here pre-validates a value, so
//! a refusal is always the candidate's own.

use super::{ADMISSION_ISSUER, FRONTEND, Fixture};
use std::net::SocketAddr;

pub(in super::super) const OIDC_KEY: &str = "oidc-signing";
// The lease must outlive the whole send plus both database deadlines; the stall in
// the restart case holds a live lease for the whole send window.
const SEND_SECONDS: &str = "40";
const LEASE_SECONDS: &str = "70";

/// A deliberate departure from the valid launch configuration.
pub(in super::super) enum Tweak {
    Drop(&'static str),
    Set(&'static str, String),
}

/// The relay endpoint, database and configuration departures for one process.
pub(in super::super) struct Launch {
    relay: SocketAddr,
    database: String,
    tweaks: Vec<Tweak>,
}

impl Launch {
    /// A valid configuration against the canonical `permesi` database.
    pub(in super::super) fn new(relay: SocketAddr) -> Self {
        Self {
            relay,
            database: "permesi".into(),
            tweaks: Vec::new(),
        }
    }

    pub(in super::super) fn database(mut self, name: &str) -> Self {
        self.database = name.into();
        self
    }

    pub(in super::super) fn tweak(mut self, tweak: Tweak) -> Self {
        self.tweaks.push(tweak);
        self
    }

    /// Flag/value pairs; a tweak replaces, adds or removes exactly one flag.
    pub(super) fn arguments(
        &self,
        fixture: &Fixture,
        port: u16,
        origin: &str,
        bundle: &str,
    ) -> Vec<String> {
        let dsn = format!(
            "postgres://127.0.0.1:{}/{}?sslmode=disable",
            fixture.postgres.host_port(),
            self.database
        );
        let mut pairs: Vec<(&str, String)> = vec![
            ("--port", port.to_string()),
            ("--dsn", dsn),
            ("--openbao-url", fixture.bao.login_url("approle")),
            ("--openbao-role-id", fixture.role.clone()),
            ("--tls-pem-bundle", bundle.into()),
            ("--openbao-kv-mount", "secret/permesi".into()),
            ("--openbao-kv-path", "config".into()),
            ("--oidc-issuer", origin.into()),
            ("--oauth-audience", "permesi-email-fresh-deploy".into()),
            ("--oidc-signing-key", OIDC_KEY.into()),
            ("--smtp-host", self.relay.ip().to_string()),
            ("--smtp-port", self.relay.port().to_string()),
            ("--smtp-from", "fixture@permesi.test".into()),
            ("--smtp-tls", "none".into()),
            ("--smtp-allow-local-plaintext", "true".into()),
            ("--smtp-timeout-seconds", SEND_SECONDS.into()),
            ("--email-lease-seconds", LEASE_SECONDS.into()),
            ("--email-outbox-poll-seconds", "1".into()),
            ("--email-outbox-backoff-base-seconds", "1".into()),
            ("--email-outbox-backoff-max-seconds", "2".into()),
            ("--email-token-ttl-seconds", "900".into()),
            ("--password-reset-enabled", "true".into()),
            ("--signup-development-domain", "permesi.test".into()),
            ("--admission-issuer", ADMISSION_ISSUER.into()),
            ("--admission-audience", "permesi".into()),
            ("--frontend-base-url", FRONTEND.into()),
        ];
        for tweak in &self.tweaks {
            match tweak {
                Tweak::Drop(flag) => pairs.retain(|(name, _)| name != flag),
                Tweak::Set(flag, value) => {
                    pairs.retain(|(name, _)| name != flag);
                    pairs.push((flag, value.clone()));
                }
            }
        }
        pairs
            .into_iter()
            .flat_map(|(flag, value)| [flag.to_owned(), value])
            .collect()
    }
}
