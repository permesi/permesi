//! Stable scenario IDs and explicit coverage; planned protocol stages never count as passes.

use crate::error::{Result, check};
use clap::ValueEnum;
use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, ValueEnum, PartialEq, Eq)]
pub enum Suite {
    Smoke,
    Security,
    Lifecycle,
    Token,
    Interop,
    Refresh,
    Ha,
    #[default]
    Full,
}

/// One curated case; execution uses fresh clients/applications or a documented local sequence.
#[derive(Clone, Copy, Serialize)]
pub struct Case {
    pub id: &'static str,
    pub description: &'static str,
    pub group: &'static str,
}

pub const CASES: &[Case] = &[
    Case {
        id: "authentication.account_containment",
        description: "Operator suspension/recovery retires sessions, code/refresh authority and old proofs on every replica",
        group: "security",
    },
    Case {
        id: "authentication.registration_policy",
        description: "Reserved signup rejection, cross-replica pending/disabled verification, one-time activation and replay isolation",
        group: "security",
    },
    Case {
        id: "ha.rolling_restart",
        description: "Every replica is gracefully replaced; durable OPAQUE/code state, identity and replay protection survive new processes",
        group: "ha",
    },
    Case {
        id: "ha.replica_outage",
        description: "Abrupt owned-backend loss fails closed; surviving replicas redeem codes and revoke refresh replay across recovery",
        group: "ha",
    },
    Case {
        id: "refresh.rotation_reuse",
        description: "Explicit browser offline consent, cross-replica rotation, narrow JWT claims and family replay revocation",
        group: "refresh",
    },
    Case {
        id: "refresh.replica_race",
        description: "Concurrent refresh across every configured replica has one winner and commits reuse-family revocation",
        group: "refresh",
    },
    Case {
        id: "refresh.lifecycle",
        description: "Client scope removal/restoration cannot revive the original refresh family",
        group: "refresh",
    },
    Case {
        id: "refresh.client_revocation",
        description: "Hash-only refresh revocation on A disables a rotated successor on B after issuance on B/C",
        group: "refresh",
    },
    Case {
        id: "authentication.shared_exchanges",
        description: "Real OPAQUE login/reauth handoffs across A/B/C, replay and same-user session isolation",
        group: "security",
    },
    Case {
        id: "token.signing_rollback_rotation",
        description: "Real OpenBao signing denial rolls back consumption; shared rotation verifies old/new tokens",
        group: "token",
    },
    Case {
        id: "token.public_claims",
        description: "Runtime-role exchange, independently verified access/ID claims and hash-only receipt",
        group: "token",
    },
    Case {
        id: "token.confidential_credentials",
        description: "HTTP Basic current/retiring/revoked secrets; no public-client downgrade",
        group: "token",
    },
    Case {
        id: "token.validation",
        description: "Strict form, PKCE/client/redirect/application/scope negatives and no ID without openid",
        group: "token",
    },
    Case {
        id: "token.replica_replay_race",
        description: "Authorization on A, exchange race across every configured process, exactly one committed winner and replay rejection",
        group: "token",
    },
    Case {
        id: "foundation.provisioning",
        description: "Real account login, application and scope configuration",
        group: "smoke",
    },
    Case {
        id: "authorization.consent",
        description: "Browser consent, exact scopes/state/nonce and hashed code",
        group: "smoke",
    },
    Case {
        id: "authorization.login_resume",
        description: "Anonymous authorization resumes after real browser login",
        group: "smoke",
    },
    Case {
        id: "authorization.fresh_sign_in",
        description: "A signed-in person signs in again for prompt=login and max_age=0, and the code belongs to the new sign-in",
        group: "security",
    },
    Case {
        id: "authorization.cancel_saved",
        description: "Cancellation, saved consent and explicit consent policy",
        group: "security",
    },
    Case {
        id: "authorization.validation",
        description: "Redirect, response type, scope, PKCE and client negatives",
        group: "security",
    },
    Case {
        id: "authorization.application_access",
        description: "Operator-only management; an assigned application admits listed people and refuses everybody else",
        group: "security",
    },
    Case {
        id: "redemption.bindings",
        description: "Independent connection, wrong bindings, rollback and replay",
        group: "security",
    },
    Case {
        id: "redemption.expiration_race",
        description: "Expiration and one committed concurrent redemption winner",
        group: "security",
    },
    Case {
        id: "credentials.lifecycle",
        description: "One-time issue, overlap rotation and explicit revocation",
        group: "lifecycle",
    },
    Case {
        id: "authorization.replica_failover",
        description: "Persist on A, stop A, complete consent on B",
        group: "security",
    },
    Case {
        id: "application.deletion",
        description: "Deletion takes clients and issued codes along and leaves other applications alone",
        group: "lifecycle",
    },
    Case {
        id: "authorization.client_disabled_during_consent",
        description: "Client disable on B invalidates pending consent on A",
        group: "lifecycle",
    },
    Case {
        id: "authorization.scope_removed_during_consent",
        description: "Scope removal on B rejects pending consent without issuing a code",
        group: "lifecycle",
    },
    Case {
        id: "authorization.redirect_removed_during_consent",
        description: "Removed callback receives no error redirect from pending consent",
        group: "lifecycle",
    },
    Case {
        id: "redemption.client_disable_restore",
        description: "Client re-enable and fresh consent cannot resurrect an old code",
        group: "lifecycle",
    },
    Case {
        id: "redemption.scope_remove_restore",
        description: "Restored scope authority requires a fresh grant and single-use code",
        group: "lifecycle",
    },
    Case {
        id: "redemption.redirect_remove_restore",
        description: "Restored callback requires fresh consent; original code stays invalid",
        group: "lifecycle",
    },
    Case {
        id: "interop.public_client",
        description: "Standard public OIDC discovery/S256/callback/exchange on B and protected HTTPS jobs",
        group: "interop",
    },
    Case {
        id: "interop.confidential_client",
        description: "Standard confidential OIDC HTTP Basic/S256, ID validation and protected jobs",
        group: "interop",
    },
    Case {
        id: "interop.callback_identity_rejection",
        description: "Callback state/issuer/duplicate/substitution errors and ID nonce/hash/signature rejection",
        group: "interop",
    },
    Case {
        id: "interop.resource_scope_application",
        description: "Exact delegated scope; the API of another application refuses the token by its audience; cookies confer no authority",
        group: "interop",
    },
    Case {
        id: "interop.invalid_access_tokens",
        description: "Malformed/tampered/unknown-kid/ID token rejection, real finite expiry and bounded refresh",
        group: "interop",
    },
    Case {
        id: "interop.signing_key_rotation",
        description: "Real OpenBao rotation, cached old keys, unknown-kid refresh and old/new protected-resource access",
        group: "interop",
    },
    Case {
        id: "interop.userinfo_cross_replica",
        description: "Issued OIDC access token discloses only its subject at UserInfo on a third replica",
        group: "interop",
    },
    Case {
        id: "interop.better_auth_login",
        description: "Real Better Auth sign-in through Permesi login/consent, verified linked subject and usable local session",
        group: "interop",
    },
    Case {
        id: "interop.better_auth_state_reject",
        description: "Tampered state on an actual Better Auth callback is rejected with unchanged state; a fresh valid control succeeds",
        group: "interop",
    },
    Case {
        id: "machines.gateway",
        description: "Opt-in: vmagent writes through Envoy as a machine, across refusals, a key change, a new secret, an outage and a stop",
        group: "machines",
    },
    Case {
        id: "load.steady",
        description: "Opt-in measurement: sign-ins and token exchanges per second, times and connections of one replica",
        group: "load",
    },
    Case {
        id: "load.machines",
        description: "Opt-in measurement: people alone, while a thousand machines renew their tokens, and during floods",
        group: "load",
    },
];

/// Validates explicit IDs before startup; unsupported IDs cannot silently reduce coverage.
pub fn select(suite: Suite, ids: &[String]) -> Result<Vec<Case>> {
    check(
        ids.iter().all(|id| CASES.iter().any(|c| c.id == id)),
        "Unknown scenario case ID.",
    )?;
    let mut chosen = CASES
        .iter()
        .copied()
        .filter(|c| {
            if !ids.is_empty() {
                return ids.iter().any(|id| id == c.id);
            }
            match suite {
                // Both take minutes and are asked for by name: a measurement, and the programs of others.
                Suite::Full => !matches!(c.group, "load" | "machines"),
                Suite::Smoke => c.group == "smoke",
                Suite::Security => c.group == "security",
                Suite::Lifecycle => c.group == "lifecycle",
                Suite::Token => c.group == "token" || c.group == "refresh",
                Suite::Interop => c.group == "interop",
                Suite::Refresh => c.group == "refresh",
                Suite::Ha => {
                    c.group == "ha"
                        || matches!(
                            c.id,
                            "foundation.provisioning"
                                | "authentication.shared_exchanges"
                                | "authentication.account_containment"
                                | "token.replica_replay_race"
                                | "refresh.replica_race"
                                | "authorization.replica_failover"
                        )
                }
            }
        })
        .collect::<Vec<_>>();
    // Preserve the historical failover ordering; runtime restores stopped slots before advancing.
    chosen.sort_by_key(|case| case.id == "authorization.replica_failover");
    check(!chosen.is_empty(), "No scenario cases selected.")?;
    Ok(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_selection_is_explicit_and_stable() -> Result<()> {
        let opt_in = ["load.steady", "load.machines", "machines.gateway"].map(String::from);
        let measured = select(Suite::Full, &opt_in)?;
        assert_eq!(measured.len(), 3);
        assert_eq!(
            select(Suite::Full, &[])?.len(),
            CASES.len() - measured.len()
        );
        assert_eq!(select(Suite::Smoke, &[])?.len(), 3);
        assert_eq!(select(Suite::Lifecycle, &[])?.len(), 8);
        assert_eq!(select(Suite::Interop, &[])?.len(), 9);
        assert_eq!(select(Suite::Refresh, &[])?.len(), 4);
        assert_eq!(select(Suite::Ha, &[])?.len(), 8);
        assert!(
            select(Suite::Interop, &[])?
                .iter()
                .all(|case| case.group == "interop")
        );
        assert_eq!(
            select(Suite::Full, &[])?.last().map(|case| case.id),
            Some("authorization.replica_failover")
        );
        assert!(select(Suite::Full, &["token.fake".into()]).is_err());
        let ids = CASES
            .iter()
            .map(|c| c.id)
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(ids.len(), CASES.len());
        Ok(())
    }
}
