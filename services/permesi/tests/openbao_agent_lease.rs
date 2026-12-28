//! The database lease must not end with the OpenBao Agent's old token.
//!
//! Runs the real Permesi binary with PostgreSQL, OpenBao and an Agent whose token
//! lives for a minute. The fixture describes the scenarios and how lease ownership is
//! checked. The unit tests in `service_utils` cover the decisions and failure paths.

use anyhow::Result;
use test_support::agent::{AgentAuth, LeaseFixture, Service};

fn permesi() -> Service {
    Service {
        name: "permesi",
        binary: env!("CARGO_BIN_EXE_permesi"),
        arguments: &[
            "--oidc-issuer",
            "https://auth.example.test",
            "--frontend-base-url",
            "https://auth.example.test",
            "--opaque-server-id",
            "auth.example.test",
            "--admission-issuer",
            "https://genesis.example.test",
            "--smtp-host",
            "127.0.0.1",
            "--smtp-port",
            "9",
            "--smtp-from",
            "no-reply@example.test",
            "--smtp-tls",
            "none",
            "--smtp-allow-local-plaintext",
            "true",
            "--signup-development-domain",
            "example.test",
        ],
        policies: [
            include_str!("../../../openbao/contrib/opentofu/policies/permesi-policy.hcl"),
            include_str!("../../../openbao/contrib/opentofu/policies/permesi-agent.hcl"),
        ],
    }
}

/// The service restarts partway through the life of the Agent's token, so its new lease
/// could outlive the token by far.
#[tokio::test]
async fn agent_relogin_moves_the_lease_to_the_new_token() -> Result<()> {
    LeaseFixture::start(permesi(), AgentAuth::AppRole)
        .await?
        .agent_logs_in_again()
        .await
}

#[tokio::test]
async fn agent_restart_moves_the_lease_to_the_new_token() -> Result<()> {
    LeaseFixture::start(permesi(), AgentAuth::AppRole)
        .await?
        .agent_restarts()
        .await
}
