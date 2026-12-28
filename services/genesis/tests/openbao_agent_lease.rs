//! The database lease must not end with the OpenBao Agent's old token.
//!
//! Runs the real Genesis binary with PostgreSQL, OpenBao and an Agent whose token
//! lives for a minute. The fixture describes the scenarios and how lease ownership is
//! checked. The unit tests in `service_utils` cover the decisions and failure paths.

use anyhow::Result;
use test_support::agent::{AgentAuth, LeaseFixture, Service};

fn genesis() -> Service {
    Service {
        name: "genesis",
        binary: env!("CARGO_BIN_EXE_genesis"),
        arguments: &["--admission-issuer", "https://genesis.example.test"],
        policies: [
            include_str!("../../../openbao/contrib/opentofu/policies/genesis-policy.hcl"),
            include_str!("../../../openbao/contrib/opentofu/policies/genesis-agent.hcl"),
        ],
    }
}

/// The service restarts partway through the life of the Agent's token, so its new lease
/// could outlive the token by far.
#[tokio::test]
async fn agent_relogin_moves_the_lease_to_the_new_token() -> Result<()> {
    LeaseFixture::start(genesis(), AgentAuth::AppRole)
        .await?
        .agent_logs_in_again()
        .await
}

#[tokio::test]
async fn agent_restart_moves_the_lease_to_the_new_token() -> Result<()> {
    LeaseFixture::start(genesis(), AgentAuth::AppRole)
        .await?
        .agent_restarts()
        .await
}

/// Recognising a new token must not depend on how the Agent logs in.
#[tokio::test]
async fn agent_restart_with_cert_auth_moves_the_lease_to_the_new_token() -> Result<()> {
    LeaseFixture::start(genesis(), AgentAuth::Cert)
        .await?
        .agent_restarts()
        .await
}

#[tokio::test]
async fn agent_restart_with_kubernetes_auth_moves_the_lease_to_the_new_token() -> Result<()> {
    LeaseFixture::start(genesis(), AgentAuth::Kubernetes)
        .await?
        .agent_restarts()
        .await
}
