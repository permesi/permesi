# Plan-time assertions against mocked providers: no OpenBao server or token is
# needed, so `just openbao-tofu-test` runs anywhere OpenTofu is installed.
mock_provider "vault" {}
mock_provider "vault" {
  alias = "cluster"
}
mock_provider "random" {}

variables {
  permesi_database_password = "test-only"
  genesis_database_password = "test-only"
}

run "pki_roles_and_cert_auth" {
  command = plan

  assert {
    condition     = var.database_sslmode == "verify-full" && strcontains(vault_database_secret_backend_connection.permesi.postgresql[0].connection_url, "sslmode=verify-full") && strcontains(vault_database_secret_backend_connection.genesis.postgresql[0].connection_url, "sslmode=verify-full")
    error_message = "Database connections must default to verified TLS."
  }

  assert {
    condition     = alltrue([for c in [vault_database_secret_backend_connection.permesi, vault_database_secret_backend_connection.genesis] : c.postgresql[0].password == null && c.postgresql[0].password_wo_version == 1])
    error_message = "Database root passwords must be write-only, sent once on a fresh install."
  }

  assert {
    condition     = alltrue([for k in ["cert", "approle", "approle-agent"] : endswith(vault_quota_rate_limit.genesis[k].path, "/")])
    error_message = "Auth quota paths must match the trailing slash OpenBao stores, or every apply replaces them."
  }

  assert {
    condition     = vault_mount.pki_root.path == "pki-root"
    error_message = "Expected pki_root mount at pki-root."
  }

  assert {
    condition     = vault_mount.pki_int.path == "pki-int"
    error_message = "Expected pki_int mount at pki-int."
  }

  assert {
    condition     = toset(vault_pki_secret_backend_role.permesi_runtime.allowed_domains) == toset(["auth.permesi.localhost"])
    error_message = "Permesi runtime role must only allow the permesi DNS SANs."
  }

  assert {
    condition     = vault_pki_secret_backend_role.permesi_runtime.ttl == "86400"
    error_message = "Permesi runtime role must default to 24h."
  }

  assert {
    condition     = vault_pki_secret_backend_role.permesi_runtime.max_ttl == "259200"
    error_message = "Permesi runtime role must cap TTL at 72h."
  }

  assert {
    condition     = toset(vault_pki_secret_backend_role.genesis_runtime.allowed_domains) == toset(["genesis.permesi.localhost"])
    error_message = "Genesis runtime role must only allow the genesis DNS SANs."
  }

  assert {
    condition     = alltrue([for role in [vault_pki_secret_backend_role.permesi_runtime, vault_pki_secret_backend_role.genesis_runtime] : role.client_flag == false && toset(role.ext_key_usage) == toset(["ServerAuth"])])
    error_message = "Runtime certificates must be server-only so they cannot authenticate to cert auth."
  }

  assert {
    condition     = alltrue([for role in [vault_pki_secret_backend_role.permesi_bootstrap, vault_pki_secret_backend_role.genesis_bootstrap] : contains(role.ext_key_usage, "ClientAuth")])
    error_message = "Bootstrap certificates are the only ones allowed to authenticate to cert auth."
  }

  assert {
    condition     = vault_pki_secret_backend_role.permesi_bootstrap.ttl == "604800"
    error_message = "Permesi bootstrap role must default to 7 days."
  }

  assert {
    condition     = contains(vault_cert_auth_backend_role.permesi_agent.token_policies, "permesi-agent") && contains(vault_cert_auth_backend_role.permesi_agent.token_policies, "permesi")
    error_message = "Permesi cert-auth role must use the permesi-agent and permesi policies."
  }

  assert {
    condition     = contains(vault_cert_auth_backend_role.genesis_agent.token_policies, "genesis-agent") && contains(vault_cert_auth_backend_role.genesis_agent.token_policies, "genesis")
    error_message = "Genesis cert-auth role must use the genesis-agent and genesis policies."
  }
}

run "agent_approle_roles_and_issuers" {
  command = plan

  assert {
    condition = alltrue([
      for service, role in {
        permesi = vault_approle_auth_backend_role.permesi_agent[0]
        genesis = vault_approle_auth_backend_role.genesis_agent[0]
        } : (
        role.role_name == "${service}-agent" &&
        toset(role.token_policies) == toset([service, "${service}-agent"]) &&
        role.token_no_default_policy && role.bind_secret_id &&
        role.secret_id_num_uses == 1 && role.secret_id_ttl == 3600 &&
        role.token_ttl == 7200 && role.token_max_ttl == 86400 && role.token_period == 0
      )
    ])
    error_message = "Agent AppRoles must have only the service and PKI policies, single-use one-hour SecretIDs and a one-day non-periodic token cap."
  }

  assert {
    condition = alltrue([
      for role in [vault_approle_auth_backend_role.permesi[0], vault_approle_auth_backend_role.genesis[0]] :
      role.token_period == 7200 && role.secret_id_num_uses == 1 && role.token_no_default_policy
    ])
    error_message = "Direct AppRole logins sign in once, so their two-hour token has to stay renewable."
  }

  assert {
    condition = alltrue([
      for role in [vault_database_secret_backend_role.permesi, vault_database_secret_backend_role.genesis] :
      role.default_ttl == 7200 && role.max_ttl == 86400
    ])
    error_message = "Database logins must last two hours, and one day however often they are renewed."
  }

  assert {
    condition     = vault_quota_rate_limit.genesis["approle-agent"].role == "genesis-agent"
    error_message = "Genesis Agent AppRole logins need their own quota."
  }

  assert {
    condition = alltrue([
      for service, issuer in vault_policy.agent_secret_id_issuer :
      issuer.name == "${service}-agent-secret-id-issuer" &&
      strcontains(issuer.policy, "auth/approle/role/${service}-agent/secret-id") &&
      strcontains(issuer.policy, "min_wrapping_ttl") &&
      strcontains(issuer.policy, "max_wrapping_ttl")
    ]) && toset(keys(vault_policy.agent_secret_id_issuer)) == toset(["permesi", "genesis"])
    error_message = "Each Agent AppRole needs its own bounded response-wrapping issuer policy."
  }

  assert {
    condition = alltrue([
      for service, role in vault_approle_auth_backend_role.agent_secret_id_issuer :
      role.role_name == "${service}-agent-secret-id-issuer" &&
      toset(role.token_policies) == toset(["${service}-agent-secret-id-issuer", "agent-secret-id-issuer-renew"]) &&
      role.token_no_default_policy && role.bind_secret_id &&
      role.secret_id_num_uses == 1 && role.secret_id_ttl == 3600 &&
      role.token_period == 3600 && role.token_explicit_max_ttl == 86400
    ])
    error_message = "Issuer AppRoles need isolated issuance and renewal, single-use SecretIDs and a hard one-day token cap."
  }
}
