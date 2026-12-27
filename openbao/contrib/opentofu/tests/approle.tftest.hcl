# The AppRole switch, against mocked providers.
mock_provider "vault" {}
mock_provider "vault" {
  alias = "cluster"
}
mock_provider "random" {}

variables {
  permesi_database_password = "test-only"
  genesis_database_password = "test-only"
}

# The mock gives every role the same ID; distinct ones show an output wired to the wrong role.
override_resource {
  target = vault_approle_auth_backend_role.permesi
  values = { role_id = "permesi" }
}

override_resource {
  target = vault_approle_auth_backend_role.genesis
  values = { role_id = "genesis" }
}

override_resource {
  target = vault_approle_auth_backend_role.permesi_agent
  values = { role_id = "permesi_agent" }
}

override_resource {
  target = vault_approle_auth_backend_role.genesis_agent
  values = { role_id = "genesis_agent" }
}

run "approle_is_on_by_default" {
  command = apply

  assert {
    condition = (
      length(vault_auth_backend.approle) == 1 && vault_auth_backend.approle[0].path == "approle" &&
      alltrue([for roles in [
        vault_approle_auth_backend_role.permesi, vault_approle_auth_backend_role.genesis,
        vault_approle_auth_backend_role.permesi_agent, vault_approle_auth_backend_role.genesis_agent,
        vault_policy.agent_secret_id_issuer_renew,
      ] : length(roles) == 1]) &&
      alltrue([for issuers in [
        vault_approle_auth_backend_role.agent_secret_id_issuer,
        vault_policy.agent_secret_id_issuer, vault_policy.agent_secret_id_issuer_bootstrap,
      ] : toset(keys(issuers)) == toset(["permesi", "genesis"])])
    )
    error_message = "Existing installs rely on AppRole being created by default."
  }

  assert {
    condition = (
      output.permesi_role_id == "permesi" && output.permesi_agent_role_id == "permesi_agent" &&
      output.genesis_role_id == "genesis" && output.genesis_agent_role_id == "genesis_agent"
    )
    error_message = "Each output must carry the role ID of its own role."
  }
}

run "approle_off_creates_nothing_that_needs_it" {
  command = apply

  variables {
    enable_approle           = false
    permesi_kubernetes_agent = { namespace = "permesi", service_account = "permesi" }
    genesis_kubernetes_agent = { namespace = "permesi", service_account = "permesi-genesis" }
  }

  assert {
    condition = alltrue([for created in [
      vault_auth_backend.approle,
      vault_approle_auth_backend_role.permesi, vault_approle_auth_backend_role.genesis,
      vault_approle_auth_backend_role.permesi_agent, vault_approle_auth_backend_role.genesis_agent,
      vault_approle_auth_backend_role.agent_secret_id_issuer,
      vault_policy.agent_secret_id_issuer, vault_policy.agent_secret_id_issuer_renew,
      vault_policy.agent_secret_id_issuer_bootstrap,
    ] : length(created) == 0])
    error_message = "Without AppRole there must be no mount, role or issuer policy."
  }

  assert {
    condition = alltrue([for id in [
      output.permesi_role_id, output.genesis_role_id, output.permesi_agent_role_id, output.genesis_agent_role_id,
    ] : id == null])
    error_message = "Without AppRole there are no role IDs to output."
  }

  assert {
    condition     = toset(keys(vault_quota_rate_limit.genesis)) == toset(["signing", "credentials", "pki", "bootstrap", "cert", "kubernetes-agent"])
    error_message = "Only the two AppRole quotas may disappear."
  }

  assert {
    condition = (
      toset(vault_kubernetes_auth_backend_role.permesi_agent[0].token_policies) == toset(["permesi", "permesi-agent"]) &&
      toset(vault_kubernetes_auth_backend_role.genesis_agent[0].token_policies) == toset(["genesis", "genesis-agent"])
    )
    error_message = "Kubernetes logins must work without AppRole."
  }
}
