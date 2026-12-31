# The optional logins of the cleanup CronJobs, against mocked providers.
mock_provider "vault" {}
mock_provider "vault" {
  alias = "cluster"
}
mock_provider "random" {}

variables {
  permesi_database_password = "test-only"
  genesis_database_password = "test-only"
}

run "cleanup_logins_are_off_by_default" {
  command = plan

  assert {
    condition = (
      length(vault_database_secret_backend_role.cleanup) == 0 && length(vault_policy.cleanup) == 0 &&
      length(vault_kubernetes_auth_backend_role.cleanup) == 0 &&
      vault_database_secret_backend_connection.permesi.allowed_roles == tolist(["permesi"]) &&
      vault_database_secret_backend_connection.genesis.allowed_roles == tolist(["genesis"])
    )
    error_message = "Nothing changes unless it was asked for."
  }
}

run "one_service_alone_gets_only_its_own_login" {
  command = plan

  variables {
    genesis_kubernetes_cleanup = { namespace = "identity", service_account = "genesis-cleanup" }
  }

  assert {
    condition = (
      keys(vault_database_secret_backend_role.cleanup) == ["genesis"] &&
      vault_database_secret_backend_connection.permesi.allowed_roles == tolist(["permesi"]) &&
      vault_database_secret_backend_connection.genesis.allowed_roles == tolist(["genesis", "genesis-cleanup"])
    )
    error_message = "The other service must stay as it was."
  }
}

run "cleanup_logins_are_short_and_separate" {
  command = plan

  variables {
    permesi_kubernetes_agent   = { namespace = "identity", service_account = "permesi" }
    genesis_kubernetes_agent   = { namespace = "identity", service_account = "genesis" }
    permesi_kubernetes_cleanup = { namespace = "identity", service_account = "permesi-cleanup" }
    genesis_kubernetes_cleanup = { namespace = "identity", service_account = "genesis-cleanup" }
  }

  assert {
    condition = alltrue([for service in ["permesi", "genesis"] : (
      vault_database_secret_backend_role.cleanup[service].max_ttl == 900 &&
      vault_kubernetes_auth_backend_role.cleanup[service].token_max_ttl == 900 &&
      strcontains(join("", vault_database_secret_backend_role.cleanup[service].creation_statements), "GRANT ${service}_cleanup TO") &&
      !strcontains(join("", vault_database_secret_backend_role.cleanup[service].creation_statements), "_runtime") &&
      toset(vault_kubernetes_auth_backend_role.cleanup[service].token_policies) == toset(["${service}-cleanup"]) &&
      vault_kubernetes_auth_backend_role.cleanup[service].token_no_default_policy &&
      toset(vault_kubernetes_auth_backend_role.cleanup[service].bound_service_account_names) == toset(["${service}-cleanup"]) &&
      strcontains(vault_policy.cleanup[service].policy, "database/creds/${service}-cleanup\"")
    )])
    error_message = "Each cleanup login lasts 15 minutes, has the one role and belongs to its own ServiceAccount."
  }

  assert {
    condition = !anytrue([for policy in [vault_policy.permesi.policy, vault_policy.permesi_agent.policy,
    vault_policy.genesis.policy, vault_policy.genesis_agent.policy] : strcontains(policy, "-cleanup")])
    error_message = "The services themselves may not read a cleanup login."
  }
}

run "cleanup_must_not_share_the_service_account" {
  command = plan

  variables {
    genesis_kubernetes_agent   = { namespace = "identity", service_account = "genesis" }
    genesis_kubernetes_cleanup = { namespace = "identity", service_account = "genesis" }
  }

  expect_failures = [var.genesis_kubernetes_cleanup]
}

run "cleanups_must_not_share_one_service_account" {
  command = plan

  variables {
    permesi_kubernetes_cleanup = { namespace = "identity", service_account = "cleanup" }
    genesis_kubernetes_cleanup = { namespace = "identity", service_account = "cleanup" }
  }

  expect_failures = [var.genesis_kubernetes_cleanup]
}
