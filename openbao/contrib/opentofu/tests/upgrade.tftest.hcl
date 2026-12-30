# The optional login of the schema upgrade Job, against mocked providers.
mock_provider "vault" {}
mock_provider "vault" {
  alias = "cluster"
}
mock_provider "random" {}

variables {
  permesi_database_password = "test-only"
  genesis_database_password = "test-only"
}

run "upgrade_login_is_off_by_default" {
  command = plan

  assert {
    condition = (
      length(vault_database_secret_backend_role.permesi_upgrade) == 0 && length(vault_policy.permesi_upgrade) == 0 &&
      length(vault_kubernetes_auth_backend_role.permesi_upgrade) == 0 &&
      vault_database_secret_backend_connection.permesi.allowed_roles == tolist(["permesi"])
    )
    error_message = "Nothing may be able to change tables unless it was asked for."
  }
}

run "upgrade_login_is_short_and_separate" {
  command = plan

  variables {
    permesi_kubernetes_agent   = { namespace = "identity", service_account = "permesi" }
    permesi_kubernetes_upgrade = { namespace = "identity", service_account = "permesi-upgrade" }
  }

  assert {
    condition = (
      vault_database_secret_backend_role.permesi_upgrade[0].default_ttl == 900 &&
      vault_database_secret_backend_role.permesi_upgrade[0].max_ttl == 900 &&
      vault_kubernetes_auth_backend_role.permesi_upgrade[0].token_max_ttl == 900 &&
      strcontains(join("", vault_database_secret_backend_role.permesi_upgrade[0].creation_statements), "GRANT permesi_schema_owner TO") &&
      !strcontains(join("", vault_database_secret_backend_role.permesi_upgrade[0].creation_statements), "permesi_runtime")
    )
    error_message = "The upgrade login lasts 15 minutes and acts only as the owner of the tables."
  }

  assert {
    condition = (
      toset(vault_kubernetes_auth_backend_role.permesi_upgrade[0].token_policies) == toset(["permesi-upgrade"]) &&
      vault_kubernetes_auth_backend_role.permesi_upgrade[0].token_no_default_policy &&
      toset(vault_kubernetes_auth_backend_role.permesi_upgrade[0].bound_service_account_names) == toset(["permesi-upgrade"]) &&
      !strcontains(vault_policy.permesi.policy, "permesi-upgrade") && !strcontains(vault_policy.permesi_agent.policy, "permesi-upgrade")
    )
    error_message = "Only the Job's own ServiceAccount may read the upgrade login."
  }
}

run "upgrade_must_not_share_the_service_account" {
  command = plan

  variables {
    permesi_kubernetes_agent   = { namespace = "identity", service_account = "permesi" }
    permesi_kubernetes_upgrade = { namespace = "identity", service_account = "permesi" }
  }

  expect_failures = [var.permesi_kubernetes_upgrade]
}
