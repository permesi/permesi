# Names of a second instance, and the names that would not be safe.
mock_provider "vault" {}
mock_provider "vault" {
  alias = "cluster"
}
mock_provider "random" {}

variables {
  permesi_database_password = "test-only"
  genesis_database_password = "test-only"
}

run "without_a_name_nothing_is_prefixed" {
  command = plan

  assert {
    condition = (
      strcontains(vault_database_secret_backend_connection.permesi.postgresql[0].connection_url, "/permesi?") &&
      vault_database_secret_backend_connection.permesi.postgresql[0].username == "openbao_permesi" &&
      vault_database_secret_backend_connection.genesis.postgresql[0].username == "openbao_genesis" &&
      strcontains(vault_database_secret_backend_role.permesi.creation_statements[1], "GRANT permesi_runtime ") &&
      strcontains(vault_database_secret_backend_role.genesis.revocation_statements[1], "REVOKE genesis_runtime ") &&
      vault_quota_rate_limit.genesis["pki"].name == "genesis-pki" &&
      vault_quota_rate_limit.genesis["pki"].path == "pki-int/issue/genesis-runtime"
    )
    error_message = "The first instance must keep its names."
  }
}

# A test run always uses the default workspace, so the plan stops at this guard.
run "an_instance_needs_its_own_state" {
  command = plan
  variables {
    instance = "shop"
  }
  expect_failures = [vault_mount.permesi]
}

run "unsafe_names_are_refused" {
  command = plan
  variables {
    instance = "pg"
  }
  expect_failures = [var.instance]
}

run "the_default_workspace_is_no_instance" {
  command = plan
  variables {
    instance = "default"
  }
  expect_failures = [var.instance]
}

run "owner_of_another_instance_is_refused" {
  command = plan
  variables {
    instance                  = "shop"
    genesis_database_username = "openbao_genesis"
  }
  expect_failures = [var.genesis_database_username, vault_mount.permesi]
}

run "names_with_a_separator_are_refused" {
  command = plan
  variables {
    instance = "a_b"
  }
  expect_failures = [var.instance]
}
