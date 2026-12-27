# A second instance in the workspace with its name. Run with TF_WORKSPACE=shop.
mock_provider "vault" {}
mock_provider "vault" {
  alias = "cluster"
}
mock_provider "random" {}

variables {
  instance                  = "shop"
  permesi_database_password = "test-only"
  genesis_database_password = "test-only"
}

run "every_shared_name_carries_the_instance" {
  command = plan

  assert {
    condition = (
      strcontains(vault_database_secret_backend_connection.permesi.postgresql[0].connection_url, "/shop_permesi?") &&
      vault_database_secret_backend_connection.permesi.postgresql[0].username == "openbao_shop_permesi" &&
      vault_database_secret_backend_connection.genesis.postgresql[0].username == "openbao_shop_genesis" &&
      strcontains(vault_database_secret_backend_role.permesi.creation_statements[1], "GRANT shop_permesi_runtime ") &&
      strcontains(vault_database_secret_backend_role.genesis.revocation_statements[1], "REVOKE shop_genesis_runtime ") &&
      vault_quota_rate_limit.genesis["pki"].name == "shop-genesis-pki" &&
      vault_quota_rate_limit.genesis["pki"].path == "shop/pki-int/issue/genesis-runtime"
    )
    error_message = "A second instance must never use a name of the first."
  }
}

run "genesis_owner_of_another_instance_is_refused" {
  command = plan
  variables {
    genesis_database_username = "openbao_genesis"
  }
  expect_failures = [var.genesis_database_username]
}

run "permesi_owner_of_another_instance_is_refused" {
  command = plan
  variables {
    permesi_database_username = "openbao_permesi"
  }
  expect_failures = [var.permesi_database_username]
}
