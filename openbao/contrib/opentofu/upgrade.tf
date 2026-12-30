# Optional short-lived database login for a schema upgrade that runs as a Kubernetes Job.
# It acts as the role that owns the Permesi tables after db/sql/separate_owner.sql. The Job has a
# ServiceAccount of its own, so the running service never gets the right to change tables.
locals {
  permesi_schema_owner = "${local.prefix}permesi_schema_owner"
}

resource "vault_database_secret_backend_role" "permesi_upgrade" {
  count       = var.permesi_kubernetes_upgrade == null ? 0 : 1
  backend     = vault_mount.db.path
  name        = "permesi-upgrade"
  db_name     = vault_database_secret_backend_connection.permesi.name
  default_ttl = var.permesi_upgrade_seconds
  max_ttl     = var.permesi_upgrade_seconds

  creation_statements = [
    "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' CONNECTION LIMIT 2;",
    "GRANT ${local.permesi_schema_owner} TO \"{{name}}\" WITH INHERIT TRUE, SET TRUE;",
    # What the upgrade creates has to belong to the owner, not to a login that is dropped.
    "ALTER ROLE \"{{name}}\" SET role = '${local.permesi_schema_owner}';",
  ]

  revocation_statements = [
    "SELECT pg_terminate_backend(pg_stat_activity.pid) FROM pg_stat_activity WHERE pg_stat_activity.usename = '{{name}}';",
    "REVOKE ${local.permesi_schema_owner} FROM \"{{name}}\";",
    "DROP ROLE IF EXISTS \"{{name}}\";",
  ]
}

resource "vault_policy" "permesi_upgrade" {
  count  = var.permesi_kubernetes_upgrade == null ? 0 : 1
  name   = "permesi-upgrade"
  policy = file("${path.module}/policies/permesi-upgrade.hcl")
}

resource "vault_kubernetes_auth_backend_role" "permesi_upgrade" {
  count                            = var.permesi_kubernetes_upgrade == null ? 0 : 1
  backend                          = var.kubernetes_auth_mount
  role_name                        = "permesi-upgrade"
  bound_service_account_names      = [var.permesi_kubernetes_upgrade.service_account]
  bound_service_account_namespaces = [var.permesi_kubernetes_upgrade.namespace]
  audience                         = var.kubernetes_auth_audience
  token_policies                   = [vault_policy.permesi_upgrade[0].name]
  token_no_default_policy          = true
  token_type                       = "service"
  # The database login ends with the token that requested it.
  token_ttl     = var.permesi_upgrade_seconds
  token_max_ttl = var.permesi_upgrade_seconds
  token_period  = 0
}
