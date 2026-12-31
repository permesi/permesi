# Optional short-lived database logins for a daily cleanup that runs as a Kubernetes CronJob, for a
# PostgreSQL without pg_cron. Each login has the role of db/sql/cleanup_role.sql, which may call the
# one cleanup function of its service. The running services never get these logins, and Genesis in
# particular stays unable to change its partitions.
locals {
  cleanup = { for service, identity in {
    permesi = { job = var.permesi_kubernetes_cleanup, connection = vault_database_secret_backend_connection.permesi.name }
    genesis = { job = var.genesis_kubernetes_cleanup, connection = vault_database_secret_backend_connection.genesis.name }
  } : service => identity if identity.job != null }
}

resource "vault_database_secret_backend_role" "cleanup" {
  for_each    = local.cleanup
  backend     = vault_mount.db.path
  name        = "${each.key}-cleanup"
  db_name     = each.value.connection
  default_ttl = var.cleanup_seconds
  max_ttl     = var.cleanup_seconds

  creation_statements = [
    "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' CONNECTION LIMIT 1;",
    "GRANT ${local.prefix}${each.key}_cleanup TO \"{{name}}\" WITH INHERIT TRUE, SET FALSE;",
  ]

  revocation_statements = [
    "SELECT pg_terminate_backend(pg_stat_activity.pid) FROM pg_stat_activity WHERE pg_stat_activity.usename = '{{name}}';",
    "REVOKE ${local.prefix}${each.key}_cleanup FROM \"{{name}}\";",
    "DROP ROLE IF EXISTS \"{{name}}\";",
  ]
}

resource "vault_policy" "cleanup" {
  for_each = local.cleanup
  name     = "${each.key}-cleanup"
  policy   = templatefile("${path.module}/policies/cleanup.hcl.tftpl", { service = each.key })
}

resource "vault_kubernetes_auth_backend_role" "cleanup" {
  for_each                         = local.cleanup
  backend                          = var.kubernetes_auth_mount
  role_name                        = "${each.key}-cleanup"
  bound_service_account_names      = [each.value.job.service_account]
  bound_service_account_namespaces = [each.value.job.namespace]
  audience                         = var.kubernetes_auth_audience
  token_policies                   = [vault_policy.cleanup[each.key].name]
  token_no_default_policy          = true
  token_type                       = "service"
  # The database login ends with the token that requested it.
  token_ttl     = var.cleanup_seconds
  token_max_ttl = var.cleanup_seconds
  token_period  = 0
}
