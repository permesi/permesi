# Separate edge buckets leave core authority reads, credential issue and
# administrative revocation outside these paths. Auth roles share a mount.
# OpenBao stores a mount path with its trailing slash; without it every apply
# would replace the auth quotas and briefly leave those paths unlimited.
resource "vault_quota_rate_limit" "genesis" {
  provider = vault.cluster
  for_each = merge({
    signing     = { path = "${vault_mount.transit_genesis.path}/sign/genesis-signing", role = null }
    credentials = { path = "${vault_mount.db.path}/creds/genesis", role = null }
    pki         = { path = "${vault_mount.pki_int.path}/issue/${vault_pki_secret_backend_role.genesis_runtime.name}", role = null }
    bootstrap   = { path = "${vault_mount.pki_int.path}/issue/${vault_pki_secret_backend_role.genesis_bootstrap.name}", role = null }
    cert        = { path = "auth/${vault_auth_backend.cert.path}/", role = vault_cert_auth_backend_role.genesis_agent.name }
    }, var.enable_approle ? {
    approle       = { path = "auth/${vault_auth_backend.approle[0].path}/", role = vault_approle_auth_backend_role.genesis[0].role_name }
    approle-agent = { path = "auth/${vault_auth_backend.approle[0].path}/", role = vault_approle_auth_backend_role.genesis_agent[0].role_name }
    } : {}, var.genesis_kubernetes_agent == null ? {} : {
    kubernetes-agent = { path = "auth/${var.kubernetes_auth_mount}/", role = vault_kubernetes_auth_backend_role.genesis_agent[0].role_name }
    }, !contains(keys(local.bootstrap_renewal), "genesis") ? {} : {
    renew          = { path = "auth/${vault_auth_backend.cert.path}/", role = vault_cert_auth_backend_role.bootstrap_renew["genesis"].name }
    bootstrap-sign = { path = "${vault_mount.pki_int.path}/sign/${vault_pki_secret_backend_role.genesis_bootstrap.name}", role = null }
  })
  name     = var.instance == null ? "genesis-${each.key}" : "${var.instance}-genesis-${each.key}"
  path     = var.instance == null ? each.value.path : "${var.instance}/${each.value.path}"
  role     = each.value.role
  interval = 1
  rate     = var.genesis_quota_rate
}
