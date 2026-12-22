# Optional logins for an OpenBao Agent running in a Kubernetes pod. The auth mount
# and its cluster configuration (API address, CA, token reviewer) stay outside this
# module: it only adds a role per service to an existing mount. Each role accepts one
# exact ServiceAccount, namespace and audience, and grants what the Agent AppRole does.
resource "vault_kubernetes_auth_backend_role" "permesi_agent" {
  count                            = var.permesi_kubernetes_agent == null ? 0 : 1
  backend                          = var.kubernetes_auth_mount
  role_name                        = "permesi-agent"
  bound_service_account_names      = [var.permesi_kubernetes_agent.service_account]
  bound_service_account_namespaces = [var.permesi_kubernetes_agent.namespace]
  audience                         = var.kubernetes_auth_audience
  token_policies                   = [vault_policy.permesi_agent.name, vault_policy.permesi.name]
  token_no_default_policy          = true
  token_type                       = "service"
  token_ttl                        = 3600
  token_max_ttl                    = 14400
  token_period                     = 0
}

resource "vault_kubernetes_auth_backend_role" "genesis_agent" {
  count                            = var.genesis_kubernetes_agent == null ? 0 : 1
  backend                          = var.kubernetes_auth_mount
  role_name                        = "genesis-agent"
  bound_service_account_names      = [var.genesis_kubernetes_agent.service_account]
  bound_service_account_namespaces = [var.genesis_kubernetes_agent.namespace]
  audience                         = var.kubernetes_auth_audience
  token_policies                   = [vault_policy.genesis_agent.name, vault_policy.genesis.name]
  token_no_default_policy          = true
  token_type                       = "service"
  token_ttl                        = 3600
  token_max_ttl                    = 14400
  token_period                     = 0
}
