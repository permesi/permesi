resource "vault_policy" "permesi" {
  name   = "permesi"
  policy = file("${path.module}/policies/permesi-policy.hcl")
}

resource "vault_policy" "genesis" {
  name   = "genesis"
  policy = file("${path.module}/policies/genesis-policy.hcl")
}

resource "vault_policy" "operators" {
  name   = "permesi-operators"
  policy = file("${path.module}/policies/operator-policy.hcl")
}

resource "vault_policy" "permesi_agent" {
  name   = "permesi-agent"
  policy = file("${path.module}/policies/permesi-agent.hcl")
}

resource "vault_policy" "genesis_agent" {
  name   = "genesis-agent"
  policy = file("${path.module}/policies/genesis-agent.hcl")
}

resource "vault_policy" "agent_secret_id_issuer" {
  for_each = var.enable_approle ? {
    permesi = vault_approle_auth_backend_role.permesi_agent[0].role_name
    genesis = vault_approle_auth_backend_role.genesis_agent[0].role_name
  } : {}
  name = "${each.value}-secret-id-issuer"
  policy = templatefile("${path.module}/policies/agent-secret-id-issuer.hcl.tftpl", {
    path = "auth/${vault_auth_backend.approle[0].path}/role/${each.value}/secret-id"
  })
}

resource "vault_policy" "agent_secret_id_issuer_renew" {
  count  = var.enable_approle ? 1 : 0
  name   = "agent-secret-id-issuer-renew"
  policy = <<-HCL
    path "auth/token/renew-self" {
      capabilities = ["update"]
    }
  HCL
}

resource "vault_policy" "agent_secret_id_issuer_bootstrap" {
  for_each = vault_approle_auth_backend_role.agent_secret_id_issuer
  name     = "${each.value.role_name}-bootstrap"
  policy = templatefile("${path.module}/policies/agent-secret-id-issuer.hcl.tftpl", {
    path = "auth/${vault_auth_backend.approle[0].path}/role/${each.value.role_name}/secret-id"
  })
}

resource "vault_policy" "bootstrap_renew" {
  for_each = local.bootstrap_renewal
  name     = "${each.key}-renew"
  policy = templatefile("${path.module}/policies/bootstrap-renew.hcl.tftpl", {
    path = "${vault_mount.pki_int.path}/sign/${each.key}-bootstrap"
  })
}
