resource "vault_auth_backend" "approle" {
  type = "approle"
  path = "approle"
}

resource "vault_approle_auth_backend_role" "permesi" {
  backend                 = vault_auth_backend.approle.path
  role_name               = "permesi"
  token_policies          = [vault_policy.permesi.name]
  token_no_default_policy = true
  token_ttl               = 3600
  token_max_ttl           = 14400
  secret_id_num_uses      = 1
  secret_id_ttl           = 3600 # 1 hour
  bind_secret_id          = true
}

resource "vault_approle_auth_backend_role" "genesis" {
  backend                 = vault_auth_backend.approle.path
  role_name               = "genesis"
  token_policies          = [vault_policy.genesis.name]
  token_no_default_policy = true
  token_ttl               = 3600
  token_max_ttl           = 14400
  secret_id_num_uses      = 1
  secret_id_ttl           = 3600 # 1 hour
  bind_secret_id          = true
}

resource "vault_approle_auth_backend_role" "permesi_agent" {
  backend                 = vault_auth_backend.approle.path
  role_name               = "permesi-agent"
  token_policies          = [vault_policy.permesi_agent.name, vault_policy.permesi.name]
  token_no_default_policy = true
  token_ttl               = 3600
  token_max_ttl           = 14400
  token_period            = 0
  secret_id_num_uses      = 1
  secret_id_ttl           = 3600
  bind_secret_id          = true
}

resource "vault_approle_auth_backend_role" "genesis_agent" {
  backend                 = vault_auth_backend.approle.path
  role_name               = "genesis-agent"
  token_policies          = [vault_policy.genesis_agent.name, vault_policy.genesis.name]
  token_no_default_policy = true
  token_ttl               = 3600
  token_max_ttl           = 14400
  token_period            = 0
  secret_id_num_uses      = 1
  secret_id_ttl           = 3600
  bind_secret_id          = true
}

# An operator bootstraps the issuer separately from the workload. Its token can
# renew during operation but has a hard limit and cannot bootstrap another issuer.
resource "vault_approle_auth_backend_role" "agent_secret_id_issuer" {
  for_each                = vault_policy.agent_secret_id_issuer
  backend                 = vault_auth_backend.approle.path
  role_name               = each.value.name
  token_policies          = [each.value.name, vault_policy.agent_secret_id_issuer_renew.name]
  token_no_default_policy = true
  token_period            = 3600
  token_explicit_max_ttl  = 86400
  secret_id_num_uses      = 1
  secret_id_ttl           = 3600
  bind_secret_id          = true
}

output "permesi_role_id" {
  value = vault_approle_auth_backend_role.permesi.role_id
}

output "genesis_role_id" {
  value = vault_approle_auth_backend_role.genesis.role_id
}

output "permesi_agent_role_id" {
  value = vault_approle_auth_backend_role.permesi_agent.role_id
}

output "genesis_agent_role_id" {
  value = vault_approle_auth_backend_role.genesis_agent.role_id
}
