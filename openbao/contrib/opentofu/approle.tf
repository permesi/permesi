# AppRole logins and everything that needs them. With enable_approle = false the module
# creates none of it, so an `approle` mount that belongs to somebody else is left alone.
resource "vault_auth_backend" "approle" {
  count = var.enable_approle ? 1 : 0
  type  = "approle"
  path  = "approle"
}

resource "vault_approle_auth_backend_role" "permesi" {
  count                   = var.enable_approle ? 1 : 0
  backend                 = vault_auth_backend.approle[0].path
  role_name               = "permesi"
  token_policies          = [vault_policy.permesi.name]
  token_no_default_policy = true
  # The service signs in once, because its secret ID works once. Its token therefore has no
  # maximum age: it lasts while it is renewed, and ends two hours after that stops.
  # README.md says how to end it in an emergency.
  token_period       = 7200
  secret_id_num_uses = 1
  secret_id_ttl      = 3600 # 1 hour
  bind_secret_id     = true
}

resource "vault_approle_auth_backend_role" "genesis" {
  count                   = var.enable_approle ? 1 : 0
  backend                 = vault_auth_backend.approle[0].path
  role_name               = "genesis"
  token_policies          = [vault_policy.genesis.name]
  token_no_default_policy = true
  # The service signs in once, because its secret ID works once. Its token therefore has no
  # maximum age: it lasts while it is renewed, and ends two hours after that stops.
  # README.md says how to end it in an emergency.
  token_period       = 7200
  secret_id_num_uses = 1
  secret_id_ttl      = 3600 # 1 hour
  bind_secret_id     = true
}

resource "vault_approle_auth_backend_role" "permesi_agent" {
  count                   = var.enable_approle ? 1 : 0
  backend                 = vault_auth_backend.approle[0].path
  role_name               = "permesi-agent"
  token_policies          = [vault_policy.permesi_agent.name, vault_policy.permesi.name]
  token_no_default_policy = true
  token_ttl               = 7200
  token_max_ttl           = 86400
  token_period            = 0
  secret_id_num_uses      = 1
  secret_id_ttl           = 3600
  bind_secret_id          = true
}

resource "vault_approle_auth_backend_role" "genesis_agent" {
  count                   = var.enable_approle ? 1 : 0
  backend                 = vault_auth_backend.approle[0].path
  role_name               = "genesis-agent"
  token_policies          = [vault_policy.genesis_agent.name, vault_policy.genesis.name]
  token_no_default_policy = true
  token_ttl               = 7200
  token_max_ttl           = 86400
  token_period            = 0
  secret_id_num_uses      = 1
  secret_id_ttl           = 3600
  bind_secret_id          = true
}

# An operator bootstraps the issuer separately from the workload. Its token can
# renew during operation but has a hard limit and cannot bootstrap another issuer.
resource "vault_approle_auth_backend_role" "agent_secret_id_issuer" {
  for_each                = vault_policy.agent_secret_id_issuer
  backend                 = vault_auth_backend.approle[0].path
  role_name               = each.value.name
  token_policies          = [each.value.name, vault_policy.agent_secret_id_issuer_renew[0].name]
  token_no_default_policy = true
  token_period            = 3600
  token_explicit_max_ttl  = 86400
  secret_id_num_uses      = 1
  secret_id_ttl           = 3600
  bind_secret_id          = true
}

# Without AppRole these are null, and OpenTofu leaves them out of the outputs.
output "permesi_role_id" {
  value = one(vault_approle_auth_backend_role.permesi[*].role_id)
}

output "genesis_role_id" {
  value = one(vault_approle_auth_backend_role.genesis[*].role_id)
}

output "permesi_agent_role_id" {
  value = one(vault_approle_auth_backend_role.permesi_agent[*].role_id)
}

output "genesis_agent_role_id" {
  value = one(vault_approle_auth_backend_role.genesis_agent[*].role_id)
}

# These resources had no count before enable_approle existed. The moves make sure that an
# existing install keeps them instead of destroying and recreating them.
moved {
  from = vault_auth_backend.approle
  to   = vault_auth_backend.approle[0]
}

moved {
  from = vault_approle_auth_backend_role.permesi
  to   = vault_approle_auth_backend_role.permesi[0]
}

moved {
  from = vault_approle_auth_backend_role.genesis
  to   = vault_approle_auth_backend_role.genesis[0]
}

moved {
  from = vault_approle_auth_backend_role.permesi_agent
  to   = vault_approle_auth_backend_role.permesi_agent[0]
}

moved {
  from = vault_approle_auth_backend_role.genesis_agent
  to   = vault_approle_auth_backend_role.genesis_agent[0]
}

moved {
  from = vault_policy.agent_secret_id_issuer_renew
  to   = vault_policy.agent_secret_id_issuer_renew[0]
}
