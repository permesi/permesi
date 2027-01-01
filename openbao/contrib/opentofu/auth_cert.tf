resource "vault_auth_backend" "cert" {
  type = "cert"
  path = "cert"
}

resource "vault_cert_auth_backend_role" "permesi_agent" {
  backend                 = vault_auth_backend.cert.path
  name                    = "permesi-agent"
  certificate             = vault_pki_secret_backend_root_sign_intermediate.permesi_int.certificate_bundle
  allowed_dns_sans        = var.permesi_dns_sans
  token_policies          = [vault_policy.permesi_agent.name, vault_policy.permesi.name]
  token_no_default_policy = true
  token_ttl               = 7200
  token_max_ttl           = 86400
}

resource "vault_cert_auth_backend_role" "genesis_agent" {
  backend                 = vault_auth_backend.cert.path
  name                    = "genesis-agent"
  certificate             = vault_pki_secret_backend_root_sign_intermediate.permesi_int.certificate_bundle
  allowed_dns_sans        = var.genesis_dns_sans
  token_policies          = [vault_policy.genesis_agent.name, vault_policy.genesis.name]
  token_no_default_policy = true
  token_ttl               = 7200
  token_max_ttl           = 86400
}

# ----------------------------------------------------------------------------
# Renewal of the bootstrap certificates (optional)
#
# A login of its own instead of a right of the Agent: the service sends its requests
# with the Agent's token, and would otherwise be able to issue itself a certificate
# that logs in from anywhere. This login needs the bootstrap key, which the service
# cannot read. Its token signs one certificate for the same names and then ends.
# The address keeps a copied key from being renewed on another computer.
# ----------------------------------------------------------------------------
locals {
  bootstrap_renewal = { for service, renewal in {
    permesi = { cidrs = var.permesi_bootstrap_renewal_cidrs, names = var.permesi_dns_sans }
    genesis = { cidrs = var.genesis_bootstrap_renewal_cidrs, names = var.genesis_dns_sans }
  } : service => renewal if length(renewal.cidrs) > 0 }
}

resource "vault_cert_auth_backend_role" "bootstrap_renew" {
  for_each                = local.bootstrap_renewal
  backend                 = vault_auth_backend.cert.path
  name                    = "${each.key}-renew"
  certificate             = vault_pki_secret_backend_root_sign_intermediate.permesi_int.certificate_bundle
  allowed_dns_sans        = each.value.names
  token_policies          = [vault_policy.bootstrap_renew[each.key].name]
  token_no_default_policy = true
  token_bound_cidrs       = each.value.cidrs
  token_num_uses          = 1
  token_ttl               = 300
  token_max_ttl           = 300
}
