# The optional renewal of bootstrap certificates, planned against mocked providers.
mock_provider "vault" {}
mock_provider "vault" {
  alias = "cluster"
}
mock_provider "random" {}

variables {
  permesi_database_password = "test-only"
  genesis_database_password = "test-only"
}

run "renewal_is_off_by_default" {
  command = plan

  assert {
    condition     = length(vault_cert_auth_backend_role.bootstrap_renew) == 0 && length(vault_policy.bootstrap_renew) == 0
    error_message = "No certificate may renew itself unless an operator asks for it."
  }

  assert {
    condition     = length(setintersection(keys(vault_quota_rate_limit.genesis), ["renew", "bootstrap-sign"])) == 0
    error_message = "The quotas of the renewal belong to it."
  }
}

run "renewal_has_a_login_of_its_own" {
  command = plan

  variables {
    permesi_bootstrap_renewal_cidrs = ["192.0.2.10/32"]
    genesis_bootstrap_renewal_cidrs = ["192.0.2.11/32", "2001:db8::11/128"]
  }

  assert {
    condition = alltrue([for service, role in vault_cert_auth_backend_role.bootstrap_renew : (
      role.name == "${service}-renew" &&
      toset(role.token_policies) == toset(["${service}-renew"]) && role.token_no_default_policy &&
      role.token_num_uses == 1 && role.token_max_ttl == 300
    )]) && toset(keys(vault_cert_auth_backend_role.bootstrap_renew)) == toset(["permesi", "genesis"])
    error_message = "The renewal login must have only its own policy, for one request within five minutes."
  }

  assert {
    condition = (
      toset(vault_cert_auth_backend_role.bootstrap_renew["permesi"].token_bound_cidrs) == toset(var.permesi_bootstrap_renewal_cidrs) &&
      toset(vault_cert_auth_backend_role.bootstrap_renew["genesis"].token_bound_cidrs) == toset(var.genesis_bootstrap_renewal_cidrs) &&
      toset(vault_cert_auth_backend_role.bootstrap_renew["permesi"].allowed_dns_sans) == toset(var.permesi_dns_sans) &&
      toset(vault_cert_auth_backend_role.bootstrap_renew["genesis"].allowed_dns_sans) == toset(var.genesis_dns_sans)
    )
    error_message = "A renewal must come from the addresses and for the names of its own service."
  }

  assert {
    condition = alltrue([for service, policy in vault_policy.bootstrap_renew : (
      length(regexall("path \"", policy.policy)) == 1 &&
      strcontains(policy.policy, "path \"pki-int/sign/${service}-bootstrap\"")
    )])
    error_message = "The renewal policy must reach the bootstrap role of its own service and nothing else."
  }

  # The service sends its requests with the Agent's token, so the Agent must not have the right.
  assert {
    condition = alltrue([for policy in [vault_policy.permesi_agent, vault_policy.genesis_agent, vault_policy.permesi, vault_policy.genesis] :
      !strcontains(policy.policy, "bootstrap")
    ])
    error_message = "Neither the Agents nor the services may obtain a bootstrap certificate."
  }

  assert {
    condition = (
      vault_quota_rate_limit.genesis["renew"].role == "genesis-renew" &&
      vault_quota_rate_limit.genesis["bootstrap-sign"].path == "pki-int/sign/genesis-bootstrap"
    )
    error_message = "The renewal of Genesis needs quotas like its other edge paths."
  }
}

run "renewal_for_one_service_leaves_the_other_alone" {
  command = plan

  variables {
    permesi_bootstrap_renewal_cidrs = ["192.0.2.10/32"]
  }

  assert {
    condition     = keys(vault_cert_auth_backend_role.bootstrap_renew) == ["permesi"] && keys(vault_policy.bootstrap_renew) == ["permesi"]
    error_message = "Each service has its own switch."
  }
}

run "permesi_renewal_from_everywhere_is_refused" {
  command = plan
  variables {
    permesi_bootstrap_renewal_cidrs = ["0.0.0.0/0"]
  }
  expect_failures = [var.permesi_bootstrap_renewal_cidrs]
}

run "genesis_renewal_from_everywhere_is_refused" {
  command = plan
  variables {
    genesis_bootstrap_renewal_cidrs = ["192.0.2.11/32", "::/0"]
  }
  expect_failures = [var.genesis_bootstrap_renewal_cidrs]
}

run "renewal_from_a_name_is_refused" {
  command = plan
  variables {
    permesi_bootstrap_renewal_cidrs = ["auth.example.com"]
  }
  expect_failures = [var.permesi_bootstrap_renewal_cidrs]
}
