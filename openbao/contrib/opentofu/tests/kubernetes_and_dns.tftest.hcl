# Optional Kubernetes Agent roles and custom DNS names, against mocked providers.
mock_provider "vault" {}
mock_provider "vault" {
  alias = "cluster"
}
mock_provider "random" {}

variables {
  permesi_database_password = "test-only"
  genesis_database_password = "test-only"
}

run "defaults_add_no_kubernetes_role_or_quota" {
  command = plan

  assert {
    condition     = length(vault_kubernetes_auth_backend_role.permesi_agent) == 0 && length(vault_kubernetes_auth_backend_role.genesis_agent) == 0
    error_message = "Kubernetes auth roles must be off by default."
  }

  assert {
    condition     = toset(keys(vault_quota_rate_limit.genesis)) == toset(["signing", "credentials", "pki", "bootstrap", "cert", "approle", "approle-agent"])
    error_message = "The default Genesis quotas must not change."
  }

  assert {
    condition = alltrue([
      for names in [
        vault_pki_secret_backend_role.permesi_runtime.allowed_domains,
        vault_pki_secret_backend_role.permesi_bootstrap.allowed_domains,
        vault_cert_auth_backend_role.permesi_agent.allowed_dns_sans,
      ] : toset(names) == toset(["auth.permesi.localhost"])
      ]) && alltrue([
      for names in [
        vault_pki_secret_backend_role.genesis_runtime.allowed_domains,
        vault_pki_secret_backend_role.genesis_bootstrap.allowed_domains,
        vault_cert_auth_backend_role.genesis_agent.allowed_dns_sans,
      ] : toset(names) == toset(["genesis.permesi.localhost"])
    ])
    error_message = "The development DNS names must stay the defaults of the PKI and cert auth roles."
  }
}

run "kubernetes_roles_match_the_agent_approles" {
  command = plan

  variables {
    permesi_kubernetes_agent = { namespace = "identity", service_account = "permesi" }
    genesis_kubernetes_agent = { namespace = "edge", service_account = "genesis.tokens" }
  }

  assert {
    condition = alltrue([
      for service, roles in {
        permesi = [vault_kubernetes_auth_backend_role.permesi_agent[0], vault_approle_auth_backend_role.permesi_agent[0]]
        genesis = [vault_kubernetes_auth_backend_role.genesis_agent[0], vault_approle_auth_backend_role.genesis_agent[0]]
        } : (
        roles[0].role_name == roles[1].role_name &&
        toset(roles[0].token_policies) == toset(roles[1].token_policies) &&
        toset(roles[0].token_policies) == toset([service, "${service}-agent"]) &&
        roles[0].token_no_default_policy && roles[0].token_type == "service" &&
        roles[0].token_ttl == roles[1].token_ttl &&
        roles[0].token_max_ttl == roles[1].token_max_ttl &&
        roles[0].token_period == roles[1].token_period
      )
    ])
    error_message = "Kubernetes roles must carry the policies and token limits of the Agent AppRoles."
  }

  assert {
    condition = alltrue([
      for role, identity in {
        permesi = [vault_kubernetes_auth_backend_role.permesi_agent[0], "identity", "permesi"]
        genesis = [vault_kubernetes_auth_backend_role.genesis_agent[0], "edge", "genesis.tokens"]
        } : (
        toset(identity[0].bound_service_account_namespaces) == toset([identity[1]]) &&
        toset(identity[0].bound_service_account_names) == toset([identity[2]]) &&
        identity[0].audience == "openbao" && identity[0].backend == "kubernetes"
      )
    ])
    error_message = "Each role must be bound to its one ServiceAccount, namespace and the default audience and mount."
  }

  assert {
    condition = (
      vault_quota_rate_limit.genesis["kubernetes-agent"].path == "auth/kubernetes/" &&
      vault_quota_rate_limit.genesis["kubernetes-agent"].role == "genesis-agent" &&
      vault_quota_rate_limit.genesis["kubernetes-agent"].rate == vault_quota_rate_limit.genesis["approle-agent"].rate &&
      vault_quota_rate_limit.genesis["kubernetes-agent"].interval == vault_quota_rate_limit.genesis["approle-agent"].interval
    )
    error_message = "Genesis Kubernetes logins need the same quota as its other logins."
  }
}

run "one_service_on_another_mount_and_audience" {
  command = plan

  variables {
    kubernetes_auth_mount    = "cluster-a/kubernetes"
    kubernetes_auth_audience = "https://openbao.example.com"
    permesi_kubernetes_agent = { namespace = "identity", service_account = "permesi" }
  }

  assert {
    condition = (
      vault_kubernetes_auth_backend_role.permesi_agent[0].backend == "cluster-a/kubernetes" &&
      vault_kubernetes_auth_backend_role.permesi_agent[0].audience == "https://openbao.example.com" &&
      length(vault_kubernetes_auth_backend_role.genesis_agent) == 0 &&
      !contains(keys(vault_quota_rate_limit.genesis), "kubernetes-agent")
    )
    error_message = "Each service is enabled on its own, on the configured mount and audience."
  }
}

run "custom_dns_names_reach_pki_and_cert_auth" {
  command = plan

  variables {
    permesi_dns_sans = ["auth.example.com", "permesi.identity.svc"]
    genesis_dns_sans = ["genesis.example.com"]
  }

  assert {
    condition = alltrue([
      for names in [
        vault_pki_secret_backend_role.permesi_runtime.allowed_domains,
        vault_pki_secret_backend_role.permesi_bootstrap.allowed_domains,
        vault_cert_auth_backend_role.permesi_agent.allowed_dns_sans,
      ] : toset(names) == toset(["auth.example.com", "permesi.identity.svc"])
      ]) && alltrue([
      for names in [
        vault_pki_secret_backend_role.genesis_runtime.allowed_domains,
        vault_pki_secret_backend_role.genesis_bootstrap.allowed_domains,
        vault_cert_auth_backend_role.genesis_agent.allowed_dns_sans,
      ] : toset(names) == toset(["genesis.example.com"])
    ])
    error_message = "Custom DNS names must reach both PKI roles and the cert auth role of their service only."
  }

  assert {
    condition = alltrue([
      for role in [
        vault_pki_secret_backend_role.permesi_runtime, vault_pki_secret_backend_role.permesi_bootstrap,
        vault_pki_secret_backend_role.genesis_runtime, vault_pki_secret_backend_role.genesis_bootstrap,
      ] : !role.allow_subdomains && !role.allow_glob_domains && !role.allow_wildcard_certificates && !role.allow_any_name
    ])
    error_message = "PKI roles must issue the exact names only."
  }
}

# ----------------------------------------------------------------------------
# Refused inputs. Every variable a run names must fail its own validation. The two
# services have separate runs: the Genesis rules also read the Permesi values, so
# OpenTofu does not reach them once a Permesi value has failed.
# ----------------------------------------------------------------------------
run "permesi_wildcards_are_refused" {
  command = plan
  variables {
    permesi_kubernetes_agent = { namespace = "identity", service_account = "*" }
    permesi_dns_sans         = ["*.example.com"]
    kubernetes_auth_audience = "*"
  }
  expect_failures = [var.permesi_kubernetes_agent, var.permesi_dns_sans, var.kubernetes_auth_audience]
}

run "permesi_wildcard_namespaces_and_lists_are_refused" {
  command = plan
  variables {
    permesi_kubernetes_agent = { namespace = "*", service_account = "backend" }
    permesi_dns_sans         = ["auth.example.com", "*"]
    kubernetes_auth_audience = "openbao,other"
  }
  expect_failures = [var.permesi_kubernetes_agent, var.permesi_dns_sans, var.kubernetes_auth_audience]
}

run "permesi_partial_wildcards_and_addresses_are_refused" {
  command = plan
  variables {
    permesi_kubernetes_agent = { namespace = "team-*", service_account = "backend" }
    permesi_dns_sans         = ["10.0.0.1"]
    kubernetes_auth_audience = "open*"
  }
  expect_failures = [var.permesi_kubernetes_agent, var.permesi_dns_sans, var.kubernetes_auth_audience]
}

run "permesi_several_accounts_and_single_labels_are_refused" {
  command = plan
  variables {
    permesi_kubernetes_agent = { namespace = "identity", service_account = "backend,other" }
    permesi_dns_sans         = ["localhost"]
    kubernetes_auth_audience = "open bao"
  }
  expect_failures = [var.permesi_kubernetes_agent, var.permesi_dns_sans, var.kubernetes_auth_audience]
}

run "permesi_empty_values_are_refused" {
  command = plan
  variables {
    permesi_kubernetes_agent = { namespace = "", service_account = "" }
    permesi_dns_sans         = []
    kubernetes_auth_audience = ""
  }
  expect_failures = [var.permesi_kubernetes_agent, var.permesi_dns_sans, var.kubernetes_auth_audience]
}

run "permesi_urls_are_refused" {
  command = plan
  variables {
    permesi_kubernetes_agent = { namespace = "identity", service_account = "system:serviceaccount:identity:backend" }
    permesi_dns_sans         = ["https://auth.example.com:8443"]
  }
  expect_failures = [var.permesi_kubernetes_agent, var.permesi_dns_sans]
}

run "genesis_wildcards_are_refused" {
  command = plan
  variables {
    genesis_kubernetes_agent = { namespace = "identity", service_account = "*" }
    genesis_dns_sans         = ["*.example.com"]
  }
  expect_failures = [var.genesis_kubernetes_agent, var.genesis_dns_sans]
}

run "genesis_wildcard_namespaces_and_lists_are_refused" {
  command = plan
  variables {
    genesis_kubernetes_agent = { namespace = "*", service_account = "backend" }
    genesis_dns_sans         = ["auth.example.com", "*"]
  }
  expect_failures = [var.genesis_kubernetes_agent, var.genesis_dns_sans]
}

run "genesis_partial_wildcards_and_addresses_are_refused" {
  command = plan
  variables {
    genesis_kubernetes_agent = { namespace = "team-*", service_account = "backend" }
    genesis_dns_sans         = ["10.0.0.1"]
  }
  expect_failures = [var.genesis_kubernetes_agent, var.genesis_dns_sans]
}

run "genesis_several_accounts_and_single_labels_are_refused" {
  command = plan
  variables {
    genesis_kubernetes_agent = { namespace = "identity", service_account = "backend,other" }
    genesis_dns_sans         = ["localhost"]
  }
  expect_failures = [var.genesis_kubernetes_agent, var.genesis_dns_sans]
}

run "genesis_empty_values_are_refused" {
  command = plan
  variables {
    genesis_kubernetes_agent = { namespace = "", service_account = "" }
    genesis_dns_sans         = []
  }
  expect_failures = [var.genesis_kubernetes_agent, var.genesis_dns_sans]
}

run "genesis_urls_are_refused" {
  command = plan
  variables {
    genesis_kubernetes_agent = { namespace = "identity", service_account = "system:serviceaccount:identity:backend" }
    genesis_dns_sans         = ["https://auth.example.com:8443"]
  }
  expect_failures = [var.genesis_kubernetes_agent, var.genesis_dns_sans]
}

run "identities_shared_by_both_services_are_refused" {
  command = plan
  variables {
    permesi_kubernetes_agent = { namespace = "identity", service_account = "shared" }
    genesis_kubernetes_agent = { namespace = "identity", service_account = "shared" }
    permesi_dns_sans         = ["auth.example.com", "shared.example.com"]
    genesis_dns_sans         = ["shared.example.com"]
  }
  expect_failures = [var.genesis_kubernetes_agent, var.genesis_dns_sans]
}

run "own_approle_mount_is_refused" {
  command = plan
  variables {
    kubernetes_auth_mount = "approle"
  }
  expect_failures = [var.kubernetes_auth_mount]
}

run "api_path_as_mount_is_refused" {
  command = plan
  variables {
    kubernetes_auth_mount = "auth/kubernetes"
  }
  expect_failures = [var.kubernetes_auth_mount]
}

run "traversal_in_mount_is_refused" {
  command = plan
  variables {
    kubernetes_auth_mount = "kubernetes/../approle"
  }
  expect_failures = [var.kubernetes_auth_mount]
}
