# Name of a further instance on an OpenBao and PostgreSQL that already serve one. It is the
# name of its OpenBao namespace and the first part of its database and role names.
variable "instance" {
  description = "Name of an additional instance. Null is the first one, with unprefixed names and no namespace."
  type        = string
  default     = null
  # The same rule as in db/sql/instance.sql.
  validation {
    condition = var.instance == null || (
      can(regex("^[a-z][a-z0-9]{0,15}$", var.instance)) &&
      !contains(["pg", "default", "permesi", "genesis", "openbao", "root", "sys", "audit", "auth", "cubbyhole", "identity", "secret", "transit", "database"], var.instance)
    )
    error_message = "Use 1 to 16 lowercase letters and digits, starting with a letter, and none of the reserved names."
  }
  # Applying one instance on the state of another would replace the other's names. A validation
  # also runs when only some resources are targeted.
  validation {
    condition     = var.instance == null || terraform.workspace == coalesce(var.instance, "default")
    error_message = "An additional instance needs a workspace with its name: tofu workspace new <instance>."
  }
}

# Database host (default: localhost)
variable "database_host" {
  type    = string
  default = "127.0.0.1"
}

# Database port (default: 5432)
variable "database_port" {
  type    = number
  default = 5432
}

# Permesi Postgres root user for OpenBao to connect with
variable "permesi_database_username" {
  description = "Null uses the name db/sql/00_init.sql creates, openbao_permesi or openbao_<instance>_permesi."
  type        = string
  default     = null
  # Another instance's owner would work, and rotating its password would lock that one out.
  validation {
    condition     = var.instance == null || var.permesi_database_username == null
    error_message = "An additional instance uses the owner role 00_init.sql created for it."
  }
}

# Permesi Postgres root password for OpenBao to connect with. Write-only: it
# reaches OpenBao but never the state or a saved plan.
variable "permesi_database_password" {
  type      = string
  sensitive = true
  ephemeral = true
}

# Genesis Postgres root user for OpenBao to connect with
variable "genesis_database_username" {
  description = "Null uses the name db/sql/00_init.sql creates, openbao_genesis or openbao_<instance>_genesis."
  type        = string
  default     = null
  # Another instance's owner would work, and rotating its password would lock that one out.
  validation {
    condition     = var.instance == null || var.genesis_database_username == null
    error_message = "An additional instance uses the owner role 00_init.sql created for it."
  }
}

# Genesis Postgres root password for OpenBao to connect with. Write-only: it
# reaches OpenBao but never the state or a saved plan.
variable "genesis_database_password" {
  type      = string
  sensitive = true
  ephemeral = true
}

# The passwords above only bootstrap a connection: rotate each root password with
# `bao write -f database/rotate-root/<service>` after the first apply, so only
# OpenBao knows it. A password is sent when its version changes: raise one after
# resetting that root password in PostgreSQL. The versions are separate because
# OpenBao verifies a connection whenever its password is sent, so a shared one
# would push the other service's stale password and fail. State from before
# write-only passwords has version 0; keep 0 there if the root password has been
# rotated since, for the same reason.
variable "permesi_database_password_version" {
  type    = number
  default = 1
  validation {
    condition     = var.permesi_database_password_version >= 0 && var.permesi_database_password_version == floor(var.permesi_database_password_version)
    error_message = "permesi_database_password_version must be a non-negative integer."
  }
}

variable "genesis_database_password_version" {
  type    = number
  default = 1
  validation {
    condition     = var.genesis_database_password_version >= 0 && var.genesis_database_password_version == floor(var.genesis_database_password_version)
    error_message = "genesis_database_password_version must be a non-negative integer."
  }
}

# SSL mode for OpenBao's privileged DB connections. Verified TLS is the default so
# an omitted value cannot silently send credential-management SQL in the clear;
# local dev sets "disable" explicitly.
variable "database_sslmode" {
  type    = string
  default = "verify-full"

  validation {
    condition     = contains(["disable", "require", "verify-ca", "verify-full"], var.database_sslmode)
    error_message = "database_sslmode must be disable, require, verify-ca or verify-full."
  }
}

# PKI: Root CA
variable "pki_root_common_name" {
  type    = string
  default = "permesi Root CA"
}

variable "pki_root_ttl" {
  type    = string
  default = "87600h" # 10 years
}

variable "pki_root_issuing_certificates_url" {
  type    = string
  default = "https://openbao.example.invalid/v1/pki-root/ca"
}

variable "pki_root_crl_distribution_points_url" {
  type    = string
  default = "https://openbao.example.invalid/v1/pki-root/crl"
}

# PKI: Intermediate CA
variable "pki_intermediate_common_name" {
  type    = string
  default = "permesi Intermediate CA"
}

variable "pki_intermediate_ttl" {
  type    = string
  default = "26280h" # 3 years
}

variable "pki_int_issuing_certificates_url" {
  type    = string
  default = "https://openbao.example.invalid/v1/pki-int/ca"
}

variable "pki_int_crl_distribution_points_url" {
  type    = string
  default = "https://openbao.example.invalid/v1/pki-int/crl"
}

# DNS names of each service. Both of its PKI roles issue only these names and its cert
# auth role accepts only these. A name shared by both services, or "localhost", which
# every PKI role allows by default, would let one service log in as the other.
variable "permesi_dns_sans" {
  description = "Exact DNS names Permesi certificates may carry, for PKI issuance and cert auth."
  type        = list(string)
  default     = ["auth.permesi.localhost"]
  nullable    = false
  validation {
    condition     = length(var.permesi_dns_sans) > 0 && alltrue([for name in var.permesi_dns_sans : can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", name)) && length(name) <= 253])
    error_message = "Use at least one full lowercase DNS name, without wildcards, ports or IP addresses."
  }
}

variable "genesis_dns_sans" {
  description = "Exact DNS names Genesis certificates may carry, for PKI issuance and cert auth."
  type        = list(string)
  default     = ["genesis.permesi.localhost"]
  nullable    = false
  validation {
    condition     = length(var.genesis_dns_sans) > 0 && alltrue([for name in var.genesis_dns_sans : can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", name)) && length(name) <= 253])
    error_message = "Use at least one full lowercase DNS name, without wildcards, ports or IP addresses."
  }
  validation {
    condition     = length(setintersection(var.genesis_dns_sans, var.permesi_dns_sans)) == 0
    error_message = "Permesi and Genesis must not share a DNS name: its certificate could log in as either."
  }
}

# Lets a certificate Agent's server renew its own bootstrap certificate. Naming addresses turns
# it on: a stolen key that could renew itself from anywhere would never end.
variable "permesi_bootstrap_renewal_cidrs" {
  description = "Addresses from which the Permesi bootstrap certificate may renew itself, as OpenBao sees them. Empty turns renewal off."
  type        = list(string)
  default     = []
  nullable    = false
  validation {
    condition     = alltrue([for cidr in var.permesi_bootstrap_renewal_cidrs : can(cidrhost(cidr, 0)) && !endswith(cidr, "/0")])
    error_message = "Use networks such as \"192.0.2.10/32\", and not all addresses."
  }
}

variable "genesis_bootstrap_renewal_cidrs" {
  description = "Addresses from which the Genesis bootstrap certificate may renew itself, as OpenBao sees them. Empty turns renewal off."
  type        = list(string)
  default     = []
  nullable    = false
  validation {
    condition     = alltrue([for cidr in var.genesis_bootstrap_renewal_cidrs : can(cidrhost(cidr, 0)) && !endswith(cidr, "/0")])
    error_message = "Use networks such as \"192.0.2.10/32\", and not all addresses."
  }
}

# AppRole auth for direct logins and for Agents outside Kubernetes. Turning it off on an
# install that has it removes the mount, and with it every role and login on that mount.
variable "enable_approle" {
  description = "Create the approle auth mount with its roles, issuer policies, quotas and role ID outputs."
  type        = bool
  default     = true
  nullable    = false
}

# Kubernetes auth for an OpenBao Agent in a pod. The mount must already exist.
variable "kubernetes_auth_mount" {
  description = "Path of the existing Kubernetes auth mount, without the auth/ prefix."
  type        = string
  default     = "kubernetes"
  nullable    = false
  validation {
    condition = (
      can(regex("^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$", var.kubernetes_auth_mount)) &&
      !startswith(var.kubernetes_auth_mount, "auth/")
    )
    error_message = "Use the mount path alone, such as \"kubernetes\", without auth/ or outer slashes."
  }
  # AppRole roles live under the same path layout, so this would overwrite them. That also
  # holds for an approle mount of somebody else, with enable_approle = false.
  validation {
    condition     = !contains(["approle", "cert"], var.kubernetes_auth_mount)
    error_message = "approle and cert are not Kubernetes auth mounts."
  }
}

variable "kubernetes_auth_audience" {
  description = "Exact audience of the projected ServiceAccount token. Matches the Helm chart's default."
  type        = string
  default     = "openbao"
  nullable    = false
  validation {
    condition     = can(regex("^[^\\s*,]+$", var.kubernetes_auth_audience))
    error_message = "Use one exact audience, without spaces, commas or wildcards."
  }
}

variable "permesi_kubernetes_agent" {
  description = "Exact pod identity of the Permesi Agent. Null creates no Kubernetes auth role."
  type = object({
    namespace       = string
    service_account = string
  })
  default = null
  validation {
    condition = var.permesi_kubernetes_agent == null || (
      can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.permesi_kubernetes_agent.namespace)) &&
      can(regex("^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", var.permesi_kubernetes_agent.service_account))
    )
    error_message = "Name one exact namespace and ServiceAccount; wildcards and lists are not accepted."
  }
}

variable "genesis_kubernetes_agent" {
  description = "Exact pod identity of the Genesis Agent. Null creates no Kubernetes auth role."
  type = object({
    namespace       = string
    service_account = string
  })
  default = null
  validation {
    condition = var.genesis_kubernetes_agent == null || (
      can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.genesis_kubernetes_agent.namespace)) &&
      can(regex("^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", var.genesis_kubernetes_agent.service_account))
    )
    error_message = "Name one exact namespace and ServiceAccount; wildcards and lists are not accepted."
  }
  validation {
    condition     = var.genesis_kubernetes_agent == null || var.genesis_kubernetes_agent != var.permesi_kubernetes_agent
    error_message = "Permesi and Genesis need different ServiceAccounts: a shared one could log in as either."
  }
}

variable "permesi_kubernetes_upgrade" {
  description = "Exact pod identity of the Permesi schema upgrade Job. Null creates no login for it. Needs db/sql/separate_owner.sql first."
  type = object({
    namespace       = string
    service_account = string
  })
  default = null
  validation {
    condition = var.permesi_kubernetes_upgrade == null || (
      can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.permesi_kubernetes_upgrade.namespace)) &&
      can(regex("^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", var.permesi_kubernetes_upgrade.service_account))
    )
    error_message = "Name one exact namespace and ServiceAccount; wildcards and lists are not accepted."
  }
  validation {
    condition = var.permesi_kubernetes_upgrade == null || (
      var.permesi_kubernetes_upgrade != var.permesi_kubernetes_agent && var.permesi_kubernetes_upgrade != var.genesis_kubernetes_agent
    )
    error_message = "The upgrade needs a ServiceAccount of its own: a shared one would let the running service change tables."
  }
}

variable "permesi_upgrade_seconds" {
  description = "How long the database login of a schema upgrade lasts. OpenBao ends its session after that, which undoes an unfinished upgrade."
  type        = number
  default     = 900
  validation {
    condition     = var.permesi_upgrade_seconds >= 300 && var.permesi_upgrade_seconds <= 14400 && var.permesi_upgrade_seconds == floor(var.permesi_upgrade_seconds)
    error_message = "Use 300 to 14400 seconds."
  }
}

variable "permesi_kubernetes_cleanup" {
  description = "Exact pod identity of the Permesi cleanup CronJob. Null creates no login for it. Needs db/sql/cleanup_role.sql first."
  type = object({
    namespace       = string
    service_account = string
  })
  default = null
  validation {
    condition = var.permesi_kubernetes_cleanup == null || (
      can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.permesi_kubernetes_cleanup.namespace)) &&
      can(regex("^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", var.permesi_kubernetes_cleanup.service_account))
    )
    error_message = "Name one exact namespace and ServiceAccount; wildcards and lists are not accepted."
  }
  validation {
    condition = var.permesi_kubernetes_cleanup == null || !contains([
      var.permesi_kubernetes_agent, var.genesis_kubernetes_agent, var.permesi_kubernetes_upgrade
    ], var.permesi_kubernetes_cleanup)
    error_message = "The cleanup needs a ServiceAccount of its own, not one of a service or of another Job."
  }
}

variable "genesis_kubernetes_cleanup" {
  description = "Exact pod identity of the Genesis cleanup CronJob. Null creates no login for it. Needs db/sql/cleanup_role.sql first."
  type = object({
    namespace       = string
    service_account = string
  })
  default = null
  validation {
    condition = var.genesis_kubernetes_cleanup == null || (
      can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.genesis_kubernetes_cleanup.namespace)) &&
      can(regex("^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$", var.genesis_kubernetes_cleanup.service_account))
    )
    error_message = "Name one exact namespace and ServiceAccount; wildcards and lists are not accepted."
  }
  validation {
    condition = var.genesis_kubernetes_cleanup == null || !contains([
      var.permesi_kubernetes_agent, var.genesis_kubernetes_agent, var.permesi_kubernetes_upgrade, var.permesi_kubernetes_cleanup
    ], var.genesis_kubernetes_cleanup)
    error_message = "The cleanup needs a ServiceAccount of its own, not one of a service or of another Job."
  }
}

variable "cleanup_seconds" {
  description = "How long the database login of a cleanup lasts. OpenBao ends its session after that, which undoes an unfinished cleanup."
  type        = number
  default     = 900
  validation {
    condition     = var.cleanup_seconds >= 300 && var.cleanup_seconds <= 14400 && var.cleanup_seconds == floor(var.cleanup_seconds)
    error_message = "Use 300 to 14400 seconds."
  }
}

variable "genesis_login_connection_limit" {
  description = "Maximum simultaneous PostgreSQL connections per Genesis lease."
  type        = number
  default     = 10
  validation {
    condition     = var.genesis_login_connection_limit >= 1 && var.genesis_login_connection_limit == floor(var.genesis_login_connection_limit) && var.genesis_login_connection_limit <= 2147483647
    error_message = "Use a positive PostgreSQL connection limit."
  }
}

variable "genesis_quota_rate" {
  description = "Requests per second per source IP and reachable node for each edge path."
  type        = number
  default     = 30
  validation {
    condition     = var.genesis_quota_rate >= 1 && var.genesis_quota_rate == floor(var.genesis_quota_rate)
    error_message = "Rate must be a positive integer."
  }
}
