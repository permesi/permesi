# One deployment is an instance: a Permesi and a Genesis with their databases. A second one on
# the same OpenBao gets a namespace of its own, so every path, policy and login below exists
# once per instance and a token of one is worth nothing in the other. See README.md.
provider "vault" {
  namespace = var.instance
}

# OpenBao manages quotas only from its root namespace, whatever they apply to.
provider "vault" {
  alias = "cluster"
}

locals {
  # The names db/sql/00_init.sql gives the databases and roles of this instance.
  prefix = var.instance == null ? "" : "${var.instance}_"
  database_owner = {
    permesi = coalesce(var.permesi_database_username, "openbao_${local.prefix}permesi")
    genesis = coalesce(var.genesis_database_username, "openbao_${local.prefix}genesis")
  }
}

# Remembers in the state whose it is. Applying it without the name, or with another one, would
# rename everything of the instance; this stops the plan instead.
resource "terraform_data" "instance" {
  count            = var.instance == null ? 0 : 1
  triggers_replace = var.instance
  lifecycle {
    prevent_destroy = true
  }
}
