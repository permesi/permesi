# ----------------------------------------------------------------------------
# Transit - Permesi (TOTP and provider secret protection, and OIDC signing-key foundation)
# ----------------------------------------------------------------------------
# Every key ignores the oldest version it still accepts. Operators raise it by hand to withdraw a
# leaked or trimmed version, and an apply must never bring that version back.
resource "vault_mount" "transit_permesi" {
  path        = "transit/permesi"
  type        = "transit"
  description = "Permesi encryption and OIDC signing keys"
}

resource "vault_transit_secret_backend_key" "permesi_totp" {
  backend            = vault_mount.transit_permesi.path # "transit/permesi"
  name               = "totp"
  type               = "chacha20-poly1305"
  auto_rotate_period = 2592000 # 30 days

  lifecycle {
    ignore_changes = [min_decryption_version, min_encryption_version]
  }
}

# Client secrets of sign-in providers, encrypted directly by OpenBao. Rotation keeps every
# version, so a secret stored long ago stays readable.
resource "vault_transit_secret_backend_key" "permesi_identity_providers" {
  backend            = vault_mount.transit_permesi.path
  name               = "identity-providers"
  type               = "chacha20-poly1305"
  auto_rotate_period = 2592000 # 30 days

  lifecycle {
    ignore_changes = [min_decryption_version, min_encryption_version]
  }
}

# ----------------------------------------------------------------------------
# Transit - Genesis (Admission token signing)
# ----------------------------------------------------------------------------
resource "vault_mount" "transit_genesis" {
  path        = "transit/genesis"
  type        = "transit"
  description = "Genesis admission token signing"
}

resource "vault_transit_secret_backend_key" "genesis_signing" {
  backend = vault_mount.transit_genesis.path
  name    = "genesis-signing"
  type    = "ed25519"
  # Operators stage, publish and activate admission versions explicitly.
  auto_rotate_period = 0

  lifecycle {
    ignore_changes = [min_decryption_version, min_encryption_version]
  }
}

# OIDC signing is distinct from TOTP encryption and Genesis admission keys.
resource "vault_transit_secret_backend_key" "permesi_oidc" {
  backend                = vault_mount.transit_permesi.path
  name                   = "oidc-signing"
  type                   = "rsa-2048"
  exportable             = false
  allow_plaintext_backup = false
  deletion_allowed       = false
  auto_rotate_period     = 2592000 # Retain prior public versions for verification.

  lifecycle {
    ignore_changes = [min_decryption_version, min_encryption_version]
  }
}
