path "auth/token/lookup-self" { capabilities = ["read"] }

# totp
path "transit/permesi/decrypt/totp" { capabilities = ["update"] }

# Generate a new DEK (plaintext + wrapped). Needed for initial DEK and rotations.
path "transit/permesi/datakey/plaintext/totp" { capabilities = ["update"] }

# Client secrets of sign-in providers. Rotation and export remain operator-only.
path "transit/permesi/encrypt/identity-providers" { capabilities = ["update"] }
path "transit/permesi/decrypt/identity-providers" { capabilities = ["update"] }

path "secret/permesi/data/admission-authority" { capabilities = ["read"] }
path "secret/permesi/data/email-outbox" { capabilities = ["read"] }
path "secret/permesi/data/smtp" { capabilities = ["read"] }
path "secret/permesi/data/avatar-s3" { capabilities = ["read"] }
path "secret/permesi/data/turnstile" { capabilities = ["read"] }
path "secret/permesi/data/config" { capabilities = ["read"] }

path "database/creds/permesi" { capabilities = ["read"] }

path "auth/token/renew-self" { capabilities = ["update"] }
path "sys/leases/renew" {
  capabilities = ["update"]
  required_parameters = ["lease_id"]
  allowed_parameters = {
    "lease_id"  = ["database/creds/permesi/*"]
    "increment" = []
  }
}

# Runtime reads verification material and signs; rotation, retirement and export remain operator-only.
path "transit/permesi/keys/oidc-signing" { capabilities = ["read"] }
path "transit/permesi/sign/oidc-signing" { capabilities = ["update"] }
