# Setup & Deployment Guide

This guide describes how to set up the Permesi IAM stack. It remains agnostic of your specific orchestration (systemd, Podman, Kubernetes) and focuses on the core requirements: **Postgres 19** and **OpenBao**. For architecture, security policies, and feature guides, see the [Documentation Index](docs/README.md).

Use a disposable environment while the deployment is being prototyped. For local
development, [`just start`](README.md#quick-start-full-local-stack) provisions
PostgreSQL and generates the two database owner passwords automatically.

## 1. Prerequisites

- **Postgres 19**: The primary data store.
- **OpenBao**: Used for secret storage and cryptographic operations (Transit engine).
- **OpenTofu** (1.11 or later; 1.13 is tested): Required to provision and configure the OpenBao instance.
- **SMTP relay.** Permesi requires SMTP configuration for verification mail. The
  local stack uses Mailpit. For other environments, use a relay with verified
  TLS and provision the outbox key ring in OpenBao. See [registration and
  delivery setup](docs/registration-security.md).
- **Container Runtime**: Podman, to run the pre-built service images.
- **Web Server**: (Nginx, HAProxy, or similar) To serve the static frontend assets.

---

## 2. Artifacts & Images

Permesi publishes container images and build artifacts for testing deployments.

- **Genesis Service**: `ghcr.io/permesi/genesis` ([Package Info](https://github.com/orgs/permesi/packages/container/package/genesis))
- **Permesi Service**: `ghcr.io/permesi/permesi` ([Package Info](https://github.com/orgs/permesi/packages/container/package/permesi))
- **Frontend (Web Console)**:
  - Container image: `ghcr.io/permesi/web`
  - Static artifact: `permesi-web-dist-[version].tar.gz` from the [Latest Releases](https://github.com/permesi/permesi/releases).

---

## 3. Database Configuration (Postgres 19)

Permesi requires a Postgres 19 instance. You can find the initialization and service schemas in the repository under `db/sql/`.

PostgreSQL 19 warns at login when a role's password expires within `password_expiration_warning_threshold` (7 days by default). OpenBao creates the services' database users with a `VALID UNTIL` only hours ahead, so every new pooled connection would log that warning. Set `password_expiration_warning_threshold = 0` in `postgresql.conf` on servers the services connect to with password authentication.

1.  **Bootstrap the databases and roles**: `db/sql/00_init.sql` is the only production entrypoint, and you run it unchanged. It creates the `genesis` and `permesi` databases, the OpenBao root roles (`openbao_permesi`, `openbao_genesis`) and the runtime roles (`permesi_runtime`, `genesis_runtime`), then applies both service schemas and the permission verifier itself, so there are no separate schema scripts to run. It loads no test data, and Genesis has no client afterwards. There's no default password either: the two owner passwords come from `PERMESI_DB_OWNER_PASSWORD` and `GENESIS_DB_OWNER_PASSWORD`, and the script rejects missing, empty, equal or placeholder values before it changes anything. The [database SQL README](db/sql/README.md#bootstrapping) covers the ownership checks and rerun rules.

    The script reconnects to each service database over the same TCP connection settings, first as the administrator and then as that database's owner. libpq therefore needs a mode-0600 passfile with three entries: the administrator, `openbao_permesi` on `permesi` and `openbao_genesis` on `genesis`. The snippet below builds that file inside a Bash subshell, points libpq at it alone, runs the bootstrap and deletes only its own temporary directory on exit, failure, hangup, interrupt or termination. The administrator password never leaves that subshell and nothing is left to clean up.

    Start by putting the two owner passwords in your shell. Generate them explicitly here, or inject them from your secret manager so they reach the environment without appearing on a command line. Switch shell tracing off first (or use a shell that never traces), because a traced assignment prints its value:

    ```bash
    set +x
    PERMESI_DB_OWNER_PASSWORD=$(openssl rand -hex 32)
    GENESIS_DB_OWNER_PASSWORD=$(openssl rand -hex 32)
    ```

    Store the pair in your secret manager (through stdin, never as an argument and never echoed). Section 4 needs the same two values, and a rerun needs the originals. The snippet refuses to start without them. Then run it from the repository root, after editing the first line for your server:

    ```bash
    DB_HOST=db.internal DB_PORT=5432 DB_CA=/etc/permesi/db-ca.pem DB_ADMIN=postgres
    (
      set +x -eu
      umask 077
      for v in $(compgen -v PG); do unset "$v"; done
      export PGHOST=$DB_HOST PGPORT=$DB_PORT PGSSLMODE=verify-full PGSSLROOTCERT=$DB_CA PGCONNECT_TIMEOUT=10
      : "${PERMESI_DB_OWNER_PASSWORD:?set both owner passwords first}"
      : "${GENESIS_DB_OWNER_PASSWORD:?set both owner passwords first}"
      export PERMESI_DB_OWNER_PASSWORD GENESIS_DB_OWNER_PASSWORD
      [ -f db/sql/00_init.sql ] || { echo 'run this from the repository root' >&2; exit 2; }
      entry() {
        local out= x
        for x in "$@"; do
          case $x in '' | *$'\n'* | *$'\r'*) echo 'empty or multi-line passfile field' >&2; exit 2 ;; esac
          x=${x//\\/\\\\}; out+=${out:+:}${x//:/\\:}
        done
        printf '%s\n' "$out"
      }
      d=
      trap '[ -z "$d" ] || rm -rf -- "$d"' EXIT
      trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
      unset ADMIN_PW
      IFS= read -rsp 'Administrator password: ' ADMIN_PW; echo >&2
      d=$(mktemp -d)
      export PGPASSFILE=$d/pgpass
      {
        entry "$PGHOST" "$PGPORT" '*' "$DB_ADMIN" "$ADMIN_PW"
        entry "$PGHOST" "$PGPORT" permesi openbao_permesi "$PERMESI_DB_OWNER_PASSWORD"
        entry "$PGHOST" "$PGPORT" genesis openbao_genesis "$GENESIS_DB_OWNER_PASSWORD"
      } > "$PGPASSFILE"
      unset ADMIN_PW
      psql -X --no-password -U "$DB_ADMIN" -d postgres -f db/sql/00_init.sql
    )
    status=$?; [ "$status" -eq 0 ] && echo 'bootstrap finished' || { echo "bootstrap FAILED with status $status, see the error above" >&2; false; }
    ```

    The snippet switches tracing off before it touches a secret and unsets `ADMIN_PW` before reading it, so neither a traced shell nor an exported variable of that name can expose or pass on the administrator password. It also clears every inherited `PG*` variable first, because libpq prefers an ambient `PGPASSWORD`, service file, host or SSL setting over the passfile and the `verify-full` check. It escapes `:` and `\` in each passfile field and rejects an empty field or one containing a carriage return or line feed. Any failure exits the subshell nonzero, prints `bootstrap FAILED` with that status and leaves the last command failing. The status is read after the subshell, not through `&&`, because `set -e` is ignored inside a subshell that is part of an `&&` list. The SQL itself rejects a missing, empty, equal or placeholder owner password before it changes anything. The bootstrap creates what's missing, never drops a database or role, and refuses an unsupported existing layout instead of migrating it. A rerun against the same cluster needs the original owner values and doesn't rotate them. This is the procedure for a fresh cluster: once OpenBao has rotated its root credentials (`rotate-root`, see section 4) it owns those passwords, and changing or recovering the credentials of an existing production cluster is a separate, reviewed operation that this guide doesn't cover. The administrator commands in the steps below prompt for the administrator password themselves.

2.  **Connectivity.** Configure each service with a URL for its database.
    OpenBao supplies the runtime login, so leave the username and password
    out of the URL. Use verified TLS for remote PostgreSQL, as in this example.

    ```text
    postgres://db.internal:5432/permesi?sslmode=verify-full&sslrootcert=/etc/permesi/db-ca.pem
    ```

    Use the `genesis` database in the Genesis URL. Supported query parameters
    include `sslmode`, `sslrootcert`, `sslcert`, `sslkey`, `host`, `hostaddr`,
    `port`, `dbname`, `application_name`, `options` and
    `statement-cache-capacity`. The services reject `connect_timeout`, `user`
    and `password` in the query.

3.  **Load pg_cron jobs** (see the pg_cron setup section below):

    ```sh
    psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/cron_jobs.sql
    ```

4.  **Verify the setup**:

    ```sh
    psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/check.sql
    ```

5.  **Verify OpenBao DB connectivity** (after OpenTofu applies):

    ```sh
    export BAO_ADDR="https://openbao.example.com:8200"
    export BAO_TOKEN="your-root-token"
    bao read database/creds/permesi
    bao read database/creds/genesis
    ```

    These reads are safe in production; they only request short-lived credentials.

### pg_cron setup (one-time)

Permesi uses `pg_cron` for scheduled maintenance tasks when available:

- Genesis partition rollover (`genesis_tokens_rollover()` from `db/sql/partitioning.sql`)
- Permesi token cleanup (`cleanup_expired_tokens()` from `db/sql/02_permesi.sql`)
- Job registration is centralized in `db/sql/cron_jobs.sql` (run against `postgres`)

To enable `pg_cron` (copy/paste recipe):

1. Install the extension package for your Postgres version:

```sh
# Debian/Ubuntu
sudo apt-get update
sudo apt-get install postgresql-19-cron

# RHEL/Fedora
sudo dnf install postgresql19-contrib

# macOS (Homebrew)
brew install postgresql@19
```

2. Enable `pg_cron` in `postgresql.conf` and restart Postgres (cron is centralized in the
   `postgres` database):

```
shared_preload_libraries = 'pg_cron'
cron.database_name = 'postgres'
```

3. Restart Postgres (example):

```sh
sudo systemctl restart postgresql
```

4. The bootstrap already loaded the maintenance functions (`partitioning.sql` through the
   Genesis schema and `cleanup_expired_tokens()` through the Permesi schema), so there's
   nothing to run before registering the jobs.

5. Register cron jobs from the `postgres` database:

```sh
psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/cron_jobs.sql
```

If `pg_cron` is not enabled, you can run the maintenance functions from system cron or manually.
For a one-off cleanup in Permesi, run `db/sql/maintenance.sql` against the `permesi` database.

### Reset / Uninstall (dev/test only)

If you need to remove everything created by the bootstrap SQL (databases, schemas, roles),
run the reset script against the `postgres` database as a superuser:

```sh
psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/reset_all.sql
```

This terminates active connections, drops the `genesis` and `permesi` databases, and removes
the OpenBao root and runtime roles. It is destructive and cannot be undone.

---

## 4. OpenBao Configuration (OpenTofu)

OpenBao is central to the security of the stack. We provide an **OpenTofu** module in `openbao/contrib/opentofu` that automates the setup of secret engines, transit keys, policies, cert-auth roles, and the OpenBao-managed PKI hierarchy for future service certificates. It is the recommended way to keep the configuration consistent, reproducible, and easy to maintain.

The module writes its state only encrypted. The data key comes from a Transit key on the same OpenBao, `transit/opentofu/keys/permesi-state`, which the module cannot manage itself, so create it once before the first apply. The PostgreSQL root passwords are write-only: they reach OpenBao but never the state or a saved plan.

### Running OpenTofu
```bash
cd openbao/contrib/opentofu
# The API-compatible hashicorp/vault provider reads VAULT_*; the state key provider reads BAO_*.
export VAULT_ADDR="https://openbao.example.com:8200" VAULT_TOKEN="your-root-token"
export BAO_ADDR="$VAULT_ADDR" BAO_TOKEN="$VAULT_TOKEN"
bao secrets enable -path=transit/opentofu transit
bao write -f transit/opentofu/keys/permesi-state type=aes256-gcm96
tofu init -lockfile=readonly
```

The apply takes the database target, `database_sslmode` and the two owner passwords from `TF_VAR_*`, which is the lowest-precedence input. A `terraform.tfvars` or `*.auto.tfvars` file, a `-var` or `-var-file` argument, or arguments injected through `TF_CLI_ARGS` and `TF_CLI_ARGS_apply` all outrank it, and a stray one could silently replace the host or move `database_sslmode` away from `verify-full`. The snippet therefore refuses to run if any of those files or variables is present, and it refuses `TF_LOG*` too, because debug logging can capture provider traffic. It reserves every database input for itself: any inherited `TF_VAR_*` is refused, except the nonsecret `TF_VAR_pki_*` settings. The module's PKI URLs default to `*.example.invalid` placeholders, so for a real deployment export `TF_VAR_pki_root_issuing_certificates_url`, `TF_VAR_pki_root_crl_distribution_points_url`, `TF_VAR_pki_int_issuing_certificates_url` and `TF_VAR_pki_int_crl_distribution_points_url` with your reviewed values (and any other `pki_*` input you need to change) before running it. This path takes no variable file, because a file would outrank everything the snippet protects. The snippet switches tracing off first and exports the passwords only inside its own subshell. It reads `DB_HOST` and `DB_PORT` from the shell where you ran section 3 and refuses to run if either is unset or empty; it never sets them itself.

```bash
(
  set +x -eu
  for v in $(compgen -e); do
    case $v in
      TF_VAR_pki_*) ;;
      TF_CLI_ARGS* | TF_LOG* | TF_VAR_*) echo "unset $v first: it can override the reviewed inputs" >&2; exit 2 ;;
    esac
  done
  for f in terraform.tfvars terraform.tfvars.json *.auto.tfvars *.auto.tfvars.json; do
    [ ! -e "$f" ] || { echo "move $f away: it outranks the TF_VAR_* inputs" >&2; exit 2; }
  done
  : "${DB_HOST:?set DB_HOST and DB_PORT as in section 3 first}"
  : "${DB_PORT:?set DB_HOST and DB_PORT as in section 3 first}"
  : "${PERMESI_DB_OWNER_PASSWORD:?set both owner passwords first}"
  : "${GENESIS_DB_OWNER_PASSWORD:?set both owner passwords first}"
  export TF_VAR_database_host=$DB_HOST TF_VAR_database_port=$DB_PORT TF_VAR_database_sslmode=verify-full
  export TF_VAR_permesi_database_password=$PERMESI_DB_OWNER_PASSWORD
  export TF_VAR_genesis_database_password=$GENESIS_DB_OWNER_PASSWORD
  tofu apply
)
status=$?; [ "$status" -eq 0 ] && echo 'apply finished' || { echo "apply FAILED or was refused with status $status, see the error above" >&2; false; }
```

OpenBao must trust the database CA for `verify-full`. The passwords are the very pair `00_init.sql` used, so OpenBao can log in as `openbao_permesi` and `openbao_genesis`. They reach OpenBao but never the state or a saved plan. After the first apply, rotate them with `bao write -f database/rotate-root/permesi` and `.../genesis`, then drop them from your shell:

```bash
unset PERMESI_DB_OWNER_PASSWORD GENESIS_DB_OWNER_PASSWORD
```

The provider lock file is committed, so `-lockfile=readonly` installs exactly the reviewed provider builds. Losing the Transit key makes the state unreadable; it is backed up with OpenBao itself, and the module's [README](openbao/contrib/opentofu/README.md#state-encryption) covers recovery, other key providers and migrating an existing Terraform state.

Refer to [openbao/README.md](openbao/README.md) for provisioned resources and its [production readiness checklist](openbao/README.md#production-readiness-checklist) (HA failover, auto-unseal, backups/restore drills, and renewal alerts).

### OpenTofu tests
`just openbao-tofu-test` checks formatting, validates the module and runs `tofu test` against mocked providers, so the plan-time assertions on PKI, cert auth, database TLS, write-only passwords and quota paths need no server. `just openbao-tofu-test-live` provisions throwaway OpenBao and PostgreSQL containers from zero and checks every engine the services use, including the refusals between Permesi and Genesis, that neither service can use the state key, and a re-apply after OpenBao rotates the root passwords.

### Cert auth sanity check (CLI)

To verify cert-auth roles and TLS client material, run:

```sh
export BAO_ADDR="https://openbao.example.com:8200"
export BAO_CACERT="/etc/permesi/bootstrap/ca_cert.pem"
export BAO_CLIENT_CERT="/etc/permesi/bootstrap/cert_file.pem"
export BAO_CLIENT_KEY="/etc/permesi/bootstrap/key_file.pem"

bao login -method=cert -path=auth/cert name=permesi-agent
```

Repeat with the Genesis bootstrap certificate and the `genesis-agent` role.

### OpenBao Agent sidecar (cert auth)

Use OpenBao Agent as a sidecar to authenticate via cert auth and render templates. This removes the
need for a local proxy and lets you generate TLS material from a single config. The minimal agent
configs in `openbao/contrib/opentofu/README.md` already include cert-auth and TLS templates.

Keep the agent running continuously so it can renew the cert-auth token and re-issue TLS
certificates before the 24h TTL expires. If the agent stops long enough for the runtime certs or
auth token to expire, the services will lose TLS material and can get stuck until the agent is
restarted with valid bootstrap certificates.

Run the agent as a long-lived service so it can renew tokens and rotate certificates:

```sh
bao agent -config=/etc/openbao/agent.hcl
```

### Quadlet example (systemd)

Below is a tuned Quadlet setup that assumes OpenBao Agent writes TLS material under `/run/permesi`
and `/run/genesis`.

`/root/permesi.env` (static, long-lived values; required values shown first):
```
PERMESI_DSN=postgres://postgres@localhost:5432/permesi
PERMESI_OPENBAO_URL=https://openbao.example.com:8200
PERMESI_ADMISSION_ISS=https://genesis.permesi.localhost
PERMESI_ADMISSION_AUD=permesi
PERMESI_FRONTEND_BASE_URL=https://permesi.example.com
```
The admission and frontend settings are optional but recommended for typical deployments.
For reference: Issuer (`ISS`) identifies the token issuer, and audience (`AUD`) is the expected
intended recipient of the token.

`/root/genesis.env` (static, long-lived values; required values shown first):
```
GENESIS_DSN=postgres://postgres@localhost:5432/genesis
GENESIS_OPENBAO_URL=https://openbao.example.com:8200
```

Both services require OpenBao-issued TLS material and must trust a single OpenBao PKI CA shared by the services. Defaults are:
`/run/permesi/tls.bundle.pem` and `/run/genesis/tls.bundle.pem`.
Override paths with:
`PERMESI_TLS_PEM_BUNDLE` and `GENESIS_TLS_PEM_BUNDLE`.
Before enabling admission, initialize its authority in the core KV mount using
`scripts/admission-authority initialize 1` with the bootstrap operator identity for a fresh key. For an existing install, initialize with its active Transit version and set the same `GENESIS_ADMISSION_SIGNING_VERSION`.
The local OpenBao recipe performs the initial create with compare-and-set.

Genesis serves public zero-token endpoints used by the frontend, and it is expected to sit
behind Cloudflare or HAProxy for scale and edge protection.

Quadlet unit (`permesi.container`):
```
[Unit]
Description=permesi
After=network.target
Wants=network.target
Requires=openbao.service
Requires=openbao-agent-permesi.service

[Container]
Image=ghcr.io/permesi/permesi:latest
Network=host
AutoUpdate=registry
EnvironmentFile=/root/permesi.env

[Service]
Restart=always

[Install]
WantedBy=default.target
```

Quadlet unit (`genesis.container`):
```
[Unit]
Description=genesis
After=network.target
Wants=network.target
Requires=openbao.service
Requires=openbao-agent-genesis.service

[Container]
Image=ghcr.io/permesi/genesis:latest
Network=host
AutoUpdate=registry
EnvironmentFile=/root/genesis.env

[Service]
Restart=always

[Install]
WantedBy=default.target
```

Notes:
- Keep `/root/permesi.env` and `/root/genesis.env` owned by root with `0600` permissions.
- **Agent Mode**: Set `PERMESI_OPENBAO_URL` to a socket path (e.g., `/run/openbao/proxy.sock`). AppRole credentials (`OPENBAO_ROLE_ID`, etc.) are not needed. Ensure OpenBao Agent is configured with `use_auto_auth_token = true` in its `api_proxy` stanza. This is the preferred mode as it avoids writing secrets to disk.
- **TCP Mode**: If using AppRole without an Agent, ensure `OPENBAO_ROLE_ID` and `OPENBAO_SECRET_ID` (or `OPENBAO_WRAPPED_TOKEN`) are provided in the environment files.


### Manual Configuration Recipe (Reference)

If you cannot use OpenTofu, this section gives the manual steps for the mounts, Transit
keys, KV secrets, policies and certificate login roles. Run every command from the
repository root. It is not a complete replacement for the module: the PKI hierarchy and
roles, the AppRole roles, the database engine and the Genesis rate-limit quotas are
described only in section F, by the settings that matter for security, and have to be
created from the module's files.

### A. Enable Secret Engines and Auth Methods
```bash
# Enable cert auth for OpenBao Agent and bootstrap workflows
bao auth enable cert

# Enable Transit for TOTP secret protection and token signing
bao secrets enable -path=transit/permesi transit
bao secrets enable -path=transit/genesis transit

# Enable KV v2 for OPAQUE server seeds
bao secrets enable -path=secret/permesi kv-v2

# (Optional) Enable Database engine if using OpenBao-managed DB credentials
bao secrets enable database
```

### B. Configure Transit Keys
Permesi uses ChaCha20-Poly1305 to protect TOTP data-encryption keys and RSA-2048 to sign
OAuth and OIDC tokens, while Genesis uses Ed25519 for signing admission tokens. These
match `openbao/contrib/opentofu/transit.tf`.

```bash
# Permesi TOTP protection key
bao write transit/permesi/keys/totp type=chacha20-poly1305
bao write transit/permesi/keys/totp/config auto_rotate_period=30d

# Permesi OAuth/OIDC signing key; earlier versions stay published for verification
bao write transit/permesi/keys/oidc-signing type=rsa-2048 exportable=false allow_plaintext_backup=false
bao write transit/permesi/keys/oidc-signing/config auto_rotate_period=30d deletion_allowed=false

# Genesis admission signing key. It is not rotated automatically: an operator stages,
# publishes and activates each version through the admission authority described above.
bao write transit/genesis/keys/genesis-signing type=ed25519
```

### C. Configure OPAQUE Seed
Permesi requires a persistent 32-byte base64-encoded seed for the OPAQUE protocol.
If this seed changes, all existing OPAQUE registrations will no longer validate; users
will need to re-register or reset their credentials.

```bash
$ SEED=$(openssl rand -base64 32)
$ PEPPER=$(openssl rand -base64 32)
$ bao kv put secret/permesi/config opaque_server_seed="$SEED" mfa_recovery_pepper="$PEPPER"
```

### C2. Provision the mail records
Permesi won't start without the KV v2 record `email-outbox`, which holds its mail key ring.
It also reads the record `smtp`, the relay login, when
`PERMESI_SMTP_CREDENTIAL_SOURCE=openbao`. Neither record comes from OpenTofu and neither
appears in this recipe's snippets, so create them by hand after the OPAQUE seed and before
the first start of Permesi.

Three things have to be in place first. The KV v2 mount from section A must exist, because
both records live on it. The credential you write with must be your core operator
boundary's KV administration credential, not the service's AppRole, since the `permesi`
policy from section D can only read these records. And the database must be freshly
provisioned from section 3, because Permesi refuses one without the canonical mail layout.
The section D policies already carry the read grants for both records, so applying them
before or after this step makes no difference.

The record shapes, the stdin and create-only write forms, the startup errors and the
staged key rotation (add the new key, activate it, confirm that no pending job needs the
old one, then remove it) are in the
[OpenTofu README](openbao/contrib/opentofu/README.md#5-provision-the-mail-key-ring-and-relay-credentials).
Follow it for the writes, and keep key material out of command arguments, shell history
and OpenTofu variables.

For a separately authorized one-message check of an external relay, see the
[operator SMTP smoke](docs/smtp-external-smoke.md). It sends one synthetic message and
reports relay acceptance, not inbox delivery. Do not run it in ordinary QA.

### D. Define Service Policies
The policies are the files the OpenTofu module applies. Write them from the repository
instead of copying their contents, so a manual install cannot drift from what the
services are tested against. Each service policy limits lease renewal to the service's
own database leases, and the Genesis policy pins the parameters of a signing request.

```bash
bao policy write permesi openbao/contrib/opentofu/policies/permesi-policy.hcl
bao policy write genesis openbao/contrib/opentofu/policies/genesis-policy.hcl
bao policy write permesi-agent openbao/contrib/opentofu/policies/permesi-agent.hcl
bao policy write genesis-agent openbao/contrib/opentofu/policies/genesis-agent.hcl
bao policy write permesi-operators openbao/contrib/opentofu/policies/operator-policy.hcl
```

The `permesi` policy reads the admission authority record at
`secret/permesi/data/admission-authority`. Create it before starting Permesi with
`scripts/admission-authority initialize 1`, as described above; until it exists Permesi rejects
every admission token.

### E. Cert Auth Setup
Create cert-auth roles for the OpenBao Agent bootstrap certificates so the agent can
authenticate, issue the service's TLS material and proxy the service's own requests. Each
role carries the agent policy and the service policy, and not the `default` policy,
mirroring `openbao/contrib/opentofu/auth_cert.tf`. The DNS SANs must match the bootstrap
certificates. Cert auth was enabled in section A.

```bash
bao write auth/cert/certs/permesi-agent \
  display_name="permesi-agent" \
  token_policies="permesi-agent,permesi" \
  token_no_default_policy=true \
  token_ttl=3600 token_max_ttl=14400 \
  certificate=@/path/to/pki-int.pem \
  allowed_dns_sans="api.permesi.localhost"

bao write auth/cert/certs/genesis-agent \
  display_name="genesis-agent" \
  token_policies="genesis-agent,genesis" \
  token_no_default_policy=true \
  token_ttl=3600 token_max_ttl=14400 \
  certificate=@/path/to/pki-int.pem \
  allowed_dns_sans="genesis.permesi.localhost"
```

### F. What This Recipe Does Not Create
The module also provisions the resources below. Create them from its files; the settings
named here are the ones a hand-made equivalent most easily gets wrong.

- **PKI** (`pki.tf`): the root and intermediate CAs and four roles on `pki-int`. The
  `permesi-runtime` and `genesis-runtime` roles, which the Agent policies issue from,
  must be server-only: `server_flag=true client_flag=false ext_key_usage=ServerAuth`.
  OpenBao sets `client_flag=true` by default. A runtime certificate shares its issuer
  and DNS SAN with the bootstrap certificate, so one that also allowed client
  authentication could be presented to cert auth to obtain the service's OpenBao
  token. Only the `*-bootstrap` roles issue client certificates.
- **AppRole** (`approle.tf`), for services that log in without an Agent: each role has
  `token_no_default_policy=true`, `secret_id_num_uses=1` and `secret_id_ttl=3600`, so
  a SecretID works once and expires within the hour.
- **Database engine** (`databases.tf`): the connections, and the roles whose creation
  statements grant each dynamic user only its service's runtime role (section 3).
- **Rate-limit quotas** (`quotas.tf`): six `genesis-*` quotas on the Genesis edge
  paths: signing, database credentials, the runtime PKI role its Agent issues from,
  the bootstrap PKI role an operator issues from, and its two login roles. The
  quotas limit those paths; they grant nothing. Neither Genesis nor its Agent may
  issue bootstrap certificates.

---

## 5. Service Configuration

Both services are configured via environment variables.

### Common OpenBao Variables
Each service reads its own copy of these, prefixed with `PERMESI_` or `GENESIS_` (for example `PERMESI_OPENBAO_URL`). Unprefixed names are not read.
- `<PREFIX>_OPENBAO_URL`: The OpenBao API endpoint. Supports two modes:
  - **TCP**: `https://openbao.internal:8200` (requires a RoleID and a SecretID or wrapped token).
  - **Agent**: `/run/openbao/proxy.sock` or `unix:///run/openbao/proxy.sock` (Recommended; requires OpenBao Agent with `api_proxy`).
- `<PREFIX>_OPENBAO_WRAPPED_TOKEN`: A short-lived wrapped token provided by OpenBao Agent (TCP mode only).
- `<PREFIX>_OPENBAO_ROLE_ID`: AppRole RoleID (TCP mode only).
- `<PREFIX>_OPENBAO_SECRET_ID`: AppRole SecretID (TCP mode only).

### Service Specifics
- **Genesis**: Requires `GENESIS_DSN`.
- **Permesi**: Requires `PERMESI_DSN` and read access to the core KV admission authority.

Permesi enforces authentication limits in PostgreSQL across replicas. The
defaults use a 600-second window, 100 attempts per IP/action, 10 attempts per
account/action, and cluster-wide per-purpose pending-state ceilings (10,000 login,
1,000 reauthentication, 1,000 per registration purpose, and 1,000 MFA, with 16
pending rows per subject/purpose). Override them with
`PERMESI_AUTH_RATE_LIMIT_WINDOW_SECONDS`, `PERMESI_AUTH_RATE_LIMIT_IP_ATTEMPTS`,
`PERMESI_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS`, `PERMESI_AUTH_MAX_PENDING_STATES`,
and `PERMESI_AUTH_PENDING_*`. Forwarded client-IP headers are trusted only when
explicitly configured via `PERMESI_AUTH_TRUSTED_PROXIES` (or
`PERMESI_AUTH_TRUST_UNIX_PROXY` for a restricted same-host Unix edge); see
[authentication operations](docs/authentication-operations.md).

---

## 6. Frontend Deployment

The frontend is a static bundle that runs entirely in the browser. You can deploy it either as static files or from the published `ghcr.io/permesi/web` image.

1.  **Download**: Get the latest `permesi-web-dist.tar.gz` from the release page.
2.  **Extract**: Unpack the archive into your web server's root directory (e.g., `/var/www/permesi`).
3.  **Configure**: The frontend reads runtime overrides from `config.js` in the extracted folder.
    - Set `api_base_url` and `token_base_url` to your public endpoints.
4.  **Serve**: Configure your web server to serve the directory. Ensure it handles Single Page Application (SPA) routing by redirecting unknown paths to `index.html`.

### Mail links and the front door

`PERMESI_FRONTEND_BASE_URL` does two separate jobs. Its origin part is the trusted frontend origin for CORS and the OAuth and WebAuthn checks. The optional path after it is only the public mail base that Permesi puts in front of `/verify-email` and `/reset-password` when it composes a link. Adding a prefix to mail links never changes the OAuth origin.

Write the origin as a canonical HTTPS origin, exactly as Permesi serializes it: `https://`, a lowercase host, no userinfo, no default `:443`, and no path in the origin part. The prefix is a run of slash-separated segments with no trailing slash. Each segment is nonempty and uses only letters, digits and `-._~`, and a segment that is just `.` or `..` is rejected.

Both links carry the one-time token in the URL fragment, for example `https://permesi.example.com/console/verify-email#token=...`. With no prefix (`https://permesi.example.com`) the links already point at the pages, and you need no redirect. The bundled prefix is `/console`, and a link under it needs a fixed alias on your front door. A browser keeps the original fragment across a redirect whose `Location` carries none (RFC 9110, section 10.2.2), so the browser doesn't send the fragment in the navigation or redirect HTTP requests, and the page sends the token to the API when the user takes the verification or reset action.

Add exactly these two aliases, each a fixed same-origin 308 to the page, and nothing broader. A target never uses the request host, scheme, query or token.

The shipped OCI image (`apps/web/nginx.conf`) already contains:

```nginx
location = /console/verify-email {
    absolute_redirect off;
    return 308 /verify-email;
}

location = /console/reset-password {
    absolute_redirect off;
    return 308 /reset-password;
}
```

The Cloudflare Pages bundle (`apps/web/public/_redirects`) already contains:

```
/console/verify-email /verify-email 308
/console/reset-password /reset-password 308
```

For a custom prefix such as `https://permesi.example.com/mail/a`, write the same pair with your prefix and keep each rule an exact match: `location = /mail/a/verify-email` and `location = /mail/a/reset-password` in nginx, or `/mail/a/verify-email /verify-email 308` and `/mail/a/reset-password /reset-password 308` in a Pages `_redirects` file. The allowed prefix characters hold no wildcard or placeholder syntax for either format. Don't use a prefix wildcard, a regular expression or a catch-all for this: a path like `/mail/a/verify-email/` or `/mail/a/verify-emailx` must not gain an alias. The shipped nginx comment says its `return` drops the query. Nothing here shows how Pages treats a query, and a mail link has none, so don't depend on either.

The check below sends a few HEAD requests to your own front door. It needs no token or mailbox and doesn't follow redirects. Set `FRONT_DOOR` to your canonical HTTPS origin and `MAIL_PREFIX` to your prefix. `-q` must be curl's first argument, so a stray `.curlrc` can't change the result. If your front door uses a private CA that your system doesn't trust, add `--cacert` with that CA file and nothing else. Never add `--insecure`. The subshell stops with curl's own error if a transfer fails, so a failed request can't pass as an empty result.

```bash
(
  set -eu
  FRONT_DOOR=https://permesi.example.com
  MAIL_PREFIX=/console
  for path in /verify-email /reset-password /verify-email/ /reset-password/ /verify-emailx /reset-passwordx; do
    url="$FRONT_DOOR$MAIL_PREFIX$path"
    headers=$(curl -q --silent --show-error --head "$url")
    printf '== %s\n%s\n' "$url" "$(printf '%s\n' "$headers" | tr -d '\r' | grep -iE '^(HTTP/|location:)' || true)"
  done
)
```

For the first two paths, expect status `308` and a `Location` that points at the fixed page. With the shipped nginx rules the header is exactly the relative path `/verify-email` or `/reset-password`. For a Pages deployment the file sets fixed same-origin path targets, and this guide doesn't assert the exact wire form. Accept a `Location` that is root-relative, meaning it begins with a single `/`, or an absolute URL on your own HTTPS origin, whose path is the correct fixed target, and that carries no token and no fragment. Reject one that begins with `//`, one on another origin, and one with a fragment. For the other four paths, expect no 308 whose `Location` is one of those two pages. Judge anything else on those nearby URLs yourself, because this guide doesn't predict how each front door answers them. A `Location` on another origin, or one that repeats a path or query from the request, means a rule is broader than the pair above.

### Deploying with Helm

Use matching application images, canonical SQL and the durable-SMTP
`permesi-helm` chart. The published 0.6.1 image and SQL pins predate this
contract. For unpublished builds, prepare a candidate fixture from the exact
application commit and all three locally built image digests. The chart
repository documents the [candidate procedure](https://github.com/permesi/permesi-helm/blob/sandbox/docs/install-guide.md#qualifying-candidate-application-images).

For production, set `permesi.smtp.host`, `port`, `from`, `tls` and
`credentialSource` in the stack values. For a private relay CA, set
`permesi.smtp.ca.existingConfigMap` and its PEM `key`. The chart mounts the
public CA read-only. Store the `email-outbox` key ring and optional `smtp`
credentials in OpenBao as described in section C2. Restore the original ring
with the database so queued links remain usable. Set the frontend HTTPS base
and its trusted browser origin together.

The disposable quickstart passes distinct owner passwords to canonical SQL,
seeds its synthetic Genesis client, and serves the browser and API on a
single HTTPS origin. Its private Mailpit relay requires verified STARTTLS.
The verifier obtains the signup link from the captured email and checks
browser binding and single use. Production deployments use the operator's
relay. The [Helm chart guide](https://github.com/permesi/permesi-helm/blob/sandbox/charts/permesi/README.md#smtp-and-authentication-email)
describes the deployment values.

---

## 7. Initial Platform Bootstrap

Once the services are running:

1.  **Generate Operator Token**: Create a short-lived OpenBao token with the `permesi-operators` policy:
    ```bash
    bao token create -policy=permesi-operators -period=24h
    ```
2.  **Claim Admin**:
    - Visit `https://your-domain.com/console/admin/claim`.
    - Provide the OpenBao token.
    - This process will promote your user account to a **Platform Operator**.
3.  **Elevate**: Whenever you need to perform sensitive tasks, use the "Elevate" feature with a fresh OpenBao token to gain temporary admin privileges.
