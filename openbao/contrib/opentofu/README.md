# Permesi OpenBao Configuration with OpenTofu

This OpenTofu module provides a production-ready configuration for OpenBao to support the Permesi and Genesis services.

## Features

- **AppRole**: Configures direct login roles, runtime PKI Agent roles, and dedicated
  wrapped-SecretID issuers for both services. On by default; see [Running without AppRole](#running-without-approle). See the [Agent AppRole guide](../../README.md#agent-approle-with-single-use-secretids).
- **Kubernetes auth (optional)**: Adds an Agent role per service to an existing Kubernetes auth mount. Off by default; see [Kubernetes auth roles for the Agent](#kubernetes-auth-roles-for-the-agent).
- **Transit**: Sets up the TOTP protection key (`totp`), the key for client secrets of sign-in providers (`identity-providers`) and admission token signing key (`genesis-signing`).
- **KV Store**: Generates and stores the persistent OPAQUE seed and MFA recovery pepper under `secret/permesi/config`.
- **Database Engine**: Configures dynamic Postgres credentials for both services, including lease renewals that extend the Postgres role expiration and the statements OpenBao uses to rotate its root database credentials. OpenBao does not rotate them on a schedule (that is a Vault Enterprise feature): run `bao write -f database/rotate-root/permesi` and `.../genesis` once after the first apply, so only OpenBao knows the passwords, and again on your own schedule. The root passwords are write-only attributes from ephemeral variables, so they never reach the state or a saved plan.
- **Policies**: Implements least-privilege policies for services and operators.
- **PKI (TLS certificates)**: Establishes a root + intermediate PKI hierarchy, service-scoped issuance roles, and cert-auth roles for OpenBao Agent-based certificate delivery. Runtime certificates are server-only (`client_flag = false`); only the longer-lived bootstrap certificates carry `ClientAuth` and can log in to cert auth. They can [renew themselves](#renew-the-bootstrap-certificate) if you allow it.

## State encryption

The state still holds sensitive values: the generated OPAQUE seed and MFA recovery pepper, AppRole role IDs and the PKI certificates. The module therefore declares OpenTofu state encryption in `main.tf`: every state and saved-plan write is AES-GCM encrypted under a data key from the OpenBao Transit key `transit/opentofu/keys/permesi-state`, fetched with `BAO_ADDR` and `BAO_TOKEN` (the key provider also accepts `VAULT_TOKEN`). Without a token that may use that key, `tofu plan`, `output` and `show` fail instead of reading the state. Saved plans are `enforced`, so a plan is never written in the clear.

The key must exist before the first `tofu init`, and the module does not manage it, because a module cannot manage the key that protects its own state. Create it once with `bao secrets enable -path=transit/opentofu transit` and `bao write -f transit/opentofu/keys/permesi-state type=aes256-gcm96`; `just openbao-tofu-apply` does this in development. Grant the operator who runs OpenTofu `update` on `transit/opentofu/datakey/plaintext/permesi-state` and `transit/opentofu/decrypt/permesi-state`, and nothing else on that mount. No service policy grants it.

Losing the Transit key makes the state unrecoverable, so it is covered by the same backups and restore drills as OpenBao. The state only describes that OpenBao, so losing both together loses nothing you could still use. To keep the state key outside the OpenBao it configures (another OpenBao, a cloud KMS or a PBKDF2 passphrase), set `TF_ENCRYPTION`: its blocks override the ones in `main.tf` with the same name, and a `state` block given there must repeat `method`. Keep never committing `.tfstate` files or variable files that contain secrets.

**Migrating an existing Terraform state.** OpenTofu reads a local `terraform.tfstate` written by Terraform, but the module used to live in `openbao/contrib/terraform`, and its untracked state stays there after the move. Applying without it would start from an empty state against an OpenBao that is already provisioned. Create the state key first (above), then move the state and run both `init` and the first `apply` with a one-time unencrypted fallback, because `init` already reads the state:

```bash
mv ../terraform/terraform.tfstate terraform.tfstate
export TF_ENCRYPTION='method "unencrypted" "migrate" {}
state {
  method = method.aes_gcm.state
  fallback {
    method = method.unencrypted.migrate
  }
}'
tofu init -lockfile=readonly
tofu apply
unset TF_ENCRYPTION
```

The apply writes the state back encrypted. Then delete every plaintext leftover: `terraform.tfstate.backup` here if `jq 'has("encrypted_data")' terraform.tfstate.backup` prints `false` (it holds the previous unencrypted state), and `../terraform/terraform.tfstate.backup`, `../terraform/.terraform` and the old directory itself. `just openbao-tofu-apply` does all of this in development, and refuses to choose when both directories hold a state.

The first apply also moves the root passwords to write-only attributes. OpenBao verifies a connection whenever its password is sent, so if a root password has been rotated since the bootstrap, sending the stale bootstrap password fails that apply without changing anything. In that case add `-var permesi_database_password_version=0` and/or `-var genesis_database_password_version=0` for each rotated connection, and keep that value. Raise a connection's version only after resetting its root password in PostgreSQL; the versions are separate so that recovering one service does not resend the other's stale password.

## Usage

1. **Set OpenBao Authentication**:
   ```bash
   export VAULT_ADDR="https://your-openbao:8200"
   export VAULT_TOKEN="your-root-token"
   export BAO_ADDR="$VAULT_ADDR" BAO_TOKEN="$VAULT_TOKEN"
   ```

   This module uses the API-compatible `hashicorp/vault` provider, which keeps its `vault_*` resource names and reads `VAULT_ADDR`/`VAULT_TOKEN` rather than the `BAO_*` variables of the `bao` CLI. The state encryption key provider reads `BAO_ADDR`/`BAO_TOKEN`. Use a real TLS certificate and keep TLS verification enabled. For private PKI, set `VAULT_CACERT` (or `VAULT_CAPATH`) instead of disabling verification.

2. **Configure Variables**:
   You can provide required variables in two ways. Both examples below are generic, and neither is a step in the guarded production apply. That apply follows [SETUP.md](../../../SETUP.md#running-opentofu) directly and may pre-export only the nonsecret PKI, DNS name and Kubernetes role inputs it allows:

   In production, keep OpenBao TLS verification enabled, use Postgres TLS
   (`database_sslmode = "verify-full"` or `"verify-ca"`) and ensure OpenBao trusts the
   database CA. AppRole SecretIDs are single-use with a one-hour TTL
   (`secret_id_num_uses = 1`, `secret_id_ttl = 3600` in `approle.tf`). Arrange
   fresh delivery for each authentication.

   For PKI, set the issuing/CRL URLs to routable endpoints served by OpenBao. The defaults in `variables.tf` and `terraform.tfvars.example` are placeholders (`*.example.invalid`) and must be overridden for real deployments. The PKI hierarchy uses ECDSA P-256 by default to keep interoperability strong with HAProxy and Cloudflare. If you want to move to Ed25519 later, update the PKI key parameters in `openbao/contrib/opentofu/pki.tf` only after confirming downstream compatibility.

   For the database secrets engine, OpenBao needs a dedicated Postgres "root" user per connection. Those users should be non-superuser roles with `LOGIN` + `CREATEROLE`, be able to terminate sessions during revocation (`pg_signal_backend`), and own the target database objects they grant privileges on. The unchanged `db/sql/00_init.sql` creates `openbao_permesi` and `openbao_genesis` with these properties, in development and in production alike. It ships no password: the administrator supplies two distinct, nonempty owner passwords through `PERMESI_DB_OWNER_PASSWORD` and `GENESIS_DB_OWNER_PASSWORD`, and the script rejects missing, equal or placeholder values. [SETUP.md](../../../SETUP.md#3-database-configuration-postgres-19) has the runnable invocation, and the [database SQL README](../../../db/sql/README.md#bootstrapping) has its rules. The same two values are this module's `permesi_database_password` and `genesis_database_password`: OpenBao has to log in with the credentials the bootstrap created, so the module has no password default of its own. Local dev follows the same contract. `just postgres` generates a random pair per checkout in an owner-only file beside the PostgreSQL data directory, and `just openbao-tofu-apply` passes it through a private temporary variable file that it removes on exit and redacts from its apply output. Dev data without that file is refused rather than migrated.

   This module uses a "runtime role" pattern: OpenBao-minted login roles only receive membership in a NOLOGIN role (`permesi_runtime` / `genesis_runtime`) which holds the database/schema/table grants. This keeps privileges centralized (one place to audit/change) and avoids short-lived users owning persistent database objects. Ensure the OpenBao root users can `GRANT` those runtime roles (by owning them or via `WITH ADMIN OPTION`).

   **Option A: Environment Variables (not for the guarded production apply)**
   Prefix any variable name with `TF_VAR_`:
   ```bash
   export TF_VAR_database_host="db.internal"
   # database_sslmode defaults to verify-full; OpenBao must trust the database CA.
   export TF_VAR_permesi_database_username="openbao_permesi"
   # The two owner passwords handed to 00_init.sql, from a protected environment.
   export TF_VAR_permesi_database_password="$PERMESI_DB_OWNER_PASSWORD"
   export TF_VAR_genesis_database_username="openbao_genesis"
   export TF_VAR_genesis_database_password="$GENESIS_DB_OWNER_PASSWORD"
   ```

   The passwords are ephemeral and write-only, so they never reach the state or a saved plan. Keep them out of command arguments, shell history and any committed file.

   **Option B: `terraform.tfvars` file (local development only)**
   Create a file named `terraform.tfvars` (this file is ignored by git) for a local run. It is separate from the guarded production workflow, never an alternative inside it: that snippet refuses to run while the file exists. It holds no passwords: pass those with `TF_VAR_*` as above.
   ```hcl
   database_host     = "db.internal"
   permesi_database_username = "openbao_permesi"
   genesis_database_username = "openbao_genesis"
   # database_sslmode stays at its verify-full default. The local dev recipe sets
   # "disable" for its plain-TCP container itself; never copy that into production.
   pki_root_issuing_certificates_url = "https://openbao.example.invalid/v1/pki-root/ca"
   pki_root_crl_distribution_points_url = "https://openbao.example.invalid/v1/pki-root/crl"
   pki_int_issuing_certificates_url = "https://openbao.example.invalid/v1/pki-int/ca"
   pki_int_crl_distribution_points_url = "https://openbao.example.invalid/v1/pki-int/crl"
   ```

   **Precedence.** `TF_VAR_*` is the lowest-precedence input. `terraform.tfvars`, `*.auto.tfvars`, `-var`, `-var-file` and arguments injected through `TF_CLI_ARGS` or `TF_CLI_ARGS_apply` all override it, so a leftover file can silently replace `database_host` or weaken `database_sslmode`. The [SETUP.md apply snippet](../../../SETUP.md#running-opentofu) refuses to run when any of them, `TF_LOG*` or an inherited `TF_VAR_*` other than the nonsecret PKI, DNS name and Kubernetes role settings it lists is present, and it takes no variable file. A production setup therefore passes its reviewed values for those as environment variables instead of a local `terraform.tfvars`. `just openbao-tofu-apply` passes its own `-var-file`, which outranks local tfvars by design.

3. **Initialize and Apply** (after creating the state key, see [State encryption](#state-encryption)):
   ```bash
   tofu init -lockfile=readonly
   tofu apply
   ```

   `.terraform.lock.hcl` is committed with checksums for every platform, and `-lockfile=readonly` refuses any provider build that does not match it. After changing a provider version, run `tofu init -upgrade` and commit the updated lock file.

4. **Set the DNS names**:
   `permesi_dns_sans` and `genesis_dns_sans` list the exact names each service's certificates may carry. The runtime and bootstrap PKI roles issue only those, and the cert-auth role accepts only those. They default to the development names `auth.permesi.localhost` and `genesis.permesi.localhost`. Wildcards, IP addresses, single labels such as `localhost` and a name used by both services are refused.
   ```bash
   export TF_VAR_permesi_dns_sans='["auth.example.com"]'
   export TF_VAR_genesis_dns_sans='["genesis.example.com"]'
   ```

   A changed name applies to new certificates and logins at once. An Agent that uses cert auth can no longer log in with a bootstrap certificate for a removed name, and its template can no longer renew that name. List the old and the new name together, issue a new bootstrap certificate and update the Agent's template, then remove the old name.

5. **OpenBao audit device**:
   OpenBao does not allow audit devices to be enabled through the API, so this module does not
   manage one. Declare it in the server configuration instead (see `openbao/audit.hcl` for the
   development example) and make sure the OpenBao service user can write to the log path.

### Kubernetes auth roles for the Agent

Use Kubernetes auth for an OpenBao Agent that runs in a pod, and AppRole for one on a VM. With Kubernetes auth the pod's own projected token is the credential, so there is no SecretID to deliver.

The auth mount belongs to the cluster operator: this module neither creates nor configures it. Prepare it first, as described in the [OpenBao guide](../../README.md#agent-with-kubernetes-auth), then name the exact pod identity of each service:

```bash
export TF_VAR_permesi_kubernetes_agent='{namespace="permesi",service_account="permesi"}'
export TF_VAR_genesis_kubernetes_agent='{namespace="permesi",service_account="permesi-genesis"}'
# Only when they differ from these defaults:
export TF_VAR_kubernetes_auth_mount="kubernetes" TF_VAR_kubernetes_auth_audience="openbao"
```

Each variable adds one role, `permesi-agent` or `genesis-agent`, with the policies and token limits of the Agent AppRole of the same name: two hours, renewable up to 24 hours, without the `default` policy. Leaving a variable unset creates no role, and unsetting it later removes the role. The Genesis role also gets the `genesis-kubernetes-agent` rate-limit quota.

A role accepts one ServiceAccount in one namespace, with one audience. The module refuses wildcards, lists and one ServiceAccount for both services. Give each service its own ServiceAccount, because every pod that runs under it can log in. The default audience `openbao` matches the Helm chart's `openbao.agent.auth.audience`; set the chart's `openbao.agent.auth.role` to the role name.

### Login for the schema upgrade Job

`permesi_kubernetes_upgrade` lets one Kubernetes Job upgrade the database of Permesi. Run [`separate_owner.sql`](../../../SETUP.md#upgrade-with-a-login-that-openbao-issues) first, then name the ServiceAccount of the Job:

```bash
export TF_VAR_permesi_kubernetes_upgrade='{namespace="permesi",service_account="permesi-upgrade"}'
```

This adds the Kubernetes auth role, the policy and the database role `permesi-upgrade`. The login acts as `permesi_schema_owner`, so it can change every Permesi table, and nothing else: no other database, no new roles, no secrets. It ends with the Job's token, after 15 minutes at the latest; OpenBao then closes its session, which undoes an unfinished upgrade. For a large database raise `permesi_upgrade_seconds`, up to four hours. The module refuses the ServiceAccount of a service here, and the policies of the services do not reach this login.

### Logins for the cleanup CronJobs

Only for a PostgreSQL [without pg_cron](../../../SETUP.md#daily-cleanup-without-pg_cron). `permesi_kubernetes_cleanup` and `genesis_kubernetes_cleanup` let one Kubernetes CronJob each run the daily cleanup. Run `cleanup_role.sql` in both databases first, then name the ServiceAccounts of the Jobs:

```bash
export TF_VAR_permesi_kubernetes_cleanup='{namespace="permesi",service_account="permesi-cleanup"}'
export TF_VAR_genesis_kubernetes_cleanup='{namespace="permesi",service_account="permesi-genesis-cleanup"}'
```

The charts call the ServiceAccount `<fullname>-cleanup`. The names above are those of the `permesi-stack` chart installed as `permesi`; a `genesis` chart of its own, installed as `genesis`, has `genesis-cleanup`. `kubectl get serviceaccounts` shows them once the CronJobs are on.

Each adds a Kubernetes auth role, a policy and a database role, called `permesi-cleanup` or `genesis-cleanup`. The login can call `daily_cleanup()` in the database of its service and nothing else. It ends with the Job's token, after `cleanup_seconds` (15 minutes) at the latest; an unfinished cleanup is then undone.

### A second instance

`instance` applies the module for another Permesi and Genesis on the same OpenBao, in an OpenBao namespace of that name and with a state of its own. Without it nothing changes. Follow [A second instance on the same servers](../../../docs/second-instance.md).

### Running without AppRole

`enable_approle` (default `true`) creates the `approle` auth mount and everything that needs it: the direct, Agent and issuer roles, the secret-id-issuer policies, the `genesis-approle` and `genesis-approle-agent` quotas and the role ID outputs. Set it to `false` when both services log in another way, such as Kubernetes auth, or when this OpenBao already has an `approle` mount that belongs to something else:

```bash
export TF_VAR_enable_approle=false
```

The module then creates none of these and neither reads nor changes an `approle` mount outside its own state. Do not import such a mount into this module: a mount in its state is removed when the switch is off. Without the switch, an apply on such an OpenBao fails because the path is already in use, after it may have created other resources. Keep the variable set for every later apply.

An install from before this variable needs no action. Its first plan lists six resources that "have moved", such as `vault_auth_backend.approle` to `vault_auth_backend.approle[0]`, with nothing to add, change or destroy. The next apply records the new addresses in the state; until then `tofu plan -detailed-exitcode` returns 2. **Setting `false` on an install that uses AppRole removes its mount**, which ends every AppRole login and revokes the tokens issued through it. Move the services to another login first. The development recipes `just openbao-tofu-env` and `just dev-env` need AppRole.

## Post-Deployment

### 1. Retrieve Service Credentials
This step is for AppRole logins; skip it with `enable_approle=false`.

OpenTofu outputs the `RoleID` for both services. To complete the configuration, generate a `SecretID` for each role.

For production, prefer response-wrapped SecretIDs (short-lived wrapping tokens) so you never have to handle the raw SecretID in logs or shells:

```bash
# Get permesi RoleID (or check tofu output)
bao read auth/approle/role/permesi/role-id

# Generate permesi SecretID as a wrapped token (recommended)
bao write -wrap-ttl=10m -f auth/approle/role/permesi/secret-id -field=wrapping_token

# Repeat for genesis
bao write -wrap-ttl=10m -f auth/approle/role/genesis/secret-id -field=wrapping_token
```

### 2. Generate Platform Operator Token
To perform the initial "Admin Claim" in the Permesi web console, you need a token with the `permesi-operators` policy:

```bash
bao token create -policy=permesi-operators -period=2h -field=token
```

### 3. Verification
You can verify the configuration via the OpenBao CLI:
```bash
# Check Transit keys
bao read transit/permesi/keys/totp
bao read transit/permesi/keys/identity-providers
bao read transit/genesis/keys/genesis-signing

# Check OPAQUE seed
bao kv get secret/permesi/config
```

### 4. PKI Bootstrap and OpenBao Agent cert auth
The PKI hierarchy provides short-lived runtime roles (`permesi-runtime`, `genesis-runtime`) and longer-lived bootstrap roles (`permesi-bootstrap`, `genesis-bootstrap`) intended only for OpenBao Agent cert-auth onboarding. Bootstrap certificates should be rotated on a slower cadence and never used directly for service TLS. OpenBao must be configured to accept cert-auth logins and trust the issuing chain used by the bootstrap certificates.

OpenBao Agent renders templates when the underlying secret changes. For PKI templates, that means the first render issues a certificate, and subsequent renders happen when the agent renews and re-issues the certificate before the TTL expires. Keep the agent running continuously so it can renew its auth token and rotate certificates on schedule.
If the agent is stopped long enough for the cert-auth token and runtime certificates to expire, it
cannot re-issue certs until restarted with valid bootstrap certificates.
After an Agent restart or a new login, the service normally
[replaces its database credentials while running](../../README.md#agent-tokens-and-database-leases).

Issue the first bootstrap certificate on the server itself, as root in Bash, once for each service. The
package of the service and the program `bao` are installed. The package has also made the user of the Agent,
`openbao-agent-permesi` or `openbao-agent-genesis`. Set
`BAO_ADDR`, `BAO_CACERT` with the CA of OpenBao's own HTTPS address, and `BAO_TOKEN` with the token of an operator who may
use `pki-int/sign/<service>-bootstrap`. The key is made here and is neither shown nor sent: OpenBao signs a request for it.

```bash
(
  set -eu -o pipefail; umask 077
  service=permesi name=auth.example.com
  agent=openbao-agent-$service dir=/etc/$service/bootstrap
  install -d -o "$agent" -g "$agent" -m 0700 "$dir"
  install -o "$agent" -g "$agent" -m 0600 "$BAO_CACERT" "$dir/ca_cert.pem"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/key.new"
  openssl req -new -key "$dir/key.new" -subj "/CN=$name" -addext "subjectAltName=DNS:$name" |
    bao write -field=certificate "pki-int/sign/$service-bootstrap" csr=- ttl=720h > "$dir/cert.new"
  chown "$agent:$agent" "$dir/key.new" "$dir/cert.new"
  mv "$dir/key.new" "$dir/key_file.pem"
  mv "$dir/cert.new" "$dir/cert_file.pem"
)
```

For Genesis use `service=genesis` and its own name. Do not use `bao write pki-int/issue/...` for this: it makes the key
in OpenBao and prints it. `ca_cert.pem` is not the CA that signs the bootstrap certificate.

**Owner and mode.** Each Agent has a system user of its own, `openbao-agent-<service>`. `/etc/<service>/bootstrap`
belongs to it with the mode `0700`, and so do its files with `0600`. Nobody else may read them, because the key is the
login of the Agent: not the service, not the other Agent, and not the user `openbao`, under which an OpenBao server on
the same computer runs. `/etc/<service>` itself stays `root:<service>` with `0750`, as the packages create it; the Agent
gets through it with the group of its unit. If your Agents still run as `openbao`, see
[Move an Agent to a user of its own](#move-an-agent-to-a-user-of-its-own).

[`contrib/openbao-agent`](../../../contrib/openbao-agent) holds a minimal OpenBao Agent config for each service, to authenticate via cert auth and render runtime TLS certificates. The packages install them under `/usr/share/doc/<service>`. Copy them to `/etc/openbao/permesi.hcl` and `/etc/openbao/genesis.hcl`, then change the OpenBao address and the `common_name`. They hold no secret: leave them `root:root` with the mode `0644`, because the Agent reads them with the group of its service. Run the agent as a long-lived service (for example, `bao agent -config=/etc/openbao/agent.hcl`) so it can renew tokens and rotate certificates before TTLs expire.

The requested names must be allowed by the PKI role: the defaults are `auth.permesi.localhost` and `genesis.permesi.localhost`. Set `permesi_dns_sans` and `genesis_dns_sans` to your production names, and the PKI and cert-auth roles follow.

Omit the `cache` block, even an empty one: the services renew their own database
leases, and Agent can otherwise return a login already revoked on the server.

The systemd units for these Agents are in the same places. Copy them to `/etc/systemd/system`, under the names that
the service units require: `openbao-agent-permesi.service` and `openbao-agent-genesis.service`. The packages of
Permesi and Genesis create the system users `permesi` and `genesis`; when you install from an archive instead, run
`useradd --system --shell /usr/sbin/nologin permesi` and
`useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin openbao-agent-permesi`, and both again for `genesis`.

Each Agent unit owns its service's runtime directory and runs as its own
user with the service's group. The owner and group can connect to the socket
(`0660`) and read the TLS bundle (`0640`). Keep unrelated users out of that
group. The service units in `contrib/systemd` do not declare `RuntimeDirectory`. They
wait until both files are there, however long OpenBao is down. With these units a
restart of the Agent restarts its service too.

Keep the bootstrap pair on protected persistent storage and replace it as a
matched pair before expiry, by hand or as in [Renew the bootstrap
certificate](#renew-the-bootstrap-certificate). With `reload = true`, the cert method rereads
the pair at the next login, not on every request. Restart the helper to use it
immediately. See also the [optional split setup](../../README.md#optional-proxy-on-a-systemd-server).

#### Move an Agent to a user of its own

The examples up to 0.7.8 run both Agents as `openbao`, which is also the user of an OpenBao server. Each Agent can then
read the key of the other. An update of the packages creates the new users and changes nothing else: your units, Agent
files and keys stay as they are and keep working. Move the Agents when it suits you, and before you turn on the renewal
below.

Move one Agent, check its service, then move the other. The service is away for a few seconds. As root in Bash:

```bash
(
  set -eu
  service=permesi
  agent=openbao-agent-$service unit=/etc/systemd/system/openbao-agent-$service.service file=/etc/openbao/$service.hcl
  id "$agent" >/dev/null
  sed -i "s/^User=openbao$/User=$agent/" "$unit"
  sed -i -E "s/^( *socket_user *= *)\"openbao\"/\1\"$agent\"/" "$file"
  grep -q "^User=$agent$" "$unit"; grep -q "socket_user.*\"$agent\"" "$file"
  setpriv --reuid "$agent" --regid "$service" --clear-groups test -r "$file"
  systemctl daemon-reload
  systemctl stop "openbao-agent-$service.service"
  chown -R "$agent:$agent" "/etc/$service/bootstrap"
  rm -f /etc/systemd/system/openbao-bootstrap-*@"$service".service.d/user.conf
  systemctl daemon-reload
  systemctl start "$service.service"
)
```

If it stops before the service is stopped, the Agent still runs as before, but its unit or its file may be changed
already. Correct what it names, for example a file of the Agent that only `openbao` may read, which needs `root:root`
with `0644`, and run it again, or go back as below. Then check that the service answers and that the socket and the
bundle belong to the new user and the group of the service:

```bash
systemctl is-active openbao-agent-permesi.service permesi.service
ls -l /run/permesi /etc/permesi/bootstrap
journalctl -u permesi.service -n 20
```

While you are at it, compare your file with the example of this version, and restart the Agent after a change:

- `max_backoff = "30s"` belongs in the block `method "cert"`. Without it an Agent can wait five minutes more when
  OpenBao comes back after a longer time.
- The block `sink "file"` in the file for Genesis is not needed. Remove it: it writes the token of the Agent to
  `/run/genesis/openbao-token`, where the service can read it.

**To go back,** run this for the service. It takes the renewal and its check along, if you have turned them on already:

```bash
(
  set -eu
  service=permesi
  agent=openbao-agent-$service unit=/etc/systemd/system/openbao-agent-$service.service file=/etc/openbao/$service.hcl
  sed -i "s/^User=$agent$/User=openbao/" "$unit"
  sed -i -E "s/^( *socket_user *= *)\"$agent\"/\1\"openbao\"/" "$file"
  for job in renew check; do
    install -d "/etc/systemd/system/openbao-bootstrap-$job@$service.service.d"
    printf '[Service]\nUser=openbao\n' > "/etc/systemd/system/openbao-bootstrap-$job@$service.service.d/user.conf"
  done
  systemctl daemon-reload
  systemctl stop "openbao-agent-$service.service"
  chown -R openbao:openbao "/etc/$service/bootstrap"
  systemctl start "$service.service"
)
```

Check the service as above. With the renewal turned on, also renew once by hand and run the check, both as in step 5 of the
next section. If one of them fails, the certificate would end without a word: correct it before you leave the server.

#### Renew the bootstrap certificate

A bootstrap certificate lasts 7 days by default and 30 days at most. Once it has ended, the Agent cannot log in
again: its services stop within a day, and somebody has to issue a new certificate by hand. Nothing renews it until
you turn this on. A daily timer then makes a new key on the server, lets OpenBao sign it and replaces the old pair once a third
of its lifetime is over. With the 30 days it asks for, OpenBao or the server can be away for about 19 days.

Keep the order: OpenTofu cannot see how the Agent on your server is set up, so the server is made ready and
checked first. Each Agent has its own user already, see above.

1. **The Agent keeps its certificate to itself.** The block `vault` in `/etc/openbao/<service>.hcl` must not have
   `client_cert` and `client_key`. Older examples put them there. The ones in `auto_auth` stay: the certificate is for the
   login of the Agent and for its renewal, not for requests of the service. Take the unit of this version too, because it
   finishes an interrupted replacement when the Agent starts. It replaces your copy, so put changes of your own into a
   drop-in first. For Permesi; its service restarts with the Agent:

   ```bash
   sudo sed -i '/^vault {/,/^}/{/client_cert\|client_key/d}' /etc/openbao/permesi.hcl
   sudo install -m 0644 /usr/share/doc/permesi/openbao-agent-permesi.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl restart openbao-agent-permesi.service
   ```

2. **Install the script and check this.** The files are in `contrib/openbao-agent`, and the packages have them in
   `/usr/share/doc/<service>`. Here for Permesi:

   ```bash
   cd /usr/share/doc/permesi
   sudo install -m 0755 openbao-bootstrap-renew /usr/local/sbin/
   sudo install -m 0644 openbao-bootstrap-*@.service openbao-bootstrap-*@.timer /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo /usr/local/sbin/openbao-bootstrap-renew check-socket permesi
   ```

   The last command tries to log in through the socket, as the service could. Go on only if it says
   `the service cannot use the certificate of its Agent`.

3. **Find the address from which OpenBao sees the server.** The renewal is bound to it, so that a copied key is of no use
   elsewhere. That holds only if OpenBao sees the server's own address, and no other computer can send from it. Do not turn
   the renewal on if several servers reach OpenBao through one NAT address, or through a proxy or load balancer, unless it
   passes the real address on and OpenBao trusts only it to do so: `x_forwarded_for_authorized_addrs` or
   `proxy_protocol_behavior = "deny_unauthorized"` with `proxy_protocol_authorized_addrs` on the listener.

   The audit log of OpenBao has the address of each login as `remote_address`. Test it too. With an operator token:

   ```bash
   bao write auth/token/roles/address-test token_bound_cidrs=192.0.2.10/32 token_explicit_max_ttl=5m
   bao token create -role=address-test -policy=default -ttl=5m -field=token
   ```

   Run `bao token lookup` with this token in `BAO_TOKEN` on the server, where it must work, and on another computer that
   takes the same way to OpenBao, where it must say `permission denied`. Then `bao delete auth/token/roles/address-test`.

4. **Allow it in the module** with that address:

   ```bash
   export TF_VAR_permesi_bootstrap_renewal_cidrs='["192.0.2.10/32"]'
   export TF_VAR_genesis_bootstrap_renewal_cidrs='["192.0.2.10/32"]'
   ```

   Each variable adds a certificate login, `permesi-renew` or `genesis-renew`. It accepts the same certificate as the
   Agent's login, only from these addresses, and its token signs one certificate for the names of its service. Set the
   variable of a service only after its step 2, and keep it set for every later apply. Then apply the module of this
   version in the directory with your state, with all your other variables and the apply block of this version's
   [SETUP.md](../../../SETUP.md#running-opentofu); an older copy of the block refuses these variables. It asks for the
   owner passwords although they are not sent again. If you have rotated them since, any text will do, except for a
   state from before the write-only passwords, see [State encryption](#state-encryption). The plan adds three resources
   for each service and changes none.

5. **Renew once by hand,** which shows that all of it works, then turn on both timers:

   ```bash
   echo 'BAO_ADDR=https://openbao.example.com:8200' | sudo tee /etc/openbao/permesi-renew.env
   sudo env BAO_ADDR=https://openbao.example.com:8200 /usr/local/sbin/openbao-bootstrap-renew renew-now permesi
   sudo systemctl start openbao-bootstrap-check@permesi.service
   sudo systemctl enable --now openbao-bootstrap-renew@permesi.timer openbao-bootstrap-check@permesi.timer
   ```

   Use the name from OpenBao's own certificate, also when OpenBao runs on this server.
   `invalid certificate or no client certificate supplied` means that step 4 is missing for this service, or that OpenBao
   sees another address than the one you gave.

The Agent needs no restart. It reads the new pair at its next login, at most 24 hours later. If the server stops in the
middle of a replacement, the next start of the Agent finishes it. The one exception is an OpenBao
listener with `tls_require_and_verify_client_cert`: it wants a certificate for every request, so the Agent needs the
two lines of step 1 and this renewal does not fit.

**Watch it.** Trouble shows as a failed unit:

- `openbao-bootstrap-renew@permesi.service` has failed when a renewal did not work in five tries within about an hour. It tries
  again the next day.
- `openbao-bootstrap-check@permesi.service` runs every hour and needs no OpenBao. It has failed when the Agent cannot use its
  certificate and key, or when less than a third of the lifetime is left. Turn its timer on without the renewal too.
- `openbao-agent-permesi.service` has failed after five ends within two minutes, which means a wrong file.
- `permesi.service` has failed after a wrong setting. While it waits for its Agent, and so for OpenBao, it is `activating`.
  Without the database it starts again and again and looks `active` in between, so let your monitoring ask its
  address `/ready` as well.

`systemctl list-units --state=failed,activating 'openbao-*' 'permesi*' 'genesis*'` shows all of them. Let your monitoring
look, because nobody else does. With Prometheus and the node exporter, started with `--collector.systemd`, this rule is enough:

```yaml
- alert: PermesiUnitNotWorking
  expr: |
    max without (state, type) (node_systemd_unit_state{state=~"failed|activating",
      name=~"(permesi|genesis|openbao-agent-.+|openbao-bootstrap-.+)[.]service"}) == 1
  for: 10m
  annotations:
    summary: "{{ $labels.name }} on {{ $labels.instance }} has failed or does not get ready"
```

To see the same by hand, or to ask for a number of days:

```bash
sudo /usr/local/sbin/openbao-bootstrap-renew check permesi
sudo /usr/local/sbin/openbao-bootstrap-renew check permesi 14
```

**After a longer outage** the certificate has ended and cannot renew itself. Issue a new pair as above.

**What a copied key can do.** Whoever can read the key file can log in as the Agent, from anywhere, until the certificate
ends, as before. It can be renewed only by a computer that OpenBao sees at an address of step 4. If that address
belongs to this server alone, a copy on another computer ends with its certificate. If others share the address, they
can renew a copy for as long as the login exists, and so can somebody who stays on the server itself.

**To end it,** unset the variable and apply. Certificates that exist stay valid until their own end. After a
theft follow [Revoke the credentials of one service at once](../../README.md#revoke-the-credentials-of-one-service-at-once),
which ends those too.

#### Replace the intermediate CA before it ends

The intermediate CA signs the bootstrap and the runtime certificates. It lasts three years (`pki_intermediate_ttl`), and OpenBao
signs nothing that would outlast it. The renewal therefore fails from 30 days before its end, and the runtime certificates
3 days before. Replace it half a year ahead. This shows its end:

```bash
bao read -field=certificate pki-int/cert/ca | openssl x509 -noout -enddate
```

The steps below give the CA a new certificate for the key it has. Certificates from before stay valid, and no Agent and
no service restarts. Clients go on trusting the root CA, which lasts ten years.

1. Let the module sign it again. The plan replaces the two resources of the signed certificate and the certificate
   logins, two or up to four with the renewal, and nothing else. The logins are gone for a moment; an Agent that needs one
   just then tries again:

   ```bash
   tofu apply -replace=vault_pki_secret_backend_root_sign_intermediate.permesi_int
   ```

2. OpenBao keeps signing with the old certificate until you choose the new one. List the certificates that have a key
   here, with the longest last, and take its ID. The root CA is in the same mount without a key, and must not be chosen:

   ```bash
   for id in $(bao list -format=json pki-int/issuers | tr -d '[]", '); do
     [[ -n $(bao read -field=key_id "pki-int/issuer/$id") ]] || continue
     echo "$(bao read -field=certificate "pki-int/issuer/$id" | openssl x509 -noout -enddate -dateopt iso_8601) $id"
   done | sort
   bao write pki-int/config/issuers default="<the last ID>"
   ```

3. Check the new end with the command above, and renew a bootstrap certificate by hand as in
   [Renew the bootstrap certificate](#renew-the-bootstrap-certificate). `tofu plan` shows no changes.

If the key of the CA may be known to somebody else, these steps are not enough: that needs a new key and a new pair for
every Agent.

### 5. Provision the mail key ring and relay credentials

Permesi won't start without the KV v2 record `email-outbox`, and it reads the record `smtp` only when `PERMESI_SMTP_CREDENTIAL_SOURCE=openbao`. The optional record `avatar-s3` follows the same rules when `PERMESI_AVATAR_S3_CREDENTIAL_SOURCE=openbao`; see [avatar bucket credentials](../../../docs/public-identity.md#bucket-credentials-in-openbao). The optional record `turnstile` is read only when `PERMESI_TURNSTILE_SITE_KEY` is set; see [human check](../../../docs/human-check.md). OpenTofu creates none of these records. The module manages the read policy, not the contents, and a `vault_kv_secret_v2` resource would copy key material into state and saved plans. Don't add one. The bootstrap order is in [SETUP](../../../SETUP.md#c2-provision-the-mail-records), which runs this step after the OPAQUE seed.

**Where the records live.** Both sit on the mount the service already uses for its configuration secret, `--openbao-kv-mount` (`PERMESI_OPENBAO_KV_MOUNT`, default `secret/permesi`), under the fixed names `email-outbox` and `smtp`. With the default mount the API paths are `secret/permesi/data/email-outbox` and `secret/permesi/data/smtp`. A different mount needs these policy paths, and the ones for `avatar-s3` and `turnstile`, rewritten for it.

**What they contain.** `email-outbox` holds `active_kid`, a key id, and `keys`, an object from key id to the standard base64 encoding of exactly 32 random bytes. A ring has 1 to 32 keys. An id is 1 to 64 characters from letters, digits, `-` and `_`, and `active_kid` must be one of them. Permesi checks every key in the ring, not just the active one, so one bad entry refuses startup.

```json
{"active_kid": "2026-12", "keys": {"2026-12": "<base64 of 32 random bytes>"}}
```

`smtp` holds `username` and `password`, both strings that aren't blank and contain no control characters. Skip the record when the relay needs no login and leave the credential source at `none`.

```json
{"username": "<relay login>", "password": "<relay secret>"}
```

**Who can touch them.** The `permesi` policy gives the workload `read` on exactly those data paths, plus `avatar-s3` and `turnstile`, and nothing else on them: no list, metadata, create, update or delete. The `genesis` policy has no `secret/` path, so Genesis is denied. Writing, deleting, undeleting, metadata and mount administration belong to the core operator boundary, as they do for `admission-authority`. The checked in `permesi-operators` policy grants only `auth/token/lookup-self`, so it doesn't authorize these writes by itself. Use the credential your core boundary issues for KV administration, never the service's AppRole.

**Supplying the values.** Pass each record as JSON on standard input with `bao kv put -mount=<mount> <name> -`, the form the `openbao-tofu-apply` dev recipe and `scripts/admission-authority` already use. Never give `key=value` arguments: they land in the process list and shell history. Don't route these values through `TF_VAR_*` or any OpenTofu variable file either. For a first write, add `-cas=0` so a concurrent or repeated run fails instead of replacing an existing record. The key ring follows the shape of the dev bootstrap, where the key travels only through the pipe:

```bash
openssl rand -base64 32 | jq -Rc '{active_kid:"2026-12",keys:{"2026-12":.}}' | bao kv put -mount=secret/permesi -cas=0 email-outbox - >/dev/null
```

For `smtp`, feed the same stdin form from your secret manager's output, or from a mode 0600 file outside the checkout that you delete right after the write, for example `bao kv put -mount=secret/permesi -cas=0 smtp - < "$SMTP_RECORD_FILE"`. Run these in a shell with tracing off and keep the output out of logs. To confirm a record exists, test only the exit status, as the dev bootstrap does: `bao kv get -mount=secret/permesi email-outbox >/dev/null`. Don't copy the `bao kv get secret/permesi/config` check from step 3, because it prints the secret.

**Startup.** Nothing migrates and nothing is derived from older records. Permesi reads `smtp` first, before token renewal and the database pool, then reads `email-outbox` after the database connection and the `config` record, ahead of the mail writer, mail storage setup and the rest of the application state. A missing or malformed record stops startup with a redacted error, such as `outbox key read failed`, `invalid email key length`, `invalid email key ring size` or `invalid OpenBao SMTP credential record`. The relay is never contacted at startup, so an unreachable relay doesn't affect readiness. A database without the canonical mail layout is refused untouched with `unsupported email outbox layout: provision a fresh database`; provision it through SETUP.

**Rotation.** New mail is sealed only under `active_kid`, and every key in the ring can open mail sealed earlier. The ring is read once per process, so every change needs a restart of every replica. A job sealed under a key id a replica doesn't hold is retried until it expires, never dropped. Rotate in this order. First, write a ring that adds the new key id and leaves `active_kid` alone, then restart all replicas. Second, write a ring that sets `active_kid` to the new id and still contains the previous key, then restart all replicas. Keep the previous key in the ring during that write and throughout the rolling restarts, because a replica that hasn't restarted yet still seals new mail under it. Third, only after every replica that can seal mail has switched to the new `active_kid`, have an authorized operator confirm that no pending outbox job references the previous key id. A job holds a key id only while it's pending, and the database clears it when the job is sent, cancelled or expires. A check made before every sealing replica has switched doesn't count. Fourth, remove the previous key only after that check, with a ring write that omits it, then restart all replicas. Don't infer the moment from a write time or a lifetime estimate. Destroying a key in use strands unexpired jobs and makes any backed up ciphertext under it permanently unreadable.

A KV v2 write replaces the whole record, so every key you keep must be sent again. Carry the current ring forward through a pipe, never a terminal or a file in the checkout, and write with `-cas` set to the record's current version, the compare and set `scripts/admission-authority` uses, so an edit that raced yours fails. KV v2 also keeps earlier versions of the record, which still hold older key material, so apply your mount's version retention to match. To change the relay login, replace `smtp` the same way and restart the replicas.

## Tests
`just openbao-tofu-test` runs `tofu fmt -check`, `tofu validate` and the plan-time assertions in `tests/`. It checks PKI and cert-auth wiring, the default and custom DNS names, the optional Kubernetes roles and the inputs they refuse, Agent and issuer AppRole limits, verified database TLS by default, write-only root passwords and the stored form of the auth quota paths. It mocks both providers and initializes without an OpenBao server, token or state key. CI runs the same checks in the OpenTofu Module job.

`just openbao-tofu-test-live` runs `tests/live_quotas.py` and `tests/live_provision.py` against throwaway Podman containers. The second provisions OpenBao with TLS and PostgreSQL with password authentication from zero. It checks encryption of state and plans, absence of root passwords in state, service policy isolation, and that a plan and apply after database root password rotation have no changes. It then enables the Kubernetes roles and custom DNS names on the same install, with a stand-in for the cluster's TokenReview API, and checks that only the exact ServiceAccount, namespace and audience log in, that the Genesis quota limits those logins, and that the former names are refused. No Kubernetes cluster is involved. It also runs the local `bao` Agent and issuer helper to verify wrapped login, runtime PKI, Agent restart, renewal and reauthentication at the token cap. Five Agents sharing a role must fail before login when delivery is offline at the cap. A fresh wrapper must still log in afterward. Use the `bao` version pinned for the deployment.

### OIDC public signing-key lifecycle

The Permesi transit mount also owns a separate nonexportable RSA-2048 `oidc-signing`
key, automatically rotated every 30 days with deletion disabled. The Permesi runtime
policy reads public key metadata and signs through the specific transit signing path;
export/rotation/retirement remain operator-only. Operators retain
old versions for verification and must account for configured token lifetimes, downstream
caches and rollback before trimming. The time counts from the first use of the new version, which is
15 minutes after its creation (`PERMESI_OIDC_SIGNING_KEY_DELAY_SECONDS`). The binary uses explicit issuer/audience settings
and reads retained public versions through a bounded single-flight JWKS response cache.
Exchanges select the current shared version explicitly and verify its signature; unknown-kid clients can force a rate-limited JWKS refresh. A different runtime
key/mount requires matching provisioning and policy changes. Deploying token exchange requires applying the signing policy update through the normal operator workflow. Repository tests provision fresh stacks and never apply infrastructure changes.

### Admission authority and eviction

Core operators own the KV v2 record `secret/permesi/data/admission-authority`.
OpenTofu provisions read access. The record itself lives outside OpenTofu
and the Helm release. Restrict write, delete, undelete, metadata and mount
administration to the core operator boundary. Route the reader to authoritative
core storage. Restoring an older OpenBao backup requires restoring the current
withdrawal floor before exposing admission.

For an existing Transit key, inspect its current signer version and initialize with
that version before upgrading the first core replica. Configure Genesis to use the
same version during rollout. Confirm admission on every replica, including a
signup or login, since core readiness deliberately survives an admission outage.
For a new key at version one, initialize with `scripts/admission-authority initialize 1`.
For isolated installations, pass `--reader-socket /absolute/path/to/agent.sock`
to initialization and publication. The core-side Agent needs only read access to
`transit/genesis/keys/genesis-signing` on the edge OpenBao. It sends no core
credential to that endpoint. Every runtime verifier reads the approved public bytes
from core OpenBao independently of edge PostgreSQL, OpenBao and Genesis.

For planned rotation, create the next Transit version and run
`scripts/admission-authority publish VERSION`. Confirm each core replica accepts
the published key before rolling Genesis with `GENESIS_ADMISSION_SIGNING_VERSION`
set to that version. Two approved versions permit overlap. Publication and
withdrawal compare-and-set the KV revision. Conflicts require rereading current
state. To evict existing signatures, use `scripts/admission-authority withdraw VERSION`.
This can suspend all admission before the replacement signer is available.

On suspected compromise, disable reissuance first. Isolate the affected workload,
remove its Kubernetes login binding, revoke its issued tokens and unconsumed
wrapping and SecretID credentials, revoke its certificate and dynamic SQL leases,
and terminate its sessions. Where identities are shared, establish independent
credentials for healthy siblings before fencing the shared identity. A compromised
host also requires node isolation, invalidation of the node credentials and
controlled reenrollment. Inventory the highest Transit version reachable by the
old signer, including staged versions, then advance beyond it. A previous
application digest is eligible for rollback only after it enforces withdrawal.
Drain legacy replicas and check every serving replica with the same unexpired
token before declaring eviction complete.

The signing, credential, runtime and bootstrap PKI, certificate-login, AppRole and optional Kubernetes-login quotas apply per reachable OpenBao node
and source IP. Restrict edge egress and size the rate times both counts against
the shared service budget. Keep management and core reads on a separately
budgeted path. Existing isolated endpoints require equivalent constraints.

The fresh-bootstrap regression applies the seven default Genesis quotas and
the optional Kubernetes one, with their prerequisites, to an empty disposable OpenBao. It verifies the stored paths,
auth roles, rate and interval. `just openbao-tofu-test-live` runs it with the
pinned OpenBao image by digest, using Podman and OpenTofu. Intermediate signing depends on
the generated root issuer, including during a targeted quota apply.
