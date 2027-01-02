# OpenBao (dev)

Local dev OpenBao runs as the `permesi-openbao` container (pinned `docker.io/openbao/openbao:2.7.4`, on the `permesi-net` network) and is configured using **OpenTofu** from the host.

- **Dev-only (in-memory)**: `just openbao` runs OpenBao in dev mode and configures it via OpenTofu.
- **Persistent (recommended)**: `just openbao-persist-ready` runs OpenBao in server mode with `openbao/config.hcl` and configures it via OpenTofu.

The OpenTofu module in `openbao/contrib/opentofu` provisions the auth + secrets engines that `services/permesi` and `services/genesis` expect (AppRole, transit, and database creds). `just start` uses the persistent path by default.

## Prerequisites

- **OpenTofu** (`tofu` 1.11 or later, pinned to 1.13 in `mise.toml`): Required to provision the OpenBao instance.
- **Podman**: Required to run the OpenBao container.

## Quick start

- Start Postgres: `just postgres` (creates the `genesis`/`permesi` databases, OpenBao root DB roles `openbao_genesis`/`openbao_permesi`, and runtime roles `genesis_runtime`/`permesi_runtime`)
- Start persistent OpenBao + OpenTofu bootstrap: `just openbao-persist-ready` (also used by `just start`)
- Start dev-only OpenBao (no persistence): `just openbao`
- Stop all dev services: `just stop`
- Restart everything: `just restart`
- Reset everything (OpenBao + Postgres data): `just reset` (deletes the databases; use for a clean slate)

## Dev-only OpenBao (no persistence)

Use this when you do not need data to survive restarts. It starts in dev mode, auto-unseals, and wipes data when the container stops. The root token is fixed to `dev-root`. The AppRole IDs and **Operator Token** are retrieved from the OpenTofu state.

## Persistent dev OpenBao (recommended)

The persistent mode keeps OpenBao data in a Podman volume (single-node Raft storage, see `openbao/config.hcl`) and stores init keys in a gitignored file. This is what `just start` uses. Both modes load `openbao/audit.hcl`, because OpenBao only accepts audit devices declared in its configuration.

- Start + init + unseal + OpenTofu bootstrap: `just openbao-persist-ready` (also used by `just start`)
- Stop OpenBao: `just openbao-stop`
- Reset data + keys + OpenTofu state (prompts): `just openbao-reset`
- Keys file (keep safe): `openbao/keys.json` (gitignored)
- Data volume: `permesi-openbao-data`

To reset a persistent OpenBao, stop the container and remove the data volume plus `openbao/keys.json` and the OpenTofu state files.

`just dev-envrc` writes the AppRole `role_id` / `secret_id` and the **Operator Token** into `.envrc`. They are not printed.

## Operator Token (Admin Claim)

To test the **Platform Operator** claim flow (bootstrapping the first admin or elevating privileges),
you need an OpenBao token with the `permesi-operators` policy. The root token (`dev-root`) will **not** work.

The OpenTofu module provisions the policy, and the `just` recipes generate a long-lived (24h) token with this policy.

- **Environment**: Available as `$PERMESI_OPERATOR_TOKEN` in your shell if you run `just dev-envrc` (or `just start`).

Copy this token into the "OpenBao token" field at `/console/admin/claim` to become an operator.
To try the way without a token, run `just operator-link <email>` on an instance that never had an
operator; see [the first operator](../docs/operator-designation.md#the-first-operator).

## What gets provisioned (via OpenTofu)

The resources are defined in `openbao/contrib/opentofu/`:

- **AppRole auth**: mounted at `auth/approle`, unless the module runs with `enable_approle=false`
  - Direct roles: `permesi`, `genesis`
  - Agent roles: `permesi-agent`, `genesis-agent`, with service and runtime PKI policies
  - Each Agent role has a dedicated AppRole issuer and a response-wrapped bootstrap policy
- **Kubernetes auth roles** (optional, off by default): `permesi-agent`, `genesis-agent` on an existing Kubernetes auth mount
- **Transit (permesi)**: mounted at `transit/permesi`
  - Key: `totp` (type `chacha20-poly1305`)
  - Key: `oidc-signing` (type `rsa-2048`, non-exportable, non-deletable)
- **Transit (genesis)**: mounted at `transit/genesis`
  - Key: `genesis-signing` (type `ed25519`)
- **Transit (OpenTofu state)**: mounted at `transit/opentofu`, created by `just openbao-tofu-apply` before the module runs
  - Key: `permesi-state` (type `aes256-gcm96`), the state and plan encryption key; no service policy grants it
- **PKI (TLS certificates)**: mounted at `pki-root` and `pki-int`
  - Runtime roles: `permesi-runtime`, `genesis-runtime`
  - Bootstrap roles: `permesi-bootstrap`, `genesis-bootstrap`
  - Cert auth roles: `permesi-agent`, `genesis-agent`, and optionally `permesi-renew`, `genesis-renew`
### Permesi Configuration Secrets

- Path: `secret/permesi/config`
- Fields:
  - `opaque_server_seed` (base64-encoded 32 bytes)
  - `mfa_recovery_pepper` (base64-encoded string)

Used by the `permesi` service to initialize OPAQUE authentication and MFA recovery code hashing.
- **Database creds (Postgres)**: mounted at `database`
  - Connections: `genesis`, `permesi`
  - Roles: `genesis`, `permesi`
  - Root users (managed outside OpenBao): `openbao_genesis`, `openbao_permesi` (rotate with `bao write -f database/rotate-root/<name>`; OpenBao has no scheduled root rotation)
  - Runtime roles (managed in Postgres): `genesis_runtime`, `permesi_runtime` (grants live here; OpenBao-minted users are members)
- **Operator Policy**: `permesi-operators` (used for admin claim/elevation).

Note: Postgres roles/users are created **on-demand** when credentials are requested:
`bao read database/creds/genesis` or `bao read database/creds/permesi`.

## Common commands

- Root login: `BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=dev-root bao status`
- Write the OpenBao credentials and all other dev settings into `.envrc`: `just dev-envrc` (runs `direnv allow` if available)

## OpenTofu usage

`just openbao-tofu-apply` (part of `just openbao-persist-ready` and `just openbao`) first creates the
Transit key `transit/opentofu/keys/permesi-state` when it is missing. The module encrypts its state
and saved plans with a data key from that key, so reading the state needs a token for this OpenBao;
the key lives outside the module because a module cannot manage the key protecting its own state.
A plaintext state left by Terraform is read once through an unencrypted fallback and rewritten
encrypted, and its plaintext backup is removed. `just openbao-tofu-test` checks the module offline
and `just openbao-tofu-test-live` provisions throwaway containers; neither touches the dev stack.

To inspect or modify the configuration by hand:

```bash
cd openbao/contrib/opentofu
export VAULT_ADDR=http://127.0.0.1:8200   # the hashicorp/vault provider reads VAULT_*
export VAULT_TOKEN=$(jq -r .root_token ../../keys.json)
export BAO_ADDR=$VAULT_ADDR BAO_TOKEN=$VAULT_TOKEN   # the state key provider reads BAO_*
tofu plan
```

## Transit key retention (optional)

OpenBao lists every version it keeps when a service reads a key. Permesi and Genesis refuse an answer above 4 MiB, which is
about 7,000 versions of an RSA key. Then nothing can be signed until you remove old versions as shown here.

To keep only the latest two versions of a signing key (for example, the genesis signing key),
run the pruning script on a schedule (cron/systemd timer):

> see current versions: `bao read -format=json transit/genesis/keys/genesis-signing | jq -r '.data.keys | keys[]' | sort -n`


```sh
BAO_ADDR=http://127.0.0.1:8200 \
BAO_TOKEN=dev-root \
OPENBAO_TRANSIT_MOUNT=transit/genesis \
OPENBAO_TRANSIT_KEY=genesis-signing \
OPENBAO_TRANSIT_KEEP_VERSIONS=2 \
OPENBAO_TRANSIT_VERSION_IN_USE=1 \
./openbao/prune_transit_versions.sh
```

`OPENBAO_TRANSIT_VERSION_IN_USE` is the version that signs now, `GENESIS_ADMISSION_SIGNING_VERSION` for Genesis. It and
all newer versions stay. The script stops without it for `genesis-signing`, because Genesis keeps signing with the version
you set, however many newer ones there are. During a rollout, or while you may have to go back, use the oldest version that
any Genesis server still signs with. Leave it out for `oidc-signing`: Permesi changes to a new version by itself.

There a new version starts to sign only after `OPENBAO_TRANSIT_SIGNING_DELAY_SECONDS`, 900 by default. Set it to at least
`PERMESI_OIDC_SIGNING_KEY_DELAY_SECONDS` if you changed that. Until then the script keeps the version before it, whatever
`OPENBAO_TRANSIT_KEEP_VERSIONS` says. Keep two versions or more, so that tokens signed just before the change can still
be checked.

The keys `totp` and `identity-providers` encrypt stored secrets, which need the old versions. The script refuses them.
An RSA key can sign or encrypt, and OpenBao doesn't say which. So the script trims one only with
`OPENBAO_TRANSIT_SIGNING_ONLY=true`. Set that for `oidc-signing` of Permesi, which only signs, and for another RSA key only
if nothing was ever encrypted with it.

The script never lowers a minimum version, so versions that somebody [withdrew](../docs/ending-access.md#if-the-signing-key-leaks) stay withdrawn.
Before you withdraw versions, stop its schedule and wait until no run is left: one that runs at the same moment could
write the minimum it read before.

Note: OpenBao requires `deletion_allowed=true` on the key config for version deletes:

```sh
bao write transit/genesis/keys/genesis-signing/config deletion_allowed=true
```

## Getting `role_id` and `secret_id`

`just dev-envrc` writes the `role_id` and a freshly generated `secret_id` of both `permesi` and `genesis` into
`.envrc`.

If you need to fetch/regenerate them manually (requires a token with permission to manage AppRoles, e.g.
the dev root token), use:

- Read `permesi` RoleID:
  - `BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=dev-root bao read -field=role_id auth/${OPENBAO_APPROLE_MOUNT}/role/permesi/role-id`
- Create a new `permesi` SecretID (generates a new one each time):
  - `BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=dev-root bao write -field=secret_id -f auth/${OPENBAO_APPROLE_MOUNT}/role/permesi/secret-id`

- Read `genesis` RoleID:
  - `BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=dev-root bao read -field=role_id auth/${OPENBAO_APPROLE_MOUNT}/role/genesis/role-id`
- Create a new `genesis` SecretID:
  - `BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=dev-root bao write -field=secret_id -f auth/${OPENBAO_APPROLE_MOUNT}/role/genesis/secret-id`

### Wrapped SecretID for direct service login

Both services support passing a wrapped token instead of a raw SecretID.
To generate a wrapped SecretID token (example: 5 minute wrap TTL):

- `BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=dev-root bao write -wrap-ttl=5m -field=wrapping_token -f auth/${OPENBAO_APPROLE_MOUNT}/role/permesi/secret-id`

Then pass that wrapping token to the service via `*_OPENBAO_WRAPPED_TOKEN`.

## Choosing the Agent's login

- **Kubernetes: Kubernetes auth.** The kubelet provides and rotates the pod's token, so
  there is no credential to deliver. See [Agent with Kubernetes auth](#agent-with-kubernetes-auth).
- **A server with systemd: a client certificate.** Its key is made on the server and stays there, and nothing has to
  deliver a secret. The examples in the packages use it. It is the right choice with both of these:
  each Agent has a [user of its own](contrib/opentofu/README.md#move-an-agent-to-a-user-of-its-own), and the certificate
  [renews itself](contrib/opentofu/README.md#renew-the-bootstrap-certificate) while monitoring watches the units.
  Without a renewal the Agent stops after 30 days at most.
- **AppRole** with wrapped, single-use SecretIDs, if something you run already delivers them safely, or if OpenBao
  does not see the server's own address, which the renewal needs. See
  [Agent AppRole](#agent-approle-with-single-use-secretids). It also runs on Kubernetes, for
  clusters whose API server OpenBao cannot reach.

All give the Agent the same policies and token limits. With Kubernetes auth alone, set
`enable_approle=false` in the module; see
[Running without AppRole](contrib/opentofu/README.md#running-without-approle).

## Agent with Kubernetes auth

1. As the cluster operator, enable and configure the auth mount. The OpenTofu module does
   not manage it. OpenBao asks the cluster's TokenReview API about every login, so it needs
   the API address, its CA and a reviewer identity that may create TokenReviews (typically
   `system:auth-delegator`). The service pods need no such permission. For an OpenBao outside
   the cluster:

   ```bash
   bao auth enable kubernetes
   bao write auth/kubernetes/config \
     kubernetes_host="https://kubernetes.example.com:6443" \
     kubernetes_ca_cert=@/path/to/cluster-ca.pem \
     token_reviewer_jwt=@/path/to/reviewer-token \
     disable_local_ca_jwt=true
   ```

2. Apply the module with `permesi_kubernetes_agent` and `genesis_kubernetes_agent` set to
   each pod's exact namespace and ServiceAccount, as in the
   [module guide](contrib/opentofu/README.md#kubernetes-auth-roles-for-the-agent).
3. Mount a projected `serviceAccountToken` with the audience `openbao` into the Agent
   container only, and disable the pod's token automount. Configure the Agent's login:

   ```hcl
   auto_auth {
     method "kubernetes" {
       mount_path = "auth/kubernetes"
       config = {
         role       = "permesi-agent"
         token_path = "/var/run/secrets/openbao-token/token"
       }
     }
   }
   ```

   The Helm chart renders this for `openbao.agent.auth.method=kubernetes`. Set its
   `openbao.agent.auth.role` to `permesi-agent` or `genesis-agent`.

The Agent reads the token file again for each login, so it follows the kubelet's rotation.

## Agent AppRole with single-use SecretIDs

Use this flow on VMs. It also runs on Kubernetes, but prefer
[Kubernetes auth](#agent-with-kubernetes-auth) there. OpenBao authenticates both
the workload Agent and its issuer with AppRole. Permesi and Genesis use the
workload Agent's Unix socket. Each workload Agent role adds its runtime PKI
policy and ends tokens after 24 hours. All roles in this flow require a single-use
SecretID with a one-hour TTL.

1. Apply [the OpenTofu module](contrib/opentofu/README.md). Supply the Agent's RoleID
   from `permesi_agent_role_id` or `genesis_agent_role_id`. Supply the issuer's
   RoleID to its own OpenBao Agent from `auth/approle/role/<service>-agent-secret-id-issuer/role-id`.
   A provisioning administrator reads these values. Use verified HTTPS for both Agents
   and the issuer.
2. Bootstrap the issuer's Agent using an operator credential assigned
   `<service>-agent-secret-id-issuer-bootstrap`. Write the wrapping token directly
   into a private memory directory. For Permesi, mint it with
   `bao write -wrap-ttl=10m -field=wrapping_token -f auth/approle/role/permesi-agent-secret-id-issuer/secret-id`,
   with stdout redirected to the issuer's staged file. Use mode `0600` and rename
   the staged file into place before starting the issuer's Agent. Configure its
   AppRole method as below, using the issuer's RoleID, private wrapper file and
   exact issuer creation path. Give it a file sink with mode `0600` in that
   private directory. Its token has a one-hour renewal period and a hard 24-hour cap. Arrange
   fresh wrapped bootstrap delivery and recreate the issuer's Agent before that
   cap, and after loss of that Agent. Each running issuer Agent needs its own
   bootstrap wrapper.
3. Run the [issuer helper](../scripts/openbao-agent-secret-id-issuer.py) under a
   deployment identity with access to the private sink file. Pass
   `--service permesi` (or `genesis`), `--openbao-url https://openbao.example.com:8200`,
   `--ca-file /path/to/openbao-ca.pem` when using private trust, `--token-file`
   pointing to the issuer's sink, and `--directory` pointing to the workload
   Agent's private delivery volume. The helper reads the current issuer token
   for each mint request. It publishes `wrapped` by atomic rename, checks for
   consumption every five seconds through OpenBao's wrapping lookup, and refreshes
   unread wrappers after eight minutes. Wrappers expire
   after ten minutes. Run one helper and delivery directory per replica. This
   supplies the wrapper on first start, after an Agent restart, and during
   reauthentication at the 24-hour cap. In the last two cases the application
   [moves to a new database login](#agent-tokens-and-database-leases). Application
   restarts and normal token renewals use the existing Agent token.
4. Configure the workload Agent. Keep the listener, auto-authenticated API proxy
   and TLS templates from the [PKI guide](contrib/opentofu/README.md#4-pki-bootstrap-and-openbao-agent-cert-auth).
   Replace its auth method with the following. For Genesis, use its RoleID and
   `auth/approle/role/genesis-agent/secret-id`.

   ```hcl
   auto_auth {
     method "approle" {
       mount_path  = "auth/approle"
       exit_on_err = true
       config = {
         role_id_file_path                   = "/var/run/secrets/openbao-approle/role-id"
         secret_id_file_path                 = "/var/run/openbao-secret-id/wrapped"
         remove_secret_id_file_after_reading = false
         secret_id_response_wrapping_path    = "auth/approle/role/permesi-agent/secret-id"
       }
     }
   }
   ```

### Delivery on a VM and on Kubernetes

- On a VM, supervise the two Agents and the issuer separately, for example with
  systemd. Give each workload Agent a distinct directory on `/run` or another
  tmpfs. Set its owner to the issuer, group to the workload Agent's dedicated
  group and mode to `2750`. The setgid bit gives new files that group and the
  Agent reads the mode-`0640` wrapper. The directory must survive issuer restarts
  and stops. Create it through `tmpfiles.d`, or set `RuntimeDirectoryPreserve=yes`
  if the issuer's systemd unit owns it. Remove the directory only after the
  workload Agent has stopped.
  Start the workload Agent after the first wrapper arrives. Use a separate
  private directory for the issuer's bootstrap credentials and token sink.
- On Kubernetes, use a per-pod `emptyDir` with `medium: Memory` at
  `/var/run/openbao-secret-id`. Mount it writable in the trusted delivery
  component and read-only in the workload Agent. Set the same directory
  ownership and permissions as on a VM. Keep
  the issuer's token file in a separate credential volume mounted only in the
  issuer compartment. The platform adapter binds the delivery instance and its
  service-specific issuer credential to the intended Pod UID. With a colocated
  delivery component, the trusted deployment controller does this through pod
  admission and volume placement. With a remote issuer, the adapter must verify
  the workload identity and Pod UID before transferring a wrapper over an
  authenticated channel. Namespace and pod names supplied by callers are
  insufficient. OpenBao receives AppRole authentication in either layout.
  The managed chart integration is tracked in
  [permesi-helm#46](https://github.com/permesi/permesi-helm/issues/46).

Keep both the delivery volume and issuer credentials out of the application
container. The issuer policy grants only wrapped issuance for its own workload
role, plus renewal of the issuer's own token through a separate policy. A
wrapping token is a bearer credential. OpenBao enforces wrapping for the mint
request, and the issuer and delivery component must protect the returned token
until the named Agent reads it. Never store a raw SecretID in Helm values, a
Kubernetes Secret, environment variables, logs or command arguments.

Transient connection, rate-limit and server errors trigger logged issuer retries
with backoff up to one minute. Supervise the issuer for credential or filesystem
failures that require intervention. Monitor issuer failures and Agent auto-auth
errors. OpenBao counts
AppRole login failures across every replica sharing a RoleID. Five failed logins
with a spent SecretID lock the entire role for 15 minutes under the defaults.
Keep the user lockout enabled. Preserve `remove_secret_id_file_after_reading = false`
and leave the last wrapper in the file until its atomic replacement. If delivery
stops, a running Agent finds the consumed wrapper and fails wrapping lookup
before trying a cached SecretID. The file must stay readable for the Agent's
lifetime. If it disappears or becomes unreadable, OpenBao Agent can fall back to
its cached SecretID. An expired or wrong-path wrapper also fails before login,
and `exit_on_err = true` ends that Agent process on the first failure.
Use restart backoff and wait for fresh delivery before restarting the Agent.

## Optional Proxy on a systemd server

Keep the single Agent by default. This [optional trial](proxy-transition.md)
uses **cert auth only**. Proxy owns the socket; Agent renders the TLS bundle.

1. Start with the [cert setup](contrib/opentofu/README.md#4-pki-bootstrap-and-openbao-agent-cert-auth)
   for **one** service. Below, replace `NAME` with `permesi` or `genesis`.
   Save the old files. Stop the application and its Agent before moving the
   listener. A new listener unlinks the old socket even if it is live.
2. Split your local `/etc/openbao/NAME.hcl` as follows. In both files keep
   `vault` with verified HTTPS and `auto_auth` with the service's bootstrap
   cert, key, CA and `NAME-agent` role. Keep `reload = true`. Remove any file
   sink. Let `openbao-agent-NAME` read both configs and traverse `/etc/openbao`. Keep
   `/etc/NAME/bootstrap` private to it (`0700`, key `0600`).

   | File | Other blocks to keep |
   | --- | --- |
   | `NAME.hcl` | Only `template`: issue `pki-int/issue/NAME-runtime` into `/run/NAME/tls.bundle.pem`, mode `0640` |
   | `NAME-proxy.hcl` | `api_proxy { use_auto_auth_token = true }` and the unchanged `listener "unix"` for `/run/NAME/agent.sock` (`openbao-agent-NAME:NAME`, `0660`); no `cache` |

   Only the local socket uses cleartext. Anyone who can connect can act with
   the helper's policy. Restrict the group to that service. Both helpers of a
   service run as the same user, because both log in with its key.
3. Copy `openbao-agent-NAME.service` to `openbao-proxy-NAME.service` in
   `/etc/systemd/system/`. In the copy change the description and set
   `ExecStart=/usr/bin/bao proxy -config=/etc/openbao/NAME-proxy.hcl`.
   Keep `User=openbao-agent-NAME`, `Group=NAME`, `RuntimeDirectory=NAME` and
   `RuntimeDirectoryMode=0750`. Add `RuntimeDirectoryPreserve=yes` and
   change `UMask` to `0007` in **both** `[Service]` sections so stopping one helper
   does not remove the other's files. Add `/etc/systemd/system/NAME.service.d/proxy.conf`:

   ```ini
   [Unit]
   Requires=openbao-proxy-NAME.service
   After=openbao-proxy-NAME.service

   [Service]
   ExecStartPre=/usr/bin/curl --fail --silent --max-time 5 --output /dev/null --unix-socket /run/NAME/agent.sock http://localhost/v1/auth/token/lookup-self
   ```

4. Install `curl`. Run `systemctl daemon-reload`, then
   `systemctl enable --now openbao-agent-NAME.service openbao-proxy-NAME.service`.
   Wait for a fresh bundle and a successful lookup as the service user.
   Start `NAME.service` and check `/health` over verified TLS.
5. Both helpers renew their own tokens. Agent reissues the server certificate;
   rotate the separate bootstrap pair before expiry. The service [renews its
   database lease](#agent-tokens-and-database-leases) through Proxy.

We booted Debian 13 with systemd in Podman and tested both helper pairs on
2.7.4. Restarting Agent alone kept the socket working and issued a new leaf.
Restarting Proxy alone preserved the bundle. We verified token renewal and
rollback for both services. The application binaries were tested separately.

To roll back, stop the application and **both** helpers. Disable Proxy and
remove its unit and `proxy.conf`. The directory survives stops: remove only
the old `agent.sock`, `tls.bundle.pem` and its backup from `/run/NAME`.
Restore the original Agent config and unit, run `systemctl daemon-reload`,
start Agent and repeat the readiness checks before starting the application.

## Agent tokens and database leases

OpenBao ties a database lease to the token that requested it. In Agent mode that is the
Agent's token. When it ends, OpenBao drops the database user, even if the Agent has
already logged in again and the lease has time left. Renewing the lease through the new
token succeeds until then but does not change its owner. This applies to every auth
method the Agent can use.

Permesi and Genesis therefore watch the Agent's token through the socket and move to a
new lease before the token that owns the current one expires:

1. At startup the service looks up the Agent's token before and after it requests
   database credentials, and requests them again if the token changed or came close to its
   expiry in between. While the token is about to expire, it waits for the next one, at most
   until ten seconds after the expiry.
2. While running, it repeats the lookup every five minutes, or every twentieth of the token
   TTL for TTLs under 100 minutes. After a failed lookup it asks again within 30 seconds. The
   Agent hides its token and accessor, so the service compares the token's issue and creation
   times, which renewals do not change.
3. After the Agent logged in again or restarted, the service requests a database login that
   belongs to the new token, tests it, and uses it for new connections. Running requests
   finish on the old one. The process keeps running and logs
   `OpenBao credentials replaced while running`.
4. If that keeps failing, the service stops at a random moment between 40% and 80% of the
   time the old token has left, less one minute for the drain. The reason is
   `openbao_agent_token_replaced`, logged as `INFO`. The exit code is 1, so that every
   supervisor restarts it.
5. If the token comes within one minute of its expiry (a fifth of the TTL for TTLs under
   five minutes) and no new one appeared, the service stops with
   `openbao_token_max_ttl_reached`. This leaves no time for a random delay, so replicas
   behind one Agent that is down can stop together.

Failed lookups never count as a new token. While the Agent is down or restarting, the
service keeps running until the last known expiry of the token or the lease comes near.

Operational requirements:

- The Agent's policy must allow `read` on `auth/token/lookup-self`. The policies in this
  repository do. Startup fails with a message naming the path if it is refused.
- Use a `token_ttl` of at least one hour; the default is two hours. The Agent can log in
  again with only about a tenth of the TTL left, which has to cover the lookup interval, a
  slow lookup and the drain. With less, the service may miss the new token and use step 5.
  TTLs under five minutes also shorten the drain and suit tests only.
- Let the Agent log in with a method that issues expiring service tokens, such as AppRole,
  Kubernetes or cert. Batch tokens and the development-only `token_file` method are not
  supported, because their logins cannot be told apart reliably.
- Keep a supervisor restart policy for the service. When nothing else is left, it exits with
  an error on purpose.
- Allow one more database connection per replica than its pool has: the new login is tested
  with a connection of its own.

## Configuration knobs

The `just` recipes read `OPENBAO_APPROLE_MOUNT` (default `approle`) when they mint SecretIDs. Everything
else (database host, credentials, SSL mode and PKI URLs) is an OpenTofu variable; see
`openbao/contrib/opentofu/variables.tf`. In local dev the database host defaults to the
`postgres-permesi` container on the shared `permesi-net` network.

## Production readiness checklist

Service diagnostics record the operation and HTTP status for OpenBao refusals.
Use the OpenBao operator logs for details about a failed request.

OpenBao is required in production for dynamic database credentials, Transit signing/encryption, PKI, and the persistent KV v2 `opaque_server_seed` (losing that seed makes existing OPAQUE user registrations unusable). Before running in production, verify:

- HA OpenBao cluster with tested leader failover. The services refuse HTTP redirects from OpenBao, so keep request forwarding enabled (the default) or point them at the active node or a load balancer that follows it.
- Automated unseal (KMS/transit) or a documented, rehearsed unseal runbook.
- Regular Raft snapshots or storage backups with tested restore drills, together with PostgreSQL: see [backup and recovery](../docs/backup-recovery.md).
- Monitoring and alerts for OpenBao health, sealed state, and service token/lease renewal failures.

## Native Kubernetes authentication

Both services support opt-in direct Kubernetes login independently of OpenBao Agent.
Agent remains the recommended Kubernetes deployment profile when PKI templates are
needed; native auth does not render inbound TLS bundles or rotate PKI material.
The default `--openbao-auth-method auto` retains socket-to-Agent and TCP-to-AppRole
selection. Explicit `approle` and `kubernetes` require a TCP OpenBao URL and never
fall back to another method. For Kubernetes, configure an HTTP(S) OpenBao origin
(HTTPS with verified trust in production), not an AppRole login endpoint.

Set `<PREFIX>_OPENBAO_AUTH_METHOD=kubernetes` and
`<PREFIX>_OPENBAO_KUBERNETES_ROLE` for each workload (`PERMESI` or `GENESIS`).
`<PREFIX>_OPENBAO_KUBERNETES_AUTH_MOUNT` defaults to `kubernetes`; it is a relative
mount such as `cluster/kubernetes`, not `/v1/auth/...`, and forbids empty/traversal
segments and URL query/fragment syntax. `<PREFIX>_OPENBAO_KUBERNETES_TOKEN_PATH`
defaults to `/var/run/secrets/kubernetes.io/serviceaccount/token`. Each environment
setting has an equivalent `--openbao-*` flag. Kubernetes mode rejects all AppRole
credentials; Kubernetes-only settings are rejected in other modes.

Provision separate least-privilege OpenBao roles for the two services, bound to the
exact ServiceAccount name, namespace, and audience. Attach the existing
service-specific transit/KV/database policies, not an operator/admin policy.
Configure renewable service tokens with a positive TTL; batch/nonrenewable tokens
cannot satisfy the application renewal contract. OpenBao receives `{role,jwt}` at
`/v1/auth/<mount>/login`; JWTs, issued tokens and raw remote login errors are not
included in application diagnostics. Login redirects are refused.

Disable the application's broad ServiceAccount automount and mount an explicit
read-only projected `serviceAccountToken` with an audience matching the OpenBao role
and an appropriate expiration. Mount the directory rather than a `subPath` file
so Kubernetes can replace the projection. Point the token-path flag at that file.
Only the **OpenBao server's reviewer ServiceAccount** needs TokenReview privileges
(typically `system:auth-delegator`); the application ServiceAccount needs no
TokenReview or Secret-read privileges. Configure OpenBao's Kubernetes auth backend
with its cluster API/trust/reviewer identity, separately from application roles.

Startup reads the JWT afresh and refuses missing, unreadable or empty files and
tokens without a usable renewable lease. While running, the service renews its OpenBao
token and its database login, and logs in again before either ends; the section below
describes both. For the new login it reads the token file again, so it uses the JWT that
Kubernetes last projected. OpenBao checks the JWT of the *first* login at every renewal and
refuses once that JWT has expired. The service then logs in again after five minutes of
failed renewals.

## How long credentials last

The OpenTofu module gives OpenBao tokens and database logins a validity of two hours and a
maximum age of 24 hours.

| What | When | Work for OpenBao and PostgreSQL |
| --- | --- | --- |
| Renewal | after about half of the validity, so about once an hour | one request each for the token and the database login; OpenBao moves the login's expiry in PostgreSQL |
| Replacement | once, when a renewal can no longer grant two full hours | one login to OpenBao, one new database login |

The other half of the validity is the reserve: OpenBao may be unreachable for almost an hour
before a service is affected. A renewal that fails is repeated with increasing pauses, up to
30 seconds. Only after five minutes does the service also try a new login, so an OpenBao
restart does not make every replica request new database logins. If the database refuses the
new login or is down, the service keeps that login and tries it again, for ten minutes before
it asks for another one, and it stops trying when renewing works again.

A replacement does not restart the service. The new database login has to connect before
the pool uses it, connections of the old one are closed instead of being used again, and
the old login stays valid until OpenBao ends it. That leaves work in progress an hour or more.
Only after an outage of nearly an hour can it be less than a long request takes. If no replacement succeeds, the service
drains and exits one minute before its credentials end, and its supervisor starts it again.

A service that logs in with **AppRole and without an Agent** is different: its SecretID works
once, so it cannot log in again. The `permesi` and `genesis` AppRoles therefore issue tokens
with a two-hour period and without a maximum age. Such a token ends two hours after the
service stops renewing it, or when you revoke it. Its database logins still get replaced
every day. With a `token_max_ttl` instead, the service has to be restarted with a new
SecretID each time that limit is reached. Prefer an Agent or Kubernetes login where you can.

A longer validity bridges longer outages. A shorter one limits how long a copied credential
works when nobody notices the theft. When you do notice, do not wait for either:

## Revoke the credentials of one service at once

Use this when a host or pod may be compromised. It ends every OpenBao token and database
login of that service, on all replicas. It needs an administrator token. The example is for
`genesis`; use `service=permesi` for Permesi. For [a second
instance](../docs/second-instance.md), set `BAO_NAMESPACE` to its namespace first.

1. Remove the service's logins first, or the attacker logs in again. Delete those you use;
   tokens that already exist are not affected by this:

   ```bash
   service=genesis
   bao delete "auth/approle/role/$service"
   bao delete "auth/approle/role/$service-agent"
   bao delete "auth/cert/certs/$service-agent"
   bao delete "auth/cert/certs/$service-renew"
   bao delete "auth/kubernetes/role/$service-agent"
   ```

   Use your own role and mount names where they differ. SecretIDs of a deleted AppRole are
   worthless, also after the role is created again.

2. End the tokens. A token takes its database logins with it, and OpenBao closes their
   database sessions.

   ```bash
   for accessor in $(bao list -format=json auth/token/accessors | tr -d '[]", '); do
     if bao token lookup -format=json -accessor "$accessor" | tr -d ' \n' |
       grep -qE "\"policies\":\[[^]]*\"$service\""; then
       bao token revoke -accessor "$accessor"
     fi
   done
   ```

   Run it again until it revokes nothing more. A token that expires during the loop makes
   `bao` print an error; any other error means that a token was not checked.

   If the issuer of the Agent's SecretIDs ran on the same host, delete its AppRole
   `genesis-agent-secret-id-issuer` too and run the loop with that name as `service`. Set
   `service` back before the next step.

3. End database logins that are left, for example of tokens already gone:

   ```bash
   bao lease revoke -prefix "database/creds/$service"
   ```

4. Check that no login is left. As the database administrator, this has to return no row
   once OpenBao has worked through its queue. `openbao_genesis` is OpenBao's own account:

   ```sql
   SELECT rolname, rolvaliduntil FROM pg_roles
   WHERE pg_has_role(oid, 'genesis_runtime', 'member') AND rolcanlogin AND NOT rolsuper
     AND rolname <> 'openbao_genesis';
   ```

   For a second instance the names are `<instance>_genesis_runtime` and
   `openbao_<instance>_genesis`. With the wrong names the answer is empty although logins remain.

5. If an Agent logged in with a certificate, revoke every certificate of the service's name. With
   [renewal](contrib/opentofu/README.md#renew-the-bootstrap-certificate) a copied key can have made
   more of them. OpenBao checks a certificate login only against lists that were loaded into the
   login itself, so revoking alone does not lock anybody out. Repeat the loop for each name of the
   service, and load the list after the last one:

   ```bash
   name=auth.example.com
   for serial in $(bao list -format=json pki-int/certs | tr -d '[]", '); do
     if bao read -field=certificate "pki-int/cert/$serial" |
       openssl x509 -noout -checkhost "$name" | grep -q "does match"; then
       bao write pki-int/revoke serial_number="$serial"
     fi
   done
   bao read -field=certificate pki-int/cert/crl > crl.pem
   bao write auth/cert/crls/pki-int crl=@crl.pem
   ```

   This includes runtime certificates. Clients of the service do not ask for this list, and the clean
   host gets a new one in the next step.

   A loaded list does not update itself. Load it again after every further revocation, and
   before the date in it (`openssl crl -in crl.pem -noout -nextupdate`) is over.

6. Put a clean host or pod in place, apply the OpenTofu module again to restore the login
   from step 1, and start the service with a new SecretID, certificate or ServiceAccount. Restore
   a certificate login only after the list of step 5 is loaded. A new AppRole has a new RoleID.

The service notices the lost database login at its next readiness check and stops. Its
supervisor may restart it until step 6 is done; it cannot log in meanwhile.

Tokens and logins are only the way in. If the service could read long-lived keys, replace
those as well: see [key material lifetimes](../docs/key-material-lifetimes.md).
