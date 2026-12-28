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

Persistent bootstrapping outputs the AppRole `role_id` / `secret_id` and the **Operator Token** values to the terminal. They are also available in your environment if you use `just dev-envrc`.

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
  - Cert auth roles: `permesi-agent`, `genesis-agent`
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
- Write dev exports into `.envrc`: `just openbao-envrc`
- Write OpenBao exports plus local dev endpoints into `.envrc`: `just dev-envrc` (runs `direnv allow` if available)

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

To keep only the latest two versions for a transit key (for example, the genesis signing key),
run the pruning script on a schedule (cron/systemd timer):

> see current versions: `bao read -format=json transit/genesis/keys/genesis-signing | jq -r '.data.keys | keys[]' | sort -n`


```sh
BAO_ADDR=http://127.0.0.1:8200 \
BAO_TOKEN=dev-root \
OPENBAO_TRANSIT_MOUNT=transit/genesis \
OPENBAO_TRANSIT_KEY=genesis-signing \
OPENBAO_TRANSIT_KEEP_VERSIONS=2 \
./openbao/prune_transit_versions.sh
```

Note: OpenBao requires `deletion_allowed=true` on the key config for version deletes:

```sh
bao write transit/genesis/keys/genesis-signing/config deletion_allowed=true
```

## Getting `role_id` and `secret_id`

When you run `just openbao`, the bootstrap script prints the `role_id` and a freshly-generated `secret_id`
for both `permesi` and `genesis`.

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
- **VMs: AppRole** with wrapped, single-use SecretIDs. See
  [Agent AppRole](#agent-approle-with-single-use-secretids). It also runs on Kubernetes, for
  clusters whose API server OpenBao cannot reach.

Both give the Agent the same policies and token limits. With Kubernetes auth alone, set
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
policy and caps tokens at four hours. All roles in this flow require a single-use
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
   reauthentication at the four-hour cap. In the last two cases the application
   [restarts once](#agent-tokens-and-database-leases). Application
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

## Agent tokens and database leases

OpenBao ties a database lease to the token that requested it. In Agent mode that is the
Agent's token. When it ends, OpenBao drops the database user, even if the Agent has
already logged in again and the lease has time left. Renewing the lease through the new
token succeeds until then but does not change its owner. This applies to every auth
method the Agent can use.

Permesi and Genesis therefore watch the Agent's token through the socket and restart
before the token that owns their lease expires:

1. At startup the service looks up the Agent's token before and after it requests
   database credentials, and requests them again if the token changed or came close to its
   expiry in between. While the token is about to expire, it waits for the next one, at most
   until ten seconds after the expiry.
2. While running, it repeats the lookup every 30 seconds, or every twentieth of the token
   TTL for TTLs under ten minutes. The Agent hides its token and accessor, so the service
   compares the token's issue and creation times, which renewals do not change.
3. After the Agent logged in again or restarted, the service picks a random moment within
   the first 80% of the time the old token has left, less one minute for the drain. It
   then stops with `openbao_agent_token_replaced`, logged as `INFO` because it is planned.
   The exit code is still 1, so that every supervisor restarts it. The next start gets a
   lease that belongs to the new token.
4. If the token comes within one minute of its expiry (a fifth of the TTL for TTLs under
   five minutes) and no new one appeared, the service stops with
   `openbao_token_max_ttl_reached`. This leaves no time for a random delay, so replicas
   behind one Agent that is down can stop together.

Failed lookups never count as a new token. While the Agent is down or restarting, the
service keeps running until the last known expiry of the token or the lease comes near.

Operational requirements:

- The Agent's policy must allow `read` on `auth/token/lookup-self`. The policies in this
  repository do. Startup fails with a message naming the path if it is refused.
- Use a `token_ttl` of at least 30 minutes; the default is one hour. The Agent can log in
  again with only about a tenth of the TTL left, which has to cover the lookup interval, a
  slow lookup and the drain. With less, the service may miss the new token and use step 4.
  TTLs under five minutes also shorten the drain and suit tests only.
- Let the Agent log in with a method that issues expiring service tokens, such as AppRole,
  Kubernetes or cert. Batch tokens and the development-only `token_file` method are not
  supported, because their logins cannot be told apart reliably.
- Keep a supervisor restart policy for the service; it exits with an error on purpose.
- After a new login, replicas choose their moment independently. Overlapping restarts are unlikely but
  possible, also when all Agents restarted together, so size replicas for it.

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
tokens without a usable renewable lease. The existing application worker renews
the resulting OpenBao token and the database lease. OpenBao caps both at their
max TTL: when a renewal stops extending a lease, the service requests its
restart one minute before the final expiry, so it drains with working
credentials. A failed renewal is retried with backoff for as long as the lease
still covers that drain, which rides out an OpenBao restart or leader change;
after revocation or when time runs out the service shuts down fail-closed.
Configure Kubernetes/supervisor restart so the next process reads the latest
projection, logs in again and fetches new dynamic database credentials. This is
**restart-based reauthentication**, not seamless hot token replacement: a live
process does not swap token clones, pools or operator-token precedence. Revoked
database credentials likewise require restart/reacquisition. Account for restart
availability with replicas and tested readiness/drain behavior.
