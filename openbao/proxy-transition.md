# When to move the socket to OpenBao Proxy

**Keep Agent on 2.7.4.** Offer the [split setup](README.md#optional-proxy-on-a-systemd-server)
for trials. Review the next OpenBao release before pinning it. When upstream
announces a deprecation release or removal schedule, plan the cutover on a
version that still runs both helpers, before requiring a Proxy-only version.
Switch only after the checks below pass. If they do not, keep a supported
version with Agent proxying and a tested rollback.

## What upstream says

Read **2027-01-01**, OpenBao docs marked **2.7.x**:

- [Agent API proxy](https://openbao.org/docs/agent-and-proxy/agent/apiproxy/):
  “This functionality will be deprecated in a future release. Please switch
  to using OpenBao Proxy for API proxying purposes, instead.” This is not a
  removal date, a claim that 2.7 has removed it, or a warning about all of
  [Agent](https://openbao.org/docs/agent-and-proxy/agent/). Keep
  [certificate templates](https://openbao.org/docs/agent-and-proxy/agent/template/) in Agent.
- [Proxy](https://openbao.org/docs/agent-and-proxy/proxy/) mentions template
  settings, but the 2.7.4 Proxy config has no template field. Its
  [API proxy](https://openbao.org/docs/agent-and-proxy/proxy/apiproxy/)
  uses `use_auto_auth_token = true` for requests without a token. An explicit
  token wins; `"force"` is different. This is not client authentication.
- [Caching](https://openbao.org/docs/agent-and-proxy/proxy/caching/) is **off
  by default**. Even `cache {}` turns it on, as in both `contrib/openbao-agent`
  examples. Proxy then reuses eligible leased responses and manages renewals.
  It can miss revocation made directly at the server. Omit the block so the
  services get fresh database credentials and manage their leases themselves.
- [Cert auto-auth](https://openbao.org/docs/agent-and-proxy/autoauth/methods/cert/)
  rereads the method's key pair on authentication with `reload = true`.
  [AppRole](https://openbao.org/docs/agent-and-proxy/autoauth/methods/approle/)
  normally deletes its SecretID file. Use the repository's wrapped-file
  settings instead and give each login process its own delivery stream.

Source checked in the [2.7.4 module](https://proxy.golang.org/github.com/openbao/openbao/v2/@v/v2.7.4.zip)
(`d4c90227`, paths under `internal/`): `command/proxy/config/config.go`
and `command/proxy.go` define the config and only build a lease cache for a
non-nil `Cache`. `command/agentproxyshared/auth/cert/cert.go` requires a
boolean. `command/agentproxyshared/cache/listener.go` passes Unix permissions
only when **all three** settings are present. `helper/listenerutil/listener.go`
removes the old path before binding, even if a live listener owns it. Protect
the parent directory and never race the two units for the same socket.

## What ran on 2027-01-01

Rootless Podman, OpenBao 2.7.4, PostgreSQL 19 and both real service binaries.
The existing relay tests passed **6/6 per helper**: AppRole re-login and
restart for both services, plus Genesis cert and stubbed Kubernetes restarts.
They check lease ownership by revoking old and new tokens, not just by reading
a health status. The test allows a supervised restart for late replacement.

Separate disposable trials used the same schema and policies but a native
`/run/NAME/agent.sock`, verified HTTPS upstream, test PKI and fresh TLS
connections to `/health`. Each split pair had independent auto-auth. AppRole
used separate single-use wrapped inputs delivered at launch, not the production
issuer loop. Cert used the service DNS SAN and bootstrap role, with the
quoted `reload` corrected and no file sink. Agent alone used the example
cache for cert; the split setup and both AppRole setups omitted it.

| Observation | Agent alone | Proxy + template Agent |
| --- | --- | --- |
| AppRole: launch to authenticated socket and bundle, Permesi / Genesis | 2.25 / 2.35 s | 3.46 / 3.40 s |
| AppRole: helper RSS, Permesi / Genesis | 75.8 / 75.4 MiB | 149.0 / 150.0 MiB combined |
| AppRole: socket lookup after restarting a killed listener, Permesi / Genesis | 0.40 / 0.51 s | 0.27 / 0.40 s |
| AppRole: new served leaf after renderer restart, Permesi / Genesis | 1.18 / 1.00 s | 0.60 / 0.56 s |
| Cert: new bootstrap serial at next login, Permesi / Genesis | 72.75 / 55.95 s | 53.72 / 71.83 s |

Single observations, not benchmarks. Launch includes local provisioning and
polling. RSS sums `/proc` snapshots and counts shared pages twice. Starting
the application first left no running service after one second. Both helper
orders worked when we waited for both outputs. SIGKILL left a socket that
refused connections; restart replaced it without manual removal. In a `0750`
directory both helpers created `openbao:NAME` sockets (`0660`) and the Agent
wrote a `0640` bundle. The service group connected; UID/GID 65534 could not.

Restarting the renderer forced PKI reissue. Both services served the new
certificate without changing PID. A different test replaced the bootstrap
pair on disk and compared the socket's login metadata with the new serial.
All four picked it up, but at the **40 s token TTL / 80 s maximum** Permesi
with Agent and Genesis with Proxy were no longer running at that observation.
Keep supervision; do not use these short lifetimes in production.

**OpenBao paused for 180 seconds**, not reset. With two-hour AppRole leases
(7,188–7,190 s left), all four PIDs survived. Permesi returned HTTP 200 at
5, 20, 40, 90 and 179 s. Genesis returned 200 through 40 s but not at 90 or
179 s with either helper. Genesis trusts a successful signature for 60 seconds,
then needs OpenBao again. Permesi can return 200 while degraded. After
resume, authenticated lookup and HTTP 200 took 0.30–0.67 s. These probes
do not prove every operation worked.

We repeated the pause with cert auth and **30-second database leases**.
Before pausing, we saw the remaining lease time increase to 29 s from
9 s (Permesi) and 8 s (Genesis) with Agent, and from 24 s and 23 s with
Proxy. Both Proxy-backed services had stopped at the 20 s sample. Both
Agent-backed services still returned 200 then, but all four had stopped
by 179 s. After resume the lab restarted them. Lookup and HTTP 200 took
0.82 / 0.47 s with Agent and 0.87 / 0.53 s with Proxy (Permesi / Genesis).
The cache settings and lease timing differed. Do not treat this as an
availability guarantee or rely on caching to bridge an outage.

**Stale answers:** two identical database requests through uncached Proxy
returned different leases. In a separate run with `cache {}` Proxy returned
the same lease even immediately after direct server-side revocation, for
both services. Both cached Agents did too. Compare lease IDs in memory;
never log the responses.

We verified the six unit definitions with `systemd-analyze verify` using
local executable paths. No host units were installed. No full-day rollover,
boot, sustained workload, live cluster or production issuer was tested.

## Before changing the default

1. In `contrib/openbao-agent` and `contrib/systemd`, split the HCL and units,
   package both, correct the cert boolean and remove unused token sinks.
   Preserve socket and bundle paths. Test cold boot, independent restarts,
   directory lifetime, readiness and rollback under systemd for both services.
2. In `SETUP.md` and `openbao/`, document two logins, bootstrap rotation and
   monitoring. Review `openbao/contrib/opentofu` policies, auth roles and quotas:
   today's combined roles grant both processes both sets of rights. Before
   rollout separate runtime access from PKI issuance, retaining token lookup
   and renewal. Budget for two logins and independent wrapped delivery.
3. In the separate Helm charts, split sidecars, auth inputs, socket and TLS
   mounts, readiness checks and memory requests. Leave native login alone.
4. Run [both lease passes](../docs/ci-and-testing.md#openbao-agent-lease-tests)
   on each candidate. Repeat native socket tests, a full 24-hour token and PKI
   cycle, and outage recovery under load. Require fresh credentials after
   replacement, no access outside the service group, valid TLS across reissue
   and successful rollback. A green relay test alone is not enough.
