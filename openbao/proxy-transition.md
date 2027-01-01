# When to move the socket to OpenBao Proxy

**Keep Agent on 2.7.4.** Try [Proxy alongside a template Agent](README.md#optional-proxy-on-a-systemd-server)
where needed. Review each OpenBao upgrade. Once upstream names a deprecation
release or removal schedule, switch on a supported version that still runs
both setups, after the checks below pass. Keep rollback possible.

## What upstream says

Read 2027-01-01, OpenBao 2.7.x: the [Agent API proxy page](https://openbao.org/docs/agent-and-proxy/agent/apiproxy/)
says “This functionality will be deprecated in a future release. Please
switch to using OpenBao Proxy for API proxying purposes, instead.”
It names no release or removal date. This concerns API proxying, not
[Agent templates](https://openbao.org/docs/agent-and-proxy/agent/template/).

[Proxy](https://openbao.org/docs/agent-and-proxy/proxy/apiproxy/) can attach
its login to requests without a token. [Caching](https://openbao.org/docs/agent-and-proxy/proxy/caching/)
is off unless a `cache` block is present. Leave it off: a direct revocation
can go unnoticed. In the [2.7.4 source](https://proxy.golang.org/github.com/openbao/openbao/v2/@v/v2.7.4.zip),
`internal/command/proxy/config/config.go` has no template field. Keep PKI
rendering in Agent even though the Proxy overview mentions templates.

## Before changing the default

1. Package separate configs and units in `contrib/`. On both services test
   boot, independent restarts, socket permissions, live certificate changes
   and rollback with the application running under systemd.
2. Run [both lease test passes](../docs/ci-and-testing.md#openbao-agent-lease-tests).
   Verify fresh database logins after revocation, a full day of renewal and
   replacement, and recovery after a three-minute outage under load.
3. Update `SETUP.md` and `openbao/` for two logins. Separate runtime and PKI
   rights in OpenTofu, retain lookup and renewal, and check quotas. AppRole
   needs independent wrapped SecretID delivery for each process.
4. In the separate Helm charts, split sidecars, credentials, socket and TLS
   mounts, readiness checks and memory requests. Leave native login alone.
