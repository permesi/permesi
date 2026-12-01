# Changelog

Notable changes to Permesi, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Permesi has not been
deployed to production, so before 1.0 each release is described as what it
contains, and anything that would affect an existing installation will be
called out under **Breaking** once there is one.

This file records what an operator, integrator or contributor needs to know
about a release. The GitHub release for each tag lists every commit and carries
the signed artifacts.

## [Unreleased]

### Breaking

- Permesi instances with OIDC enabled require a PostgreSQL pool of at least two
  connections. One connection remains available when token exchanges fill their
  local concurrency budget.

- The database bootstrap has no default owner passwords and loads no test client.
  `db/sql/00_init.sql` no longer ships the `change-me` placeholder and no longer
  seeds the all-zero Genesis test client. Run it unchanged as the cluster
  administrator with distinct, nonempty `PERMESI_DB_OWNER_PASSWORD` and
  `GENESIS_DB_OWNER_PASSWORD` in the process environment, plus a mode-0600 libpq
  passfile with entries for the administrator and both owners, because the script
  reconnects as each. Missing, empty, equal or placeholder values are rejected
  before anything changes. The same two values are OpenTofu's
  `permesi_database_password` and `genesis_database_password`. The runnable
  invocation is in `SETUP.md`. Development stacks generate a random pair per
  checkout and seed the test client explicitly; existing dev data without the owner
  file is refused, not migrated.

- Both services refuse to start with an OpenBao address or a database DSN whose
  connection can be read or impersonated on the network.
  - A plain `http://` OpenBao address is accepted only when it stays on the
    machine: a loopback address, or `localhost` or a name under it that resolves to
    loopback addresses only. For any other host use `https://`, or opt in with
    `--openbao-allow-insecure-http` (`PERMESI_OPENBAO_ALLOW_INSECURE_HTTP`,
    `GENESIS_OPENBAO_ALLOW_INSECURE_HTTP`). An Agent socket is not affected. On the
    local plain path the client ignores `HTTP_PROXY` and the other proxy variables
    and connects only to the loopback addresses it found.
  - A DSN whose connection is not local needs `sslmode=verify-full` or `verify-ca`.
    The driver's default, `prefer`, falls back to clear text and never checks the
    server certificate. Local is a Unix socket or a loopback address, judged by the
    address the driver dials: `hostaddr` and `PGHOSTADDR` count, not just the host.
    Opt out with `--db-allow-unverified-tls` (`PERMESI_DB_ALLOW_UNVERIFIED_TLS`,
    `GENESIS_DB_ALLOW_UNVERIFIED_TLS`).

  Before upgrading, add the `sslmode` and `sslrootcert` to each DSN and switch
  OpenBao to `https`, or set the opt-outs. They exist for development clusters.
  A service started with an opt-out that is actually in effect says so at error
  level on every start, so it shows at the default verbosity.

- The DSN query accepts only the parameters the driver acts on: `sslmode`,
  `sslrootcert`, `sslcert`, `sslkey`, `host`, `hostaddr`, `port`, `dbname`,
  `application_name`, `options` and `statement-cache-capacity`. Any other
  parameter stops the service at startup, `connect_timeout` included: the driver
  ignored such a parameter and wrote its name and value to the log. `user` and
  `password` in the query are refused too, and a user or password before the `@`
  is replaced: the services connect with the credentials OpenBao issued. Remove
  the parameters the list does not name from each DSN before upgrading.
- An OpenBao address must be written as `scheme://host...` and may not contain a
  backslash, a character outside printable ASCII or a percent-escape in its host
  part. A plain `http://` address naming `localhost` or a name under it stops the
  service when that name does not resolve to loopback addresses only.
- A DSN may not contain an escaped control character, a `host` parameter that is not
  a host name, an IP address or a socket directory, or an `options[...]` parameter
  without a setting name. `sslmode` is accepted in any letter case, as the driver
  does. A socket directory chosen through `PGHOST` counts as local.
- `--shutdown-drain-seconds` accepts 1 to 50 (was 1 to 300).
- A failed database connection is reported with its kind or SQLSTATE only; the
  server's message, which can quote a value from the DSN, is no longer shown.
- A `localhost` DSN used without TLS is pinned to the loopback addresses it resolved
  to at startup; each is tried in turn, so a server listening on `::1` only stays
  reachable. The driver no longer reads the password file.
- The email outbox worker is aborted when it has not stopped 4 s after the drain,
  instead of running on while the pool closes; a message whose send was interrupted
  can be delivered again.
- `--admission-issuer` and `--admission-audience` (Genesis) and Permesi's expected
  issuer and audience refuse control characters.
- Genesis refuses `--trusted-proxy` ranges that cover every address (`0.0.0.0/0`,
  `::/0`) and control characters in `--admission-issuer` and
  `--admission-audience`.
- Permesi refuses a `--request-timeout-seconds` that is not longer than
  `--oauth-token-timeout-ms`.

- Operator elevation is no longer a bearer token. `POST /v1/auth/admin/elevate`
  records the elevation in PostgreSQL against the session that asked for it and
  returns only `expires_at`; the `admin_token` field is gone.
  `GET /v1/auth/admin/infra` is authorized by the session cookie and that record,
  and ignores an `Authorization` header. It answers `401` without a live full
  session and `403` while the session is not elevated.
  - Apply `db/sql/02_permesi.sql` before starting the new image. It adds the table
    `platform_operator_elevations` and its grants; without it an elevation and a
    status read by an operator both answer `503`.
  - A client that sent `Authorization: Bearer <admin_token>` has to send the
    session cookie instead. The bundled web app already does, so deploy the web app
    and the API of this version together: an older web app cannot open the status
    page against this API, and this web app cannot against an older API.
  - `expires_at` keeps the stored precision and has a numeric offset, for example
    `2026-11-27T10:15:30.123456+00:00`.
  - In the status response `platform.operator_count` and
    `platform.recent_attempts_count` are `null` when the count could not be read.
    They used to be reported as `0`.
  - Elevations issued by an earlier version stop working at the upgrade; operators
    elevate again.
- `--platform-admin-ttl-seconds` (`PLATFORM_ADMIN_TTL_SECONDS`) accepts 1 to 46800.
  It used to take any integer: zero or less made every elevation fail with `500`,
  and more than 13 hours produced elevations that were rejected on first use. The
  server now refuses to start with such a value.

- Mail delivery now runs on a sealed durable outbox and needs a fresh database.
  - `--email-delivery`, `--email-outbox-max-attempts`, `--smtp-username` and
    `--smtp-password` (and their `PERMESI_*` variables) are removed, with no alias or
    compatibility mode. SMTP is always configured: `PERMESI_SMTP_HOST`,
    `PERMESI_SMTP_PORT`, `PERMESI_SMTP_FROM` and `PERMESI_SMTP_TLS` are required, and
    startup fails without them. The relay certificate chain and host name are always
    verified; `implicit` and `starttls` are the production choices, and `none` is
    accepted only for loopback capture in a development sandbox.
  - Relay credentials are read from the OpenBao KV record `smtp`
    (`PERMESI_SMTP_CREDENTIAL_SOURCE=openbao`), and the new key ring record
    `email-outbox` must exist before the service starts.
  - Retryable failures reuse the original link, expiry and Message-ID with no
    attempt limit while the link remains valid and unused. A permanent refusal
    of the message or its recipient ends the job and erases the sealed payload.
  - `db/sql/00_init.sql` stops on an older outbox layout and there is no migration.
    Provision a fresh database, and give every replica the same mail settings,
    including `PERMESI_EMAIL_OUTBOX_PENDING_CAP` and `PERMESI_EMAIL_OUTBOX_RETAINED_CAP`.

### Added

- Mailbox password reset is off by default. Set `PERMESI_PASSWORD_RESET_ENABLED=true`
  to let verified active accounts replace their OPAQUE credential without granting
  a session or removing enrolled MFA. `PERMESI_PASSWORD_RESET_TTL_SECONDS` and
  `PERMESI_PASSWORD_RESET_COOLDOWN_SECONDS` control link lifetime and request cooldown.
- `PERMESI_EMAIL_METRICS_ADDR` optionally serves bounded email delivery metrics on a
  separate loopback listener (`127.0.0.1:9899` when given without a value). Shared
  queue gauges aggregate with `max`, event counters with `sum(rate(...))`.
- `PERMESI_FRONTEND_BASE_URL` accepts an optional path prefix that only mail links
  use; the OAuth origin is unchanged. The bundled frontend answers
  `/console/verify-email` and `/console/reset-password` with a `308` to
  `/verify-email` and `/reset-password`, in the OCI image and in the Pages
  `_redirects`. A front door with another prefix needs the same two exact rules.

### Changed

- `just signup-verify-url` takes a synthetic recipient and opens the newest
  verification message in the private Mailpit UI instead of reading the database.
- Every push to `develop` now starts `Qualify published images` against the
  `:develop` images it has just pushed, with both containment profiles and the
  charts on `permesi-helm`'s `main`. It is a separate run of about 25 minutes and
  does not gate `Test & Build` or the release; it keeps the path the release
  depends on exercised between releases.

- Every pooled PostgreSQL connection of both services now starts with a
  `statement_timeout` of 30 s and a `lock_timeout` of 5 s
  (`--db-statement-timeout-ms`, `--db-lock-timeout-ms`, and the matching
  `PERMESI_DB_*` and `GENESIS_DB_*` variables). PostgreSQL's default is no limit, so
  a hung statement or a lock that was never released held a pool connection until
  something else gave up. A statement past the limit now fails with SQLSTATE
  `57014`, a lock wait with `55P03`. Transactions that set their own deadline with
  `SET LOCAL` are unaffected. Neither limit can be set to zero.

- Both services bound every request and every connection. A request that is not
  answered within 60 s gets `503` and its handler is dropped
  (`--request-timeout-seconds`); a connection on the TCP/TLS listener that does not
  deliver a request's headers within 10 s is closed
  (`--header-read-timeout-seconds`). Until now only handlers with their own
  deadline were bounded, and a client could hold a connection open by never
  finishing its request.
  The timed-out answer carries `Cache-Control: no-store`. Requests after the first
  on an HTTP/2 connection have no header deadline in the service; bound them at the
  ingress if untrusted HTTP/2 clients reach the TLS listener.
- Shutdown is bounded. The drain of in-flight requests now defaults to 20 s
  (`--shutdown-drain-seconds`, was a fixed 30 s), and a second `SIGTERM` or
  `SIGINT` ends it at once instead of being ignored. When the drain ends, a request
  still in a handler is abandoned and answered with `503`; before, it could finish
  while the workers and the pool were already being shut down. The worker and pool
  shutdown that follow are capped at 4 s each, so a stop takes about 28 s, or
  about 33 s when traces are exported and flushed, plus any blocking work a dropped
  handler had already started. Give the supervisor the drain plus 15 s or more; the
  Helm charts' 60 s covers drains up to 45 s. The drain accepts 1 to 50 s, so it ends while the
  credentials of a lease whose renewal failed are still valid. The settings have
  `PERMESI_*` and `GENESIS_*` environment names of the same form.
- The session timeouts are set when a connection is opened. Behind PgBouncer in
  transaction mode set `statement_timeout` and `lock_timeout` on the database
  (`ALTER DATABASE ... SET`) instead; a session setting does not stay with the
  service's transactions there, and a setting on the shared runtime role does not
  reach the per-lease logins OpenBao creates.

### Fixed

- Newly rotated OIDC keys are published for a JWKS cache window before issuance.
  JWKS responses announce the remaining cache lifetime. Token exchanges reserve
  database capacity for other requests when OpenBao responds slowly.
- Lease-triggered shutdowns in Genesis and Permesi shorten HTTP drain to preserve
  time for worker and connection cleanup before the known credential expiry.

- Genesis and Permesi pick up listener certificate replacements that arrive during
  startup. Both services check the mounted bundle once per second to accommodate
  short-lived leaves reissued close to expiry.

- Replicas starting together on a fresh database use the same TOTP encryption key.
  MFA enrollment can start and finish on different replicas.

- Email workers can poll a queue containing only deferred or leased messages with a bounded index lookup.

- Password reset returns HTTP 403 when Genesis admission is missing or invalid. The
  browser keeps the reset link available for another attempt.

- Permanent SMTP recipient and content rejections retire the affected job and release its
  pending slot. Reapply the sealed schema before rolling out new workers. TLS and
  authentication failures have separate metrics, and startup rejects an empty custom CA.
- Retained-depth and capacity gauges expose admission pressure from completed jobs
  awaiting purge, even when no messages are pending.
- The local Mailpit recipes verify the owning checkout and capture settings before
  reusing or removing a container. Browser CI installs the watcher used by both services.

- Mail cancellation counters include pending jobs retired by verification,
  password changes, recovery and account suspension after the transaction commits.

- Password reset keeps a valid link usable when the account’s login budget is
  exhausted. The browser can retry after the rate-limit window.

- Startup rejects a frontend base URL too long to fit a sealed authentication link.

- Signup rejects addresses the SMTP envelope cannot carry. Recovery requests for
  malformed addresses follow the same response and capacity rules as unknown accounts.

- An operator elevation works on every replica and survives a restart. It was a
  token signed with a key each process generated at start, so behind more than one
  replica the infrastructure status page failed whenever a request reached a
  replica other than the one that had issued the token.
- An OpenBao token with no remaining lifetime is refused with `403` at elevation
  instead of answering `500`.
- The admin console asks for a new step-up when the server refuses the status page,
  instead of still showing an elevation as active until the page is reloaded.

### Security

- OpenBao HTTP failures in login, renewal, database credential, and Genesis
  signing paths report the operation and status without copying response text.
  Both services omit raw PostgreSQL pool errors and server notices from
  telemetry. Genesis reports a sanitized database error reason on admission
  requests.

- OPAQUE and the workspace’s other Curve25519 consumers now use the corrected
  AVX-512 scalar multiplication implementation from curve25519-dalek 5.1.0
  (RUSTSEC-2026-0620).

- Genesis takes the client address and country for a token's audit record from the
  edge headers only when the request comes from a trusted proxy
  (`--trusted-proxy`, `GENESIS_TRUSTED_PROXIES`, comma-separated CIDRs; or
  `--trust-unix-proxy` when it listens on a Unix socket). Until now any peer could
  send `CF-Connecting-IP` and `CF-IPCountry` and have them recorded. From a peer
  that is not trusted the record now holds the address of the connection itself
  and no country. **No proxy is trusted by default**: a deployment behind an edge
  or ingress has to set the proxy ranges, or every record shows the proxy's
  address. The issuer, audience and the two header names are now CLI settings
  (`--admission-issuer`, `--admission-audience`, `--client-ip-header`,
  `--client-country-header`) validated at startup; their environment names are
  unchanged. The trusted hop has to overwrite both headers: a country header that
  arrives twice is recorded as no country, and the development HAProxy now deletes
  an inbound `CF-IPCountry`.

- An operator elevation is bound to the session that performed the step-up and ends
  with it. Logout, a password change, suspension and session cleanup delete it;
  another session of the same user is not elevated. Before, the elevation token
  stayed valid until its own expiry, 12 hours by default, whatever happened to the
  session.
- An elevation is recorded under the account and session locks after the OpenBao
  call. A session that logged out or changed its password while OpenBao was
  answering used to receive a valid elevation anyway.
- An elevation ends no later than a deadline fixed before the OpenBao token is looked
  up, so time spent waiting cannot carry it past the token that earned it.
- The limits on elevation and bootstrap attempts (three per user and ten per address
  in ten minutes) hold under concurrency. The window was counted and the attempt
  recorded in separate steps, so requests sent together could all be admitted.
- A successful elevation and its entry in the attempt log are committed together.
- The operator routes under `/v1/auth/admin` answer with `Cache-Control: no-store`.

## [0.6.1] - 2026-11-26

### Changed

- The release qualifies the image digests it has just built with both containment
  profiles before it signs them or creates the tag, the GitHub release or the
  version tags. Until now only the sandbox candidates of the same commit ran the
  full suite, and images were signed as soon as they were pushed. A failed
  qualification leaves only unsigned images tagged `:sha-<commit>`; fix the cause
  and dispatch the release again. The chart bump is dispatched only if
  `permesi-helm`'s `main` is still the chart revision the images were qualified
  with. This adds about 20 minutes to a release.

### Fixed

- Permesi accepts an admission token whose issue time is up to five seconds ahead
  of its own clock (`--admission-iat-leeway-seconds`,
  `PERMESI_ADMISSION_IAT_LEEWAY_SECONDS`, 0 to 30). A Genesis host whose clock ran
  slightly ahead previously had every fresh token rejected. The allowance applies
  to the issue time only; expiry and the lifetime bounds are unchanged.
- Genesis no longer answers `500` to a token request whose country header is not a
  two-character code. The header is stored for audit only; a value of any other
  shape is now ignored, as an unparseable client address already was, and a
  stored `User-Agent` is cut to 512 characters.

### Security

- The email outbox erases a message's payload, which holds the verification link,
  as soon as the message is delivered or given up on, and holds it only as
  authenticated ciphertext until then. Delivered rows previously kept a usable link
  for as long as the row existed.
- Startup diagnostics no longer carry OpenBao or database credentials. The
  startup configuration block shows `openbao_role_id_set` in place of the AppRole
  RoleID, shows the OpenBao address without userinfo or query string, and shows
  the database DSN without its userinfo and with every query parameter that is
  not a known setting replaced by one `REDACTED` marker. A value that is not an
  `http(s)` address, an Agent socket path or a `postgres://` URL is not printed at
  all (an address appears as `<address not shown>`, a DSN as `invalid-dsn`), nor
  is one whose host is not a host name or IP address or that holds anything but
  printable ASCII inside it, and a path that holds anything but plain path
  characters is left out. A database name that is not one plain segment shows as
  `REDACTED`, and `sslmode`, `port` and `connect_timeout` are shown only with a
  value they can take. The
  AppRole login and token unwrap no longer record the address or RoleID on a
  span, a login error no longer names the full request URL, and formatting the
  startup arguments, the OpenBao options or the transport with `Debug` prints
  none of them. Anything that read `openbao_role_id` from the startup log has to
  stop doing so.
- `permesi --help` and `genesis --help` no longer print the current values of
  the DSN, the OpenBao address, the RoleID, the SecretID and the wrapped token
  when those are set in the environment.
- Both services refuse at startup an `http(s)` OpenBao address whose host is not
  a host name or IP address, or that has whitespace or a control character inside
  it, instead of connecting to whatever the URL parser made of it. Whitespace
  around the address is still ignored. The error for a rejected address no longer
  repeats its scheme, and an Agent socket path with text appended to it is no
  longer shown in request spans or connection errors.
- The manual OpenBao recipe in `SETUP.md` now writes the policy files the OpenTofu
  module applies instead of repeating them. The copies had drifted: they let a
  service token renew any lease, let Genesis sign without a pinned key version,
  left Permesi unable to read the admission authority or use its OIDC signing
  key, set the Genesis signing key to rotate by itself, and gave the Agent
  certificate roles policies that do not exist. If you configured OpenBao by hand
  from the earlier text, apply section D and E again, remove
  `auto_rotate_period` from `transit/genesis/keys/genesis-signing`, and check the
  PKI and AppRole settings listed in the new section F. The live
  provisioning test now asserts that a service can renew its own lease and
  nothing else.

## [0.6.0] - 2026-11-25

The first release on OpenBao and PostgreSQL 19.

### Breaking

- Admission verification reads approved Ed25519 keys and the minimum accepted
  version from core OpenBao. Initialize the operator-owned authority before
  rollout. Remove the previous `--admission-paserk-url` and `--admission-paserk-ca-path` options. Genesis signs with the explicitly activated Transit version.
- Public health responses contain `status` and `commit`. Genesis has removed
  the request-header echo endpoint.
- OpenBao is provisioned with OpenTofu 1.11 or later (1.13 is tested) instead of
  Terraform. The module moved from `openbao/contrib/terraform` to
  `openbao/contrib/opentofu`, and the `openbao-tf-apply` and `openbao-tf-env`
  recipes are now `openbao-tofu-apply` and `openbao-tofu-env`. Before the first
  apply, create the Transit key `transit/opentofu/keys/permesi-state`, which
  encrypts the state. An existing Terraform state stays in the old directory and
  must be moved, then migrated once through an unencrypted fallback, as the module
  README describes; `just openbao-tofu-apply` does both for the development state.

### Added

- Sandbox CI qualifies its immutable application images against shared and isolated
  Helm OpenBao profiles and records the successful application and chart revisions.

- Secrets, Transit signing and encryption, PKI and dynamic database credentials
  come from OpenBao 2.7, through AppRole, OpenBao Agent or Kubernetes
  authentication. OpenTofu provisioning lives in `openbao/contrib/opentofu`.
- PostgreSQL 19 is the supported and tested server version, in development, CI
  and the test fixtures.
- `just status` reports container, PostgreSQL, OpenBao and service health for
  the development stack in one read-only pass, and `just start` brings the
  stack up with the OIDC routes enabled.
- Services request their own restart one minute before an OpenBao token or
  database lease reaches its max TTL, while the credentials still work, and
  retry a failed renewal with backoff for as long as the lease leaves time to
  drain, so an OpenBao restart or leader change does not stop every replica.
- A TOTP code is accepted once: each credential records the highest time step it
  has accepted, including the one used at enrollment.
- Login, signup, reauthentication and password-change start share one
  per-account budget of password guesses, and password-change start requires a
  recent authentication.
- `--mfa-required` / `PERMESI_MFA_REQUIRED` accepts only `true` or `false`, so a
  misspelled value fails startup instead of leaving MFA optional.
- Tests that run against a real OpenBao: rejected, replayed, revoked and expired
  credentials, policy denials, signature verification across key rotation, an
  unreachable server, recovery after a restart, and a token reaching its max TTL.
- The OpenTofu state and saved plans are encrypted with a data key from an
  OpenBao Transit key, so reading them needs an OpenBao token. The PostgreSQL
  root passwords are write-only and never reach the state or a plan;
  `permesi_database_password_version` and `genesis_database_password_version`
  re-send one after a deliberate reset.
- The provider lock file is committed and installed with `-lockfile=readonly`.
- `just openbao-tofu-test` checks the module offline against mocked providers
  (CI runs the same checks), and `just openbao-tofu-test-live` provisions throwaway OpenBao and PostgreSQL
  containers from zero and checks every engine the services use, including the
  refusals between Permesi and Genesis and a re-apply after the root passwords
  are rotated.
- This changelog.

### Changed

- Sandbox CI runs its builds, OAuth scenarios, browser tests and chart
  qualification alongside the tests instead of after them, so a full run no
  longer waits for each stage in turn. `CI OK` still requires every job, and
  the qualification status is recorded only when `CI OK` passed as well. A chart
  push during an application run now leaves that run unrecorded.
- `just release` and the release workflow refuse to release a commit until
  `permesi/permesi-helm`'s `main` contains the chart revision that sandbox CI
  qualified with it, so a release can no longer pair new images with older
  charts. Merge the chart repository's `sandbox` into its `main` first.
- Genesis and Permesi reject excess public work before database and cryptographic
  operations. Session and OAuth traffic have a separate Permesi budget. Management paths use an independent bucket with the protocol limits, including requests that subsequently fail authentication.
- Genesis database leases receive column-level privileges and connection limits.
  The manager uses the maintenance database during service database saturation.

- The API documentation loads a pinned, integrity-checked Redoc 3 module, and its
  links name both the spec and the operation.
- Database readiness in the development recipes and CI waits for the final
  server over TCP and is bounded, instead of trusting a socket probe that
  answers during initialization.
- The development PostgreSQL data directory is named after the major version
  (`db/data/19`), and `just reset` removes only that directory.
- The persistent development OpenBao uses single-node Raft storage and runs
  unprivileged.

### Fixed

- On a fresh OpenBao installation, the module creates the root issuer before signing the intermediate used by Genesis certificate login and its quota.
- The module set a daily `rotation_period` on both database connections, which
  OpenBao accepts but ignores (scheduled root rotation is a Vault Enterprise
  feature), so the root passwords were never rotated. The setting is gone and the
  docs describe rotating with `bao write -f database/rotate-root/<service>`.
- Every apply replaced the Genesis AppRole and cert-auth rate quotas, briefly
  leaving those login paths without a limit, because OpenBao stores the auth
  path with a trailing slash.
- `just status` reported healthy services as down after the public health
  response was reduced to `status` and `commit`.

- `genesis_tokens_rollover` failed once a token had been issued before that day's
  partition existed, so no partition was created and nothing was expired.
- A stalled admission keyset fetch from Genesis blocked every request that
  verifies a zero token. The fetch is bounded and stale refreshes are spaced out.
- An OpenBao Agent that sent response headers and then stalled held the caller
  open indefinitely.
- Permesi started and reported healthy when the active TOTP key could not be
  loaded; startup now fails instead.
- The platform operator cooldown was treated as absent when the database could
  not be read.
- Genesis ended the process from inside a request handler when its database role
  lost its privileges; it now drains and restarts.
- `/authorize` rejected `response_mode=query` although discovery advertises it.
- Expired MFA bootstrap and challenge sessions were never purged.
- The API documentation page was blank after its floating Redoc URL moved to a
  new major version.

### Security

- Runtime TLS certificates issued by the PKI roles are server-only, so a leaked
  runtime key cannot obtain the service's OpenBao token; only the bootstrap
  certificates authenticate to cert auth.
- OpenBao connects to PostgreSQL over verified TLS unless told otherwise.
- The four WebAuthn finish endpoints (passkey login, passkey registration and the
  MFA security-key register and authenticate) parse the browser credential straight
  into its typed form and share one 32 KiB body cap; the MFA endpoints previously
  accepted up to 2 MB of arbitrary JSON. They now require
  `Content-Type: application/json`, answer an oversized body with 413 after the
  usual session check, and no longer echo parser errors back to the caller.
- A verification link no longer activates a password someone else registered for
  the address. Signup finish sets an `HttpOnly` `permesi_signup` cookie bound to the
  exact registration, and `POST /v1/auth/verify-email` activates the account only
  when the link arrives with it; in any other browser the link answers 409 and stays
  usable. A new signup for a still-unverified address replaces the pending
  registration and retires its links. Users must open the link in the browser they
  signed up with, and API clients must send both requests with credentials.
- The services refuse HTTP redirects from OpenBao on every request, as the
  Kubernetes login already did. A followed redirect would have carried the
  service token, a wrapping token or the AppRole SecretID to the host it named.
  OpenBao standbys forward requests to the active node by default; a cluster with
  request forwarding disabled must be reached through its active node or a load
  balancer.
- Findings from the stabilization review that remain open are listed in
  `TODO.md`.

[0.6.1]: https://github.com/permesi/permesi/releases/tag/0.6.1
[0.6.0]: https://github.com/permesi/permesi/releases/tag/0.6.0
