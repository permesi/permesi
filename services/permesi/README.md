# permesi

Core IAM/OIDC authority.

## OpenBao requirement

OpenBao is required in production for authentication, dynamic DB creds, and transit encryption. Running without OpenBao is not supported.
See the canonical checklist in `../../README.md#openbao-dependency` and the OpenBao ops notes in `../../openbao/README.md`.
TL;DR:
- Run OpenBao in HA with tested failover.
- Use auto-unseal or keep a documented unseal runbook.
- Alert on health, sealed state, and token/lease renew failures.

`permesi` renews its OpenBao token and database login about once an hour and replaces them about once a day, without a restart; see [how long credentials last](../../openbao/README.md#how-long-credentials-last). OpenBao outages are retried with backoff. Only when nothing worked until one minute before the credentials end, `permesi` shuts down with an error while they still work, so your supervisor can restart it. `permesi` also fails closed when `/ready` (and the detailed `/health`) sees Postgres authentication-style failures (for example expired/revoked dynamic users), so those credential failures trigger a restart and fresh credential fetch.

On `SIGTERM` or `SIGINT` (Kubernetes pod termination, `systemctl stop`, Ctrl-C), `permesi` stops accepting connections and lets in-flight requests finish for up to 20 seconds (`--shutdown-drain-seconds` / `PERMESI_SHUTDOWN_DRAIN_SECONDS`, range 1-50: the drain and the shutdown after it have to end within the 60 seconds of validity kept before a lease runs out), then stops the email outbox worker at a batch boundary, flushes telemetry, removes its Unix socket when serving on one, and exits with status 0. The fail-closed shutdowns above use the same drain but exit with an error so the supervisor restarts the process. A second `SIGTERM` or `SIGINT` during the drain ends it immediately. When the drain ends, by its limit or by that second signal, a request still in a handler is abandoned: its handler is dropped, an open transaction rolls back, and the caller gets `503`. What follows the drain is bounded as well: 4 seconds for background workers, 4 for the database pool and, when traces are exported, about 5 for the telemetry flush. A stop therefore takes about 28 seconds at most with the default drain, or about 33 with trace export, plus whatever blocking work a dropped handler had already started, so give the supervisor a grace period of the drain plus 15 seconds or more (35 with the default drain; the Helm charts set 60, enough for drains up to 45). The second signal shortens only the drain; the steps after it always run.

Two more deadlines apply to every request. `--request-timeout-seconds` / `PERMESI_REQUEST_TIMEOUT_SECONDS` (default `60`, range 1-600) is the longest any request may take to be answered; a slower one gets `503` and its handler is dropped. It has to be longer than `--oauth-token-timeout-ms`, so the token endpoint answers a slow exchange in the OAuth error format before the request is cut off. `--header-read-timeout-seconds` / `PERMESI_HEADER_READ_TIMEOUT_SECONDS` (default `10`, range 1-60, at most the request timeout) is how long a connection on the TCP/TLS listener may take to deliver a request's headers before it is closed; on the Unix socket the same-host reverse proxy enforces its own client timeouts. The timed-out answer carries `Cache-Control: no-store`. On an idle HTTP/1 keep-alive connection the header timer closes the connection, so clients reconnect after that long without a request. Requests after the first on an HTTP/2 connection have no header deadline in the service; put that bound in the proxy or load balancer if untrusted HTTP/2 clients reach the TLS listener directly.

## CLI example

The standalone binary defaults to port `8080`. The `just start` stack uses
`8001` behind its HTTPS proxy. Use the [local endpoints](../../README.md#quick-start-full-local-stack)
for browser and health checks.

The `dsn` can omit username/password because OpenBao injects DB creds (e.g. `postgres://localhost:5432/permesi`).
Core OpenBao supplies the approved admission versions and withdrawal floor.
Admission tokens use RFC3339 `iat` / `exp` claims.

Local dev note: when running the workspace frontend (Trunk on `:8081` behind HAProxy), use `--port 8001` to avoid collisions.

Behind a proxy on the same server, `--listen-addr 127.0.0.1` (`PERMESI_LISTEN_ADDR`) keeps the service on loopback; see
[Listen address](../../SETUP.md#listen-address).

When serving over TCP/TLS without `--socket-path` and `--listen-addr`, `permesi` first binds `[::]:PORT`
with dual-stack enabled so one listener can accept both IPv6 and IPv4 traffic. If the host does
not provide a usable IPv6 stack, it falls back to `0.0.0.0:PORT`.

The examples below show only the connection. Every start also needs the addresses of the instance and a mail
relay: `PERMESI_ADMISSION_ISS`, `PERMESI_OIDC_ISSUER`, `PERMESI_OPAQUE_SERVER_ID`, `PERMESI_FRONTEND_BASE_URL` and
`PERMESI_SMTP_*`, as in the [environment example](../../contrib/systemd/permesi.env.example).

### TCP Mode (AppRole)

`--openbao-url` accepts an OpenBao origin (`http(s)://host[:port]`) or an explicit AppRole login URL. An origin is completed to the standard AppRole login path; any other URL is used as-is (its path and query preserved). Requires role-id and secret-id (or wrapped token).

```sh
 cargo run -p permesi --bin permesi -- \
   --port 8001 \
   --dsn "postgres://localhost:5432/permesi" \
   --tls-pem-bundle "certs/permesi/tls.bundle.pem" \
   --openbao-url "https://openbao:8200/v1/auth/approle/login" \
   --openbao-role-id "$PERMESI_ROLE_ID" \
   --openbao-secret-id "$PERMESI_SECRET_ID"
 ```
 
 ### Agent Mode (Unix Socket)
 
 `--openbao-url` points to the OpenBao Agent `api_proxy` socket. No authentication args required.
 
 ```sh
 cargo run -p permesi --bin permesi -- \
   --port 8001 \
   --dsn "postgres://localhost:5432/permesi" \
   --tls-pem-bundle "/run/permesi/tls.bundle.pem" \
   --openbao-url "/run/openbao/proxy.sock"
 ```

### Native Kubernetes authentication (opt-in)

`--openbao-auth-method` / `PERMESI_OPENBAO_AUTH_METHOD` defaults to `auto`: sockets use
Agent and TCP uses AppRole. Explicit `approle` or `kubernetes` requires TCP; failed
login never falls back. Agent remains recommended when it also renders PKI.

For native login, set `--openbao-url https://openbao.example:8200 --openbao-auth-method kubernetes
--openbao-kubernetes-role permesi`. The URL must be an OpenBao origin without credentials,
path, query or fragment. Omit all AppRole role-id, secret-id and wrapped-token settings.
`--openbao-kubernetes-auth-mount` / `PERMESI_OPENBAO_KUBERNETES_AUTH_MOUNT` defaults to
`kubernetes` and accepts a relative mount (including nested mounts), without `/v1/auth/`,
traversal, query or empty segments. `--openbao-kubernetes-role` /
`PERMESI_OPENBAO_KUBERNETES_ROLE` is required only in Kubernetes mode.
`--openbao-kubernetes-token-path` / `PERMESI_OPENBAO_KUBERNETES_TOKEN_PATH` defaults to
`/var/run/secrets/kubernetes.io/serviceaccount/token`; use a read-only audience-scoped
projected token instead of broad default automount. Kubernetes-only settings are
rejected in other auth modes.

Each login reads the current JWT file and requires a usable renewable OpenBao token
with a positive lease. Before that token reaches its maximum age, or when renewing it
keeps failing, the service logs in with the current projection again and replaces its
token and database login while running. If that fails too, it shuts down fail-closed. See the
[OpenBao native-auth operations notes](../../openbao/README.md#native-kubernetes-authentication)
for role/audience boundaries and reviewer permissions; the application ServiceAccount
must not receive TokenReview privileges.

## Database schema

The base schema lives in `db/sql/02_permesi.sql`. Load it into Postgres with (only if you did not
run `db/sql/00_init.sql`):

```sh
psql "$PERMESI_DSN" -v ON_ERROR_STOP=1 -f db/sql/02_permesi.sql
```

To upgrade an existing database, use [`upgrade_permesi.sql`](../../SETUP.md#upgrading-the-database).

The schema enables `citext`, so the role running it must have `CREATE EXTENSION` privileges on
the database.

`db/sql/` is the single source of truth for dev, containers, and bare-metal production schemas.

OpenBao-managed DB credentials also require bootstrap roles and grants. The canonical SQL for those
roles lives in `db/sql/00_init.sql`; it also applies the Permesi schema. In production, run it
unchanged, supplying distinct `PERMESI_DB_OWNER_PASSWORD` and `GENESIS_DB_OWNER_PASSWORD` and a
protected passfile as described in [SETUP](../../SETUP.md#3-database-configuration-postgres-19).
The script loads no test seed. Applying the schema directly does not provision the bootstrap roles
or grants.

`db/sql/verify_permesi.sql` is a transactional smoke test that rolls back all changes. Run it
after loading the schema to verify constraints and defaults:

```sh
psql "$PERMESI_DSN" -v ON_ERROR_STOP=1 -f db/sql/verify_permesi.sql
```

## OPAQUE auth + email verification

`permesi` uses OPAQUE for signup/login. Passwords never leave the client; the database stores only
the OPAQUE registration record (`opaque_registration_record`).

### API router (OpenAPI-aware)

`permesi::api::router()` returns an `OpenApiRouter<AppState>` with all documented routes registered
via `#[utoipa::path]`. Use it to build a server or to split out the OpenAPI spec in tests.

```rust
let (router, openapi) = permesi::api::router().split_for_parts();
let app = router.with_state(state); // state: permesi::api::AppState
```

Every error response (4xx/5xx) uses one JSON body, `{"error": {"code": "...", "message": "..."}}`,
with `content-type: application/json`, except for the pages that `/authorize` shows to a person. `code` is stable and machine-readable (`invalid_request`,
`unauthenticated`, `forbidden`, `not_found`, `method_not_allowed`, `conflict`, `payload_too_large`,
`unsupported_media_type`, `rate_limited`, `dependency_unavailable`, `internal_error`); clients should
branch on it rather than on `message`, which is human-readable text capped at 256 characters. Handler
errors, malformed request bodies, unknown routes, and unsupported methods all use this shape, and the
OpenAPI document declares it as `ErrorEnvelope` on those responses. The auth endpoints keep their
deliberately generic messages (no account enumeration), and their codes depend only on the status.

Handlers receive shared dependencies through axum `State` extractors (`State<PgPool>`,
`State<Arc<AuthState>>`, ...) derived from `AppState` with `FromRef`, so routing a handler whose
dependency the state does not provide fails to compile instead of returning a runtime 500 from a
missing `Extension` layer. Per-request values such as the request ID stay request extensions.

Every response carries an `x-request-id` header holding a ULID issued by the server for that request. The same ID is recorded on the request's `http.request` trace span, so a failing response can be matched to its log lines. A client-supplied `x-request-id` is never adopted as the correlation ID; it is only logged as `client_request_id`, and only when it is at most 128 visible ASCII characters.

Endpoints:

- `GET /live`
- `GET /ready`
- `GET /health`
- `POST /v1/auth/opaque/signup/start`
- `POST /v1/auth/opaque/signup/finish`
- `POST /v1/auth/opaque/login/start`
- `POST /v1/auth/opaque/login/finish`
- `POST /v1/auth/opaque/reauth/start`
- `POST /v1/auth/opaque/reauth/finish`
- `POST /v1/auth/opaque/password/start`
- `POST /v1/auth/opaque/password/finish`
- `POST /v1/auth/opaque/password-reset/request`
- `POST /v1/auth/opaque/password-reset/start`
- `POST /v1/auth/opaque/password-reset/finish`
- `POST /v1/auth/passkey/login/start`
- `POST /v1/auth/passkey/login/finish`
- `GET /v1/auth/providers`
- `POST /v1/auth/provider/{provider}/login`
- `GET /v1/auth/provider/{provider}/callback`
- `POST /v1/auth/verify-email`
- `POST /v1/auth/resend-verification`
- `GET /v1/me`
- `PATCH /v1/me`
- `DELETE /v1/me` ([deleting an account](../../docs/account-deletion.md))
- `GET /v1/me/sessions`
- `DELETE /v1/me/sessions/{sid}`
- `POST /v1/me/webauthn/register/options`
- `POST /v1/me/webauthn/register/finish`
- `GET /v1/me/webauthn/credentials`
- `DELETE /v1/me/webauthn/credentials/{credential_id}`
- `GET`/`POST /v1/applications`
- `GET`/`PATCH`/`DELETE /v1/applications/{app_id}`
- `GET`/`POST /v1/applications/{app_id}/users`, `PUT`/`DELETE …/users/{user_id}`
- `…/clients` and `…/scopes` below an application, see [OAuth foundation](../../docs/oauth-foundation.md#management-api)

For API testing workflows, this service keeps request collections in `services/permesi/openapi/` and Schemathesis contract-test configuration in `services/permesi/openapi/schemathesis/`. The workspace recipe `just schemathesis-permesi` runs OpenAPI-driven checks against `docs/openapi/permesi.json` and supports optional authenticated headers via environment variables.

Zero tokens (`X-Permesi-Zero-Token`, minted by `genesis`) are required on abuse-sensitive auth
entrypoints such as OPAQUE start/finish, passkey login start/finish, and email
verify/resend and mailbox reset flows. Tokens are validated locally against the current core OpenBao snapshot. Session-bound routes (for example `/v1/auth/session`, `/v1/auth/logout`, `/v1/auth/admin/*`,
`/v1/me/*`, and `/v1/applications/*`) use the session cookie instead. Authenticated password changes require a recent
re-auth (default 10 minutes) and revoke all sessions once the new registration record is stored.

### Session and Admin Step-up Flow

Browser clients authenticate with the `permesi_session` cookie. Admin bootstrap/elevation calls
(`POST /v1/auth/admin/bootstrap` and `POST /v1/auth/admin/elevate`) require this cookie-backed
session and accept the OpenBao token in the JSON request body. On successful elevation, `permesi`
records a short-lived elevation for that exact session in PostgreSQL and returns its expiry. The
dashboard settings require this elevation. An enabled operator's full session can read
`GET /v1/auth/admin/infra` on any replica even after elevation ends. Its traffic history
is kept in memory for up to one hour per replica. The console can also run an offline login
admission diagnostic and bounded dependency checks with `POST /v1/auth/admin/flow-check`. See
[operator designation](../../docs/operator-designation.md#admin-elevation).

### Passkeys (WebAuthn)

Passkeys are stored in the `passkeys` table and serialized using the `webauthn-rs` `Passkey`
type to preserve counters and backup state. Passkey login issues the same session kinds as
password login (full, MFA bootstrap, or MFA challenge) based on the stored MFA state.
By default, both passkeys and MFA security keys accept the primary frontend origin plus any
configured CORS origins whose host matches the configured WebAuthn RP ID or one of its
subdomains. This keeps alternate trusted frontends such as `https://k8s.permesi.dev` working
without widening the RP trust boundary to unrelated origins.

Set `PERMESI_PASSKEYS_PREVIEW_MODE=true` to disable persistence and login while still allowing
registration verification (useful for staged rollouts).

### Applications and authorization

Self-service user operations must use `/v1/me/*` and resolve the user from the session cookie.
Session authentication is cookie-based for browser flows, including the operator step-up.
`Authorization: Bearer` is used for OAuth access tokens (`/userinfo`), never for a user session
or an operator elevation.

Applications belong to the instance and are managed by enabled platform operators; everybody else gets
`403` for every address below `/v1/applications`. Who may sign in to one is its access rule, `everyone` or
`assigned`, with one exception per person. See [Applications](../../docs/applications.md) for the API, the rules
and what pausing and deleting do.

Changes use `PERMESI_APPLICATION_LOCK_TIMEOUT_MS` (default 1000 ms, 1–10000)
and `PERMESI_APPLICATION_CHANGE_TIMEOUT_MS` (default 5000 ms, 1–30000); the lock budget
cannot exceed the handler budget. PostgreSQL limits are transaction-local and preserve
stricter existing database limits. Exhaustion returns generic 503; reconcile ambiguous
outcomes before deliberate retry. See [mutation deadlines](../../docs/mutation-deadlines.md)
for coverage, cancellation and sustained-load limits.

```mermaid
erDiagram
  applications ||--o{ application_users : "allows or blocks"
  users ||--o{ application_users : "is allowed or blocked"
  applications ||--o{ oauth_clients : owns
  applications ||--o{ oauth_scopes : defines
  oauth_clients ||--o{ oauth_grants : "receives consent"
  users ||--o{ oauth_grants : gives
```

### How to create an application

1) Sign in as an enabled [platform operator](../../docs/operator-designation.md); the sign-in must not be older
   than ten minutes.
2) Create the application with its first client. `access` has no default:

   `POST /v1/applications` with
   `{ "name": "Shop", "access": "everyone", "client": { "client_type": "public", "redirect_uris": ["https://shop.example/callback"], "scopes": ["openid"] } }`

3) Configure your OpenID Connect library with the issuer and the `client_id` of the answer.

Always use opaque user IDs in paths. Avoid putting emails in URLs because they leak PII into logs
and proxies, complicate normalization (case/encoding), and make enumeration easier. If a flow
needs an email, keep it in the request body and apply the same rate limiting and audit controls.

### Email outbox (transactional)

When signup finish creates or replaces a pending registration, it writes the pending account, its
one-time verifier and one sealed `email_outbox` row in the same DB transaction; mere policy admission
is not sufficient and may be a no-op. A qualifying resend or reset request for an eligible existing
account outside its cooldown inserts the new verifier and sealed job together in one transaction,
and never creates a user. Each replica runs a worker that claims due rows with
`FOR UPDATE SKIP LOCKED` under a lease, submits over verified TLS and records the result against
its own live lease. Failures are retried with exponential backoff + jitter (defaults: base 5s,
max 5m) until the link expires, with no attempt limit. A configured but unreachable relay never
affects readiness; it only delays mail.

Mail settings are required and there is no delivery mode. For local development, `just mailpit`
starts a private capture-only sink and `just signup-verify-url <recipient>` opens the newest
verification message in it. The settings, keys, retry rules, retention and aliases for the mail
links are documented once in [registration security](../../docs/registration-security.md#email-delivery),
and the optional private metrics listener in
[authentication operations](../../docs/authentication-operations.md#email-delivery-metrics).

### Token cleanup (pg_cron or system cron)

Expired sessions and verification tokens can be purged by calling `cleanup_expired_tokens()` in
the permesi database. Use `db/sql/maintenance.sql` as a manual helper, or schedule the call via
pg_cron as described in `SETUP.md`.

`db/sql/maintenance.sql` is a manual helper that invokes the cleanup once. Scheduling is
centralized in `db/sql/cron_jobs.sql` (run against `postgres`).

See `SETUP.md` for the canonical `pg_cron` setup steps.

```sql
SELECT cleanup_expired_tokens();
```

### OPAQUE seed (OpenBao KV v2)

OPAQUE server setup is derived from a 32-byte seed stored in OpenBao KV v2:

- Mount: `--openbao-kv-mount` / `PERMESI_OPENBAO_KV_MOUNT` (default: `secret/permesi`)
- Path: `--openbao-kv-path` / `PERMESI_OPENBAO_KV_PATH` (default: `config`)
- Fields:
  - `opaque_server_seed` (base64-encoded 32 bytes)
  - `mfa_recovery_pepper` (base64-encoded string)

To initialize these in OpenBao:

- Generate 32 random bytes and store the base64 value as `opaque_server_seed`.
- Generate a random string and store it as `mfa_recovery_pepper`.
- Example:
  ```bash
  OPAQUE_SEED=$(openssl rand -base64 32)
  MFA_PEPPER=$(openssl rand -base64 32)
  bao kv put secret/permesi/config opaque_server_seed="$OPAQUE_SEED" mfa_recovery_pepper="$MFA_PEPPER"
  ```

Rotation:
- Rotation is not routine: changing the seed invalidates all existing OPAQUE registration records.
- Only rotate if the seed is compromised or you plan a forced re-registration/reset for all users.
- There is no dual-seed support today; rotation requires a coordinated maintenance window.

Maintenance:
- Treat the seed as a long-lived secret; restrict read access to the `permesi` runtime.
- Back it up in your secret manager; losing it makes all existing registrations unusable.

### Auth config flags

- `--frontend-base-url` / `PERMESI_FRONTEND_BASE_URL` (required; exact HTTPS origin with an optional mail-link prefix; only mail links use the prefix)
- `--email-token-ttl-seconds` / `PERMESI_EMAIL_TOKEN_TTL_SECONDS`
- `--email-resend-cooldown-seconds` / `PERMESI_EMAIL_RESEND_COOLDOWN_SECONDS`
- `--opaque-server-id` / `PERMESI_OPAQUE_SERVER_ID` (required; by convention the host of the issuer. The web app's `config.js` must name the same value. It is bound into every password registration, so changing it on a live deployment invalidates existing passwords)
- `--admission-issuer` / `PERMESI_ADMISSION_ISS` (required; the address of this instance's Genesis, exactly as its `GENESIS_ADMISSION_ISS`)
- `--opaque-login-ttl-seconds` / `PERMESI_OPAQUE_LOGIN_TTL_SECONDS`

### Human check flags

Off unless you set your own Cloudflare Turnstile site key and store its secret key in OpenBao; see
[human check](../../docs/human-check.md).

- `--turnstile-site-key` / `PERMESI_TURNSTILE_SITE_KEY`
- `--turnstile-automatic-after` / `PERMESI_TURNSTILE_AUTOMATIC_AFTER` (default `6`)
- `--turnstile-timeout-seconds` / `PERMESI_TURNSTILE_TIMEOUT_SECONDS` (default `5`)

### Sign-in provider flags

Operators enter the provider itself, such as Google, in the console; see
[sign-in providers](../../docs/sign-in-providers.md).

- `--provider-timeout-seconds` / `PERMESI_PROVIDER_TIMEOUT_SECONDS` (default `5`)
- `--provider-login-ttl-seconds` / `PERMESI_PROVIDER_LOGIN_TTL_SECONDS` (default `600`)
- `--provider-private-addresses` / `PERMESI_PROVIDER_PRIVATE_ADDRESSES` (default off): every private address, port and IP address, also on this machine
- `--provider-private-host` / `PERMESI_PROVIDER_PRIVATE_HOSTS`: exact hosts in a private network that operators may enter, such as `login.corp.example:8443`. Repeat the flag, or separate several with commas. Not together with the one above
- `--provider-ca-file` / `PERMESI_PROVIDER_CA_FILE`: PEM file with certificate authorities for the servers that operators enter

### MFA config flags

- `--mfa-required` / `PERMESI_MFA_REQUIRED` (`true` or `false`, default `false`; `true` requires MFA bootstrap for new sessions, and any other value fails startup)

### Email outbox worker flags

- `--email-outbox-poll-seconds` / `PERMESI_EMAIL_OUTBOX_POLL_SECONDS` (default `5`)
- `--email-outbox-batch-size` / `PERMESI_EMAIL_OUTBOX_BATCH_SIZE` (default `10`)
- `--email-outbox-backoff-base-seconds` / `PERMESI_EMAIL_OUTBOX_BACKOFF_BASE_SECONDS` (default `5`)
- `--email-outbox-backoff-max-seconds` / `PERMESI_EMAIL_OUTBOX_BACKOFF_MAX_SECONDS` (default `300`)

The SMTP, lease and capacity settings are in
[registration security](../../docs/registration-security.md#email-delivery); retries have no attempt limit.

### Request limits

`--public-requests-per-second`, `--public-burst` and `--public-max-in-flight`
set the per-replica public budget. The corresponding `--protocol-*` flags set the
protocol budget. By default each budget admits 128 requests per second with a
burst of 128 and up to eight concurrent requests.

When all concurrent requests of a budget are taken, the next ones wait a moment instead
of being refused:

- `--request-wait-milliseconds` / `PERMESI_REQUEST_WAIT_MILLISECONDS` (default `200`, range 0-500): the longest wait; `0` refuses at once
- `--request-wait-places` / `PERMESI_REQUEST_WAIT_PLACES` (default `32`, range 4-256): how many requests may wait at the same time, for each budget

One IPv4 address or IPv6 `/48` gets at most a quarter of the waiting places. Requests
without a known address share all places. A request that does not get its turn in time is
answered with `429` and has used up nothing. A request that is already above the rate or burst is
refused at once, and one that waited is refused when others used up the rate meanwhile. Avatar
images and uploads don't wait. A waiting request keeps its body in memory, at most 256 KiB each and
32 MiB for all four budgets with the default number of places.

The operator console can change each rate to 64–1024 requests per
second. The burst scales with the deployment's burst-to-rate ratio. Fractional
requests round down, with a minimum burst of one. Existing credit and in-flight
permits carry over. Resetting a rate restores the deployment value, including a
value outside the console range. Each replica reads the latest stored override
before serving and refreshes it every three seconds. Read errors and invalid
stored rates leave the last known policy in effect on a running replica.

If a reduced budget refuses a sign-in request, the sign-in routes can use a
fallback limited to one in-flight request and up to eight requests per second
with a burst up to eight, before it would have to wait. Smaller configured public rates and bursts also limit
that fallback. The normal network, admission token and account restrictions
still apply. Management uses its deployment-configured budget.

### Database pool flags

- `--db-max-connections` / `PERMESI_DB_MAX_CONNECTIONS` (default `10`, range 1-200)
- `--db-min-connections` / `PERMESI_DB_MIN_CONNECTIONS` (default `2`, must not exceed the maximum)
- `--db-acquire-timeout-ms` / `PERMESI_DB_ACQUIRE_TIMEOUT_MS` (default `3000`, range 100-30000)
- `--db-idle-timeout-seconds` / `PERMESI_DB_IDLE_TIMEOUT_SECONDS` (default `600`, at least 10 and below the lifetime)
- `--db-max-lifetime-seconds` / `PERMESI_DB_MAX_LIFETIME_SECONDS` (default `1800`, range 60-86400)
- `--db-statement-timeout-ms` / `PERMESI_DB_STATEMENT_TIMEOUT_MS` (default `30000`, range 100-600000): session `statement_timeout` of every pooled connection
- `--db-lock-timeout-ms` / `PERMESI_DB_LOCK_TIMEOUT_MS` (default `5000`, range 100-60000, at most the statement timeout): session `lock_timeout` of every pooled connection
- `--db-allow-unverified-tls` / `PERMESI_DB_ALLOW_UNVERIFIED_TLS` (off by default): accept a DSN to a host that is not local without `sslmode=verify-full` or `verify-ca`

The service refuses to start with connections that can be read or impersonated on the network. A plain `http://` OpenBao address is accepted only when it stays on the machine: a loopback address (`127.0.0.0/8`, `::1`), or `localhost` or a name under it that resolves to loopback addresses only. For any other host use `https://`, or opt in with `--openbao-allow-insecure-http` / `PERMESI_OPENBAO_ALLOW_INSECURE_HTTP`. On that local plain path the client ignores `HTTP_PROXY` and the other proxy variables and connects only to the loopback addresses it found, so a proxy setting or a later change in name resolution cannot carry a token off the machine. An `https://` address still honours the proxy variables. An Agent socket is not affected.

A DSN whose connection is not local needs `sslmode=verify-full` or `verify-ca`, usually with `sslrootcert`, because the driver's default `prefer` falls back to clear text and never checks the certificate; `--db-allow-unverified-tls` opts out. Local means a Unix socket or a loopback address. What counts is the address the driver dials: `hostaddr` in the DSN, or `PGHOSTADDR`, replaces the host for that purpose, so `localhost` with a remote `hostaddr` is not local. A `localhost` name allowed without TLS for being local is pinned to the loopback address it resolved to at startup, so the driver does not resolve it again for later connections. A connection that fails is reported with its kind or SQLSTATE only. Both opt-outs exist for development clusters and are not meant for production; a service that relies on one says so at error level on every start.

The DSN is checked before the driver sees it. Its query may hold only the parameters the driver acts on: `sslmode`, `sslrootcert`, `sslcert`, `sslkey`, `host`, `hostaddr`, `port`, `dbname`, `application_name`, `options` and `statement-cache-capacity`. Any other parameter, including libpq's `connect_timeout`, is refused: the driver would ignore it and log its value. `user` and `password` in the query are refused as well, and a user or password before the `@` is replaced, because the service always connects with the credentials OpenBao issued. A refused DSN is never repeated in the error.

The session timeouts are set on each connection when it is opened, which holds for a direct connection and for a pooler in session mode. Behind PgBouncer in transaction mode a session setting does not stay with the service's transactions; set `statement_timeout` and `lock_timeout` on the database there instead (`ALTER DATABASE ... SET`). A setting on the shared runtime role does not reach the per-lease logins OpenBao creates, which only inherit its privileges.

The pool is shared by request handlers and background work. A request that cannot get a connection within the acquire timeout fails promptly instead of queueing for sqlx's 30 second default. Connections are labelled with `application_name` (`permesi`) in `pg_stat_activity`, and the pool is closed after the server drains. When the service replaces its database login, about once a day, it closes the connections of the old login as they become idle, whatever their lifetime.

## Admission Token Verification

- `permesi` verifies Admission Tokens locally using approved public keys cached from core OpenBao.
- There is no online revocation check today. Only the steps that send a mail look up the ID of the token (`jti`), so each token pays for one mail; see [registration security](../../docs/registration-security.md).

## Missing / Planned

- Optional revocation mode (DB lookup or cached revocation list) for stricter enforcement.

## Admin Rate Limiting

Endpoints under `/v1/auth/admin/*` (bootstrap and elevation) are strictly rate-limited to prevent brute-force attacks on OpenBao tokens.

- **Attempt Limit**: 3 attempts per user and 10 attempts per IP within a rolling 10-minute window.
- **Failure Cooldown**: 3 consecutive failed attempts (invalid OpenBao tokens) trigger a **15-minute cooldown** for the user.
- **Response**: `429 Too Many Requests` is returned when limits are exceeded. The `/v1/auth/admin/status` endpoint includes a `cooldown_seconds` field to help the UI surface the remaining time.

## OAuth 2.0 & OIDC

Applications own OAuth clients and a delegated `<resource>:<action>` scope registry,
managed by platform operators. OAuth scopes are completely separate from internal
`Principal.scopes`.

`PERMESI_OIDC_ISSUER` (required) is the public HTTPS origin of Permesi. There it
exposes `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`,
`/.well-known/jwks.json` (alias `/jwks.json`), `/authorize`
(Authorization Code + mandatory S256 PKCE), `/token` (OpenBao-signed RS256 access
and ID tokens, plus rotating refresh-token families after explicit offline consent),
`/revoke`, `/introspect`, and `/userinfo`. Production uses `https://auth.permesi.com` as both the
issuer and the Permesi host that serves the console API, so discovery lives at
`https://auth.permesi.com/.well-known/openid-configuration`. See:

- [OAuth/OIDC foundation](../../docs/oauth-foundation.md)
- [Authorization-code token exchange](../../docs/oauth-token-exchange.md)
- [Refresh-token families](../../docs/oauth-refresh-tokens.md)
