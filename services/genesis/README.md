# genesis

[![Test & Build](https://github.com/permesi/permesi/actions/workflows/build.yml/badge.svg)](https://github.com/permesi/permesi/actions/workflows/build.yml)
[![codecov](https://codecov.io/gh/permesi/permesi/graph/badge.svg?token=ODC4S2YHPF)](https://codecov.io/gh/permesi/permesi)

Token Zero generator (edge admission token mint).

<img src="genesis.svg" height="400">

## Overview

`genesis` is an HTTP service that:

- Issues short-lived **Admission Tokens** (PASETO v4.public signed via OpenBao Transit)
- Publishes its public keys as a **PASERK keyset** at `GET /paserk.json` for public inspection
- Persists minted token IDs (`jti`) and request metadata in Postgres for short-term validation/auditing
- Uses OpenBao (AppRole, Agent, or opt-in native Kubernetes auth) to obtain DB credentials and keeps OpenBao leases renewed at runtime
- Acts as the **Zero Token** mint for user-facing auth flows; `permesi` validates these tokens offline via the PASERK keyset

## OpenBao requirement

OpenBao is required in production for authentication, dynamic DB creds, and transit encryption. Running without OpenBao is not supported.
See the canonical checklist in `../../README.md#openbao-dependency` and the OpenBao ops notes in `../../openbao/README.md`.
TL;DR:
- Run OpenBao in HA with tested failover.
- Use auto-unseal or keep a documented unseal runbook.
- Alert on health, sealed state, and token/lease renew failures.

`genesis` renews its OpenBao token and database login about once an hour and replaces them about once a day, without a restart; see [how long credentials last](../../openbao/README.md#how-long-credentials-last). OpenBao outages are retried with backoff. Only when nothing worked until one minute before the credentials end, `genesis` shuts down with an error while they still work, so your supervisor can restart it. `genesis` also fails closed when `/ready` (and the detailed `/health`) sees Postgres authentication-style failures (for example expired/revoked dynamic users), so those credential failures trigger a restart and fresh credential fetch.

On `SIGTERM` or `SIGINT` (Kubernetes pod termination, `systemctl stop`, Ctrl-C), `genesis` stops accepting connections and lets in-flight requests finish for up to 20 seconds (`--shutdown-drain-seconds` / `GENESIS_SHUTDOWN_DRAIN_SECONDS`, range 1-50: the drain and the shutdown after it have to end within the 60 seconds of validity kept before a lease runs out), then flushes telemetry, removes its Unix socket when serving on one, and exits with status 0. The fail-closed shutdowns above use the same drain but exit with an error so the supervisor restarts the process. A second `SIGTERM` or `SIGINT` during the drain ends it immediately. When the drain ends, by its limit or by that second signal, a request still in a handler is abandoned: its handler is dropped, an open transaction rolls back, and the caller gets `503`. What follows the drain is bounded as well: 4 seconds for background workers, 4 for the database pool and, when traces are exported, about 5 for the telemetry flush. A stop therefore takes about 28 seconds at most with the default drain, or about 33 with trace export, plus whatever blocking work a dropped handler had already started, so give the supervisor a grace period of the drain plus 15 seconds or more (35 with the default drain; the Helm charts set 60, enough for drains up to 45). The second signal shortens only the drain; the steps after it always run.

Two more deadlines apply to every request. `--request-timeout-seconds` / `GENESIS_REQUEST_TIMEOUT_SECONDS` (default `60`, range 1-600) is the longest any request may take to be answered; a slower one gets `503` and its handler is dropped. `--header-read-timeout-seconds` / `GENESIS_HEADER_READ_TIMEOUT_SECONDS` (default `10`, range 1-60, at most the request timeout) is how long a connection on the TCP/TLS listener may take to deliver a request's headers before it is closed; on the Unix socket the same-host reverse proxy enforces its own client timeouts. The timed-out answer carries `Cache-Control: no-store`. On an idle HTTP/1 keep-alive connection the header timer closes the connection, so clients reconnect after that long without a request. Requests after the first on an HTTP/2 connection have no header deadline in the service; put that bound in the proxy or load balancer if untrusted HTTP/2 clients reach the TLS listener directly.

In the workspace “Split-Trust” flow:

1. Client requests admission from `genesis`
2. `genesis` returns a signed Admission Token (short-lived PASETO)
3. Client presents that token to `permesi`
4. `permesi` verifies it offline (`sig` + `exp` + `aud` + `iss`) using the PASERK keyset
5. For auth POSTs (OPAQUE signup/login, verify/resend), `permesi` validates a short-lived zero token offline.

## HTTP API

Implemented routes (see `services/genesis/src/api/mod.rs` and `services/genesis/src/api/openapi.rs`):

| Method | Path | Notes |
|---|---|---|
| `GET` | `/token?client_id=<uuid>&purpose=<step>` | Mints an Admission Token and stores `jti` + metadata in Postgres. The required `purpose` (`signup`, `login`, `reset`, `account` or `limit`) is signed into the token, and Permesi accepts it only for those steps; a missing or other value gets `400` |
| `GET` | `/paserk.json` | PASERK keyset derived from the configured signing key |
| `GET` | `/live` | Liveness probe (process-only) |
| `GET` | `/ready` | Readiness probe: whether this replica reaches a Postgres that takes changes, and can sign |
| `GET` | `/health` | Returns version, build commit and coarse status from cached SQL and signing observations |
| `OPTIONS` | `/health` | Health preflight |

`/token` and `/paserk.json` each have their own budget (`--public-requests-per-second`, `--public-burst`, `--public-max-in-flight`), so minting can't block key delivery. One client, meaning one IPv4 address or one IPv6 `/64`, may use at most an eighth of the rate, with a burst of a quarter of `--public-burst`; more gets `429` before it touches the shared budget, so a single flooding client can't exhaust it. An IPv6 `/48` as a whole gets at most half. Each process counts on its own. Behind a proxy that isn't configured as trusted, all callers share the proxy's address and therefore that eighth. When all `--public-max-in-flight` places of a route are taken, the next requests wait up to `--request-wait-milliseconds` / `GENESIS_REQUEST_WAIT_MILLISECONDS` (default `200`, range 0-500, `0` refuses at once). At most `--request-wait-places` / `GENESIS_REQUEST_WAIT_PLACES` (default `32`, range 4-256) wait on each route, a quarter of them from one IPv4 address or IPv6 `/48`; the rest and those that waited in vain get `429`. A request that is already above the rate is refused at once. When the cached keys expire, one request refreshes them from OpenBao; if that fails, the previous keys are served for 5 seconds before the next try.

Each replica checks Postgres every five seconds. The signature of a real token also shows that OpenBao
signs, for one minute; without one, the replica asks for a signature of a fixed message, which is no
token. An idle replica therefore asks about 1,440 times a day, and a busy one never. After a failed
signature it asks every five seconds until it works again, so `/ready` recovers within 10 seconds.
`/ready` turns to `503` within about 15 seconds after Postgres stops answering or takes no more changes, or after a token could not
be signed and the next check can't sign either. Without traffic it can take about 75 seconds to notice
that OpenBao no longer signs; a token requested before that fails at once.

Every response carries an `x-request-id` header holding a ULID issued by the server for that request. The same ID is recorded on the request's `http.request` trace span, so a failing response can be matched to its log lines. A client-supplied `x-request-id` is never adopted as the correlation ID; it is only logged as `client_request_id`, and only when it is at most 128 visible ASCII characters.

Every error response (4xx/5xx) uses one JSON body, `{"error": {"code": "...", "message": "..."}}`,
with `content-type: application/json`. `code` is stable and machine-readable (`invalid_request`,
`unauthenticated`, `forbidden`, `not_found`, `method_not_allowed`, `conflict`, `payload_too_large`,
`unsupported_media_type`, `rate_limited`, `dependency_unavailable`, `internal_error`); clients should
branch on it rather than on `message`, which is human-readable text capped at 256 characters. Handler
errors, malformed request bodies, unknown routes, and unsupported methods all use this shape, and the
OpenAPI document declares it as `ErrorEnvelope` on every error response.

Note: there is no public token introspection endpoint. `jti` + metadata are persisted for audit
and potential future revocation tooling.
The `/token` response includes `Cache-Control: no-store` to discourage intermediaries from caching
admission tokens.

## Configuration

The standalone binary defaults to port `8080`. The `just start` stack uses
`8000` behind its HTTPS proxy. Use the [local endpoints](../../README.md#quick-start-full-local-stack)
for browser and health checks.

### Service / CLI

CLI args (also available via env vars):

- `GENESIS_PORT` (default: `8080`)
- `GENESIS_LISTEN_ADDR` (optional) listen only on this IP address, see [Listen address](../../SETUP.md#listen-address)
- `GENESIS_DSN` (required) base DSN; username/password are overwritten with OpenBao DB creds (e.g. `postgres://localhost:5432/genesis`)
- `GENESIS_OPENBAO_URL` (required) OpenBao base URL (`https://openbao.tld:8200`) or unix socket path (`/run/openbao/proxy.sock` or `unix:///run/openbao/proxy.sock`)
- `GENESIS_OPENBAO_NAMESPACE` (optional) OpenBao namespace of a [second instance](../../docs/second-instance.md); only with an Agent socket
- `GENESIS_TLS_PEM_BUNDLE` (required) Path to TLS bundle (Key + Cert + CA) (PEM); an empty one is refused at start
- `GENESIS_OPENBAO_ROLE_ID` (required for AppRole TCP mode only)
- `GENESIS_OPENBAO_SECRET_ID` (required for AppRole unless `GENESIS_OPENBAO_WRAPPED_TOKEN` is set)
- `GENESIS_OPENBAO_WRAPPED_TOKEN` (optional; alternative to secret-id for AppRole)
- `GENESIS_LOG_LEVEL` (optional) numeric or string log level (e.g. `info`) / `-v` flags
  At `warn` or higher it also reports refused client IDs, such as a console built for another environment: the ID and the client address, at most 10 per minute
- `GENESIS_LOG_FORMAT` (optional; default `pretty`) `json` writes one object per line for log collectors, see [log format](../../SETUP.md#log-format)

PostgreSQL pool (also CLI flags):

- `--db-max-connections` / `GENESIS_DB_MAX_CONNECTIONS` (default `10`, range 1-200)
- `--db-min-connections` / `GENESIS_DB_MIN_CONNECTIONS` (default `2`, must not exceed the maximum)
- `--db-acquire-timeout-ms` / `GENESIS_DB_ACQUIRE_TIMEOUT_MS` (default `3000`, range 100-30000)
- `--db-idle-timeout-seconds` / `GENESIS_DB_IDLE_TIMEOUT_SECONDS` (default `600`, at least 10 and below the lifetime)
- `--db-max-lifetime-seconds` / `GENESIS_DB_MAX_LIFETIME_SECONDS` (default `1800`, range 60-86400)
- `--db-statement-timeout-ms` / `GENESIS_DB_STATEMENT_TIMEOUT_MS` (default `30000`, range 100-600000): session `statement_timeout` of every pooled connection
- `--db-lock-timeout-ms` / `GENESIS_DB_LOCK_TIMEOUT_MS` (default `5000`, range 100-60000, at most the statement timeout): session `lock_timeout` of every pooled connection
- `--db-allow-unverified-tls` / `GENESIS_DB_ALLOW_UNVERIFIED_TLS` (off by default): accept a DSN to a host that is not local without `sslmode=verify-full` or `verify-ca`

The service refuses to start with connections that can be read or impersonated on the network. A plain `http://` OpenBao address is accepted only when it stays on the machine: a loopback address (`127.0.0.0/8`, `::1`), or `localhost` or a name under it that resolves to loopback addresses only. For any other host use `https://`, or opt in with `--openbao-allow-insecure-http` / `GENESIS_OPENBAO_ALLOW_INSECURE_HTTP`. On that local plain path the client ignores `HTTP_PROXY` and the other proxy variables and connects only to the loopback addresses it found, so a proxy setting or a later change in name resolution cannot carry a token off the machine. An `https://` address still honours the proxy variables. An Agent socket is not affected.

A DSN whose connection is not local needs `sslmode=verify-full` or `verify-ca`, usually with `sslrootcert`, because the driver's default `prefer` falls back to clear text and never checks the certificate; `--db-allow-unverified-tls` opts out. Local means a Unix socket or a loopback address. What counts is the address the driver dials: `hostaddr` in the DSN, or `PGHOSTADDR`, replaces the host for that purpose, so `localhost` with a remote `hostaddr` is not local. A `localhost` name allowed without TLS for being local is pinned to the loopback address it resolved to at startup, so the driver does not resolve it again for later connections. A connection that fails is reported with its kind or SQLSTATE only. Both opt-outs exist for development clusters and are not meant for production; a service that relies on one says so at error level on every start.

The DSN is checked before the driver sees it. Its query may hold only the parameters the driver acts on: `sslmode`, `sslrootcert`, `sslcert`, `sslkey`, `host`, `hostaddr`, `port`, `dbname`, `application_name`, `options` and `statement-cache-capacity`. Any other parameter, including libpq's `connect_timeout`, is refused: the driver would ignore it and log its value. `user` and `password` in the query are refused as well, and a user or password before the `@` is replaced, because the service always connects with the credentials OpenBao issued. A refused DSN is never repeated in the error.

The session timeouts are set on each connection when it is opened, which holds for a direct connection and for a pooler in session mode. Behind PgBouncer in transaction mode a session setting does not stay with the service's transactions; set `statement_timeout` and `lock_timeout` on the database there instead (`ALTER DATABASE ... SET`). A setting on the shared runtime role does not reach the per-lease logins OpenBao creates, which only inherit its privileges.

The pool is shared by request handlers and background work. A request that cannot get a connection within the acquire timeout fails promptly instead of queueing for sqlx's 30 second default. Connections are labelled with `application_name` (`genesis`) in `pg_stat_activity`, and the pool is closed after the server drains. When the service replaces its database login, about once a day, it closes the connections of the old login as they become idle, whatever their lifetime.

Local dev note: when running the workspace frontend (Trunk on `:8081` behind HAProxy), use `--port 8000` to avoid collisions.

When serving over TCP/TLS without `--socket-path` and `--listen-addr`, `genesis` first binds `[::]:PORT`
with dual-stack enabled so one listener can accept both IPv6 and IPv4 traffic. If the host does
not provide a usable IPv6 stack, it falls back to `0.0.0.0:PORT`.

### Metrics

`--metrics-addr` (`GENESIS_METRICS_ADDR`) serves request counts, response times and database connections
for Prometheus on a separate address. It is off when unset and must never be published. See
[Metrics](../../docs/metrics.md).

### Connectivity Modes

The examples below show only the connection. Every start also needs `GENESIS_ADMISSION_ISS`, the address of Genesis.

**1. TCP Mode (AppRole)**

Use when connecting via HTTP/HTTPS. Requires `role-id` and `secret-id` (or wrapped token).
An address with a login path of its own, such as `https://openbao:8200/v1/auth/genesis/login`, is used as
written; one without gets `/v1/auth/approle/login`.

```sh
cargo run -p genesis --bin genesis -- \
  --port 8000 \
  --dsn "postgres://localhost:5432/genesis" \
  --tls-pem-bundle "certs/genesis/tls.bundle.pem" \
  --openbao-url "https://openbao:8200" \
  --openbao-role-id "$GENESIS_ROLE_ID" \
  --openbao-secret-id "$GENESIS_SECRET_ID"
```

**2. Agent Mode (Unix Socket)**

Use when connecting via an OpenBao Agent `api_proxy` socket. No credentials required.

```sh
cargo run -p genesis --bin genesis -- \
  --port 8000 \
  --dsn "postgres://localhost:5432/genesis" \
  --tls-pem-bundle "/run/genesis/tls.bundle.pem" \
  --openbao-url "/run/openbao/proxy.sock"
```

**3. Native Kubernetes authentication (opt-in)**

`--openbao-auth-method` / `GENESIS_OPENBAO_AUTH_METHOD` defaults to `auto`: sockets use
Agent and TCP uses AppRole. Explicit `approle` or `kubernetes` requires TCP; failed
login never falls back. Agent remains recommended when it also renders PKI.

For native login, set `--openbao-url https://openbao.example:8200 --openbao-auth-method kubernetes
--openbao-kubernetes-role genesis`. The URL must be an OpenBao origin without credentials,
path, query or fragment. Omit all AppRole role-id, secret-id and wrapped-token settings.
`--openbao-kubernetes-auth-mount` / `GENESIS_OPENBAO_KUBERNETES_AUTH_MOUNT` defaults to
`kubernetes` and accepts a relative mount (including nested mounts), without `/v1/auth/`,
traversal, query or empty segments. `--openbao-kubernetes-role` /
`GENESIS_OPENBAO_KUBERNETES_ROLE` is required only in Kubernetes mode.
`--openbao-kubernetes-token-path` / `GENESIS_OPENBAO_KUBERNETES_TOKEN_PATH` defaults to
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


Startup behavior:

- Logs into OpenBao via the selected AppRole or Kubernetes method when using TCP mode
- Fetches DB creds from OpenBao and injects them into the DSN
- Starts the HTTP server
- Spawns background renew loops for the OpenBao token (skipped in Agent mode) and the DB lease (all modes)

### Admission Token Signing

Signing key configuration (required):

- OpenBao Transit key `genesis-signing` (type `ed25519`) under the `transit/genesis` mount by default.
- Private keys never leave OpenBao; `genesis` calls `/v1/transit/genesis/sign/genesis-signing` per token mint (mount configurable).

Claims:

- `--admission-issuer` / `GENESIS_ADMISSION_ISS` (required) — `iss` (“issuer”): the public address of this Genesis. `PERMESI_ADMISSION_ISS` must be the same.
- `--admission-audience` / `GENESIS_ADMISSION_AUD` (default: `permesi`) — `aud` (“audience”): who the token is intended for (usually the service name); `permesi` must match this.
- `iat` / `exp` are RFC3339 timestamps in the PASETO payload.
- `kid` format: PASERK public key ID (`k4.pid...`), embedded in the PASETO footer.
- `GENESIS_TRANSIT_MOUNT` (default: `transit/genesis`) — OpenBao Transit mount used for signing/PASERK.

### Header Capture

`GET /token` stores request metadata (address, country, user agent) with the token for
audit. It never decides a request. The address and country arrive in headers, and a
header is only as trustworthy as its sender, so Genesis reads them only from a peer it
was told to trust:

- `--client-ip-header` / `GENESIS_IP_HEADER` (default: Cloudflare `CF-Connecting-IP`)
- `--client-country-header` / `GENESIS_COUNTRY_HEADER` (default: Cloudflare `CF-IPCountry`)
- `--trusted-proxy` / `GENESIS_TRUSTED_PROXIES` — comma-separated CIDRs of the proxies
  that overwrite those headers. Empty by default. A range that covers every address
  (`0.0.0.0/0`, `::/0`) is refused: it would trust every caller.
- `--trust-unix-proxy` / `GENESIS_TRUST_UNIX_PROXY` — accept the headers from the
  same-host proxy when Genesis listens on a Unix socket (`--socket-path`).

From any other peer the headers are ignored: the record holds the address of the
connection itself and no country. Set the proxy ranges to the edge or ingress that
fronts Genesis, and make that hop overwrite both headers, not append to them or pass
the caller's through. A hop that only sets the address would let a caller choose the
country that is recorded, so it has to delete an inbound country header unless it
sets its own. A request carrying the address header twice is recorded under the
proxy's address, and one carrying the country header twice is recorded without a
country. The development HAProxy in `config/haproxy` deletes both.

## Database & Retention

Schema lives in `db/sql/01_genesis.sql`:

- `clients(id, name, uuid, is_reserved)` maps a stable client UUID to a small integer id; by default
  clients are reserved and must be explicitly marked non-reserved for production use
- `tokens(id uuidv7, client_id, created_at, ip_address, country, user_agent, metadata)` stores minted token IDs plus request metadata; `metadata` is JSONB for dynamic fields

Neither the schema nor the canonical bootstrap seeds the non-reserved `__test_only__` client.

Load the schema with (only if you did not run `db/sql/00_init.sql`):

```sh
psql "$GENESIS_DSN" -v ON_ERROR_STOP=1 -f db/sql/01_genesis.sql
```

An existing database is upgraded with [`upgrade_genesis.sql`](../../SETUP.md#upgrading-the-database). Its
schema has a revision in `schema_revisions`, and Genesis refuses to start on an older one.

OpenBao-managed DB credentials require bootstrap roles and grants. In production, run the
canonical `db/sql/00_init.sql` unchanged, supplying distinct `PERMESI_DB_OWNER_PASSWORD` and
`GENESIS_DB_OWNER_PASSWORD` and a protected passfile as described in
[SETUP](../../SETUP.md#3-database-configuration-postgres-19). It applies the Genesis schema
without loading a seed. Applying the schema directly does not provision the bootstrap roles
or grants.

For a disposable local development or test database only, explicitly apply the seed file after
the schema:

```sh
psql "$GENESIS_DSN" -v ON_ERROR_STOP=1 -f db/sql/seed_test_client.sql
```

`db/sql/01_genesis.sql` includes `db/sql/partitioning.sql`, which defines the partition maintenance
function. Scheduling is centralized in `db/sql/cron_jobs.sql` (run against `postgres`).

`TOKEN_EXPIRATION` is currently 120 seconds.

Production bootstrap:

- Run the [canonical bootstrap](../../SETUP.md#3-database-configuration-postgres-19) on the fresh
  installation; do not apply the test seed.
- Register pg_cron jobs via `db/sql/cron_jobs.sql` (see `SETUP.md`).

`db/sql/` is the single source of truth for dev, containers, and bare-metal production schemas.

### Why UUIDv7?

UUIDv7 is time-ordered like ULID but native since PostgreSQL 18 (`uuidv7()`), so we avoid a custom extension.

Tokens include a `created_at` column and are range-partitioned by time. For long-term retention,
drop whole partitions instead of deleting rows to avoid bloat.

`db/sql/partitioning.sql` provides a maintenance function that:

- Creates daily partitions ahead of time
- Drops partitions older than the retention window

Once that job is running in production, remove the `tokens_default` partition so all rows land in
date partitions and retention is enforced by dropping old partitions.

You can also run maintenance manually with the maintenance owner's DSN (for system cron
or ad-hoc runs). Runtime service credentials and PUBLIC cannot execute this function:

```sh
psql "$GENESIS_DSN" -v ON_ERROR_STOP=1 -c "SELECT genesis_tokens_rollover(7, 2);"
```

`7` is the retention window in days (drop partitions older than 7 days), and `2` is how many
future daily partitions to pre-create.

This function is safe to call from system cron: it is idempotent and guarded by an advisory lock.

Why this approach:

- Dropping whole partitions avoids table/index bloat that comes from large `DELETE` operations.
- A small retention window keeps the token store lightweight while still supporting audit/forensics.
- `tokens_default` catches receipts for days whose partition does not exist yet. The rollover moves
  them into dated partitions and deletes what is past retention, so it works with or without the
  default partition; remove it once rollover is in place if you prefer missing partitions to fail fast.

pg_cron setup (one-time):

- See `SETUP.md` for the canonical `pg_cron` setup steps.
- Register cron jobs via `db/sql/cron_jobs.sql` (run against `postgres`).
- Verify the job exists (in `postgres`): `SELECT * FROM cron.job WHERE jobname = 'genesis_tokens_rollover';`

Production checklist:

- Run the [canonical bootstrap](../../SETUP.md#3-database-configuration-postgres-19) unchanged to
  provision both databases, roles, and schemas, including the partition maintenance functions.
- Verify partitions exist: `\dt tokens_*` (psql) or query `pg_inherits`.
- Drop the default partition once rollover is active:
  `DROP TABLE IF EXISTS tokens_default;`

Quick audit query (shows partition names):

```sql
SELECT c.relname AS partition
FROM pg_class c
JOIN pg_inherits i ON c.oid = i.inhrelid
JOIN pg_class p ON p.oid = i.inhparent
WHERE p.relname = 'tokens'
ORDER BY 1;
```

Newcomer notes:

- `tokens_default` is only a bootstrap safety net; remove it once rollover is creating partitions.
  If left in place, rows can accumulate there and will not be pruned by retention.
- Retention is enforced by dropping partitions, not by per-row deletes.
- `genesis_tokens_rollover(7, 2)` means "keep 7 days, precreate 2 days ahead"; adjust for your workload.
- If `pg_cron` is not enabled, run the rollover function from system cron or manually.

Check the status of the cron job with the following SQL command:

```sql
SELECT * FROM cron.job_run_details order by start_time DESC limit 5;
```

## API Docs & Contract Testing

For API testing workflows, this service keeps Bruno request collections in `services/genesis/api_docs/` and Schemathesis contract-test configuration in `services/genesis/openapi/schemathesis/`. The workspace recipe `just schemathesis-genesis` runs OpenAPI-driven checks against `docs/openapi/genesis.json`.

## Roadmap

The repository-level docs describe `genesis` as “the edge / bouncer”. The following pieces are
either not implemented yet in this service or need hardening:
Current production posture expects abuse filtering at the network edge (for example, Cloudflare WAF),
with service-native controls tracked below.

- Add per-`client_id` limits alongside the current per-process and per-network request ceilings
- Add PoW (proof-of-work) challenge flow for abuse prevention
- Improve issuance semantics (explicit allow/deny for unknown `client_id`, avoid silent fallbacks)
- Optional internal-only token introspection/revocation tooling (auth + rate limits)
- Split header configuration (separate env vars for IP header vs country header selection)
- Avoid logging raw request headers in traces; log only safe selected fields
- Add structured audit logging around issuance/validation and optionally export metrics
