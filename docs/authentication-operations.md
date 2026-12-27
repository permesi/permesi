# Authentication admission and operations

OPAQUE login, password reauthentication, passkey login/enrollment and hardware-key
enrollment/authentication use shared PostgreSQL pending state. An advisory lock
serializes capacity decisions with insertion; expired rows are pruned first. Exact
bounds hold across replicas without a local fallback or sticky sessions.

Login and reauthentication have separate ceilings. Every WebAuthn purpose has its
own ceiling; registration and MFA policy values supply the appropriate purpose's
limit. `--auth-max-pending-states` is an additional ceiling for each purpose.
Defaults are 10,000 login, 1,000 reauthentication, 1,000 per registration purpose
and 1,000 MFA authentication, with 16 pending rows per subject/purpose.
Configure `--auth-pending-login-limit`, `--auth-pending-reauth-limit`,
`--auth-pending-registration-limit`, `--auth-pending-mfa-limit` and
`--auth-pending-subject-limit`; corresponding `PERMESI_AUTH_PENDING_*` variables
use the same clap validation. Limits must be 1–1,000,000. Replicas should share policy.

A subject over its own limit gets 429. Password and passkey sign-in don't refuse others when
their flow is full: the unfinished sign-in that expires first is dropped to make room, because
anybody can start sign-ins and leave them, and refusing new ones would then lock everybody out.
There is no minimum age; people normally finish within seconds, so an attacker would have to
push the whole limit through in that time. A dropped sign-in has to be started again. The event
outcome `displaced` shows that it happens; when it keeps appearing, look for abuse and consider
a higher limit. Reauthentication, registration and MFA need a session. They answer 429 when
their flow is full, so nobody loses an MFA attempt to a dropped ceremony.

OPAQUE login subjects are the account identifier together with the client's network or known
browser, also for unknown accounts; reauthentication subjects are the account;
bound WebAuthn ceremonies use server-resolved users. Anonymous passkey starts use
the verified transport address, or a shared unknown subject when unavailable.
Subjects are stored only as domain-separated HMAC-SHA256 tags under an OpenBao-derived
key, not raw accounts/IPs or enumerable plain hashes. The tag is authenticated
with sealed state. One subject cannot occupy an entire flow; existing shared IP/
account request limits also apply. Shared NATs may need a higher explicit budget.
Reauthentication, registration and MFA starts can also answer 503 when a lock is not free in
time. Bounded admission does not guarantee availability under distributed abuse.

## Password attempts on one account

Login, signup start, reauthentication and password change each reveal as much as one password
guess, so all four count against the same limits per `--auth-rate-limit-window-seconds`
(default 600):

| Who | Limit | Setting |
| --- | --- | --- |
| One network (an IPv4 address or IPv6 `/64`) on one account | 10 | `--auth-rate-limit-account-attempts` |
| All networks together on one account | 50 | `--auth-rate-limit-account-total` |
| One known browser on its account | 10 | `--auth-rate-limit-account-attempts` |
| All known browsers of one account together | 50 | `--auth-rate-limit-account-total` |

A stranger who knows an address therefore uses up only their own share, and an attempt that is
already refused costs the total nothing. The total bounds guessing from many networks to 7,200 a
day with the defaults, and as many again for people who hold a known browser. Unset, the total
is five times the share of one network; it may not be set below that share. Unfinished sign-ins (`--auth-pending-subject-limit`) are counted
per network or known browser as well.

Most sign-in, sign-up and recovery requests also count for the client address: `--auth-rate-limit-ip-attempts` for an
IPv4 address or an IPv6 `/64`, and ten times that for an IPv6 `/48` as a whole, which a single
customer can hold. Both are charged, the `/64` first, and each has its own window: a request that
the `/48` refuses still counts for its `/64`, which can stay limited after the `/48` recovers.
A mobile carrier can serve many people from one `/48`; raise the limit if
they run into it.

### Networks that keep going over the limit

A script left running would get a fresh budget in every window. For sign-up, password and passkey
sign-in, and requests for a verification or reset mail, a network that goes over its limit again
is therefore blocked for longer each time:

| Time over the limit | Blocked, with the default window |
| --- | --- |
| First | until the window ends, at most 10 minutes |
| Second | 30 minutes (3 windows) |
| Third | 1 hour (6 windows) |
| Fourth | 2 hours (12 windows) |
| Fifth and later | 4 hours (24 windows) |

`--auth-rate-limit-longest-block-seconds` (`PERMESI_AUTH_RATE_LIMIT_LONGEST_BLOCK_SECONDS`,
default 14400, at most one day) caps the block; a value up to the window's length keeps every block
as long as the window. A block covers one kind of action only, so a network blocked for sign-up can
still sign in. Requests during a block don't extend it. When it ends, the network has its whole
budget again, and one day without going over starts again from the first row. Accounts are never
blocked for longer: anyone can name an address. Second factors, mailed links and the OAuth
endpoints keep fixed windows. A long block could outlast a sign-in that somebody else on the
network has half finished, and an application sends all its users' requests from one address.

A refusal carries `Retry-After` with the seconds left, and the console shows them as a countdown.
The time depends on attempts only, so it says nothing about whether an account exists. When the
total of an account is used up, the answer is a whole window instead of the exact time, which
would tell a stranger when somebody last tried. A resend or a reset request from a blocked network
answers 429 too; the limits per mailbox stay silent.

A browser that signed in to the account before (see below) can still sign in to it from a blocked
network, within its own budget. Somebody abusing a shared address can't keep it out.

Apply the SQL before starting a version with these blocks, and give all replicas the same limits.
Until the last old replica stops, blocks it decides last one window, are not listed for the operators,
and ignore raised limits. Raise limits only after that.

### Blocked networks and raised limits

Operators see blocked networks under Network Limits in the console, for 30 days: the address or
IPv6 network, the action, how often in a row, and the country and provider if the proxy reports
them. `--auth-client-asn-header` (`PERMESI_ASN_HEADER`, unset by default) names the header in which
a trusted proxy sends the provider's AS number, as `64500` or `AS64500`. The proxy must remove what
the client sent under that name, as for the country.

Somebody behind a blocked network can press "Request a higher limit" under the countdown and add a
note of up to 200 characters. This changes no limit. A network has one request in 30 days, even
after an operator dismissed it, and only a network that is blocked at that moment is accepted. The
answer doesn't say whether it was. The console shows the newest 200 open requests; dismiss some to see
older ones. Notes come from unknown visitors: don't trust what they claim.

An elevated operator can then:

1. Unblock one action of a network. Its history of blocks starts again.
2. Raise the limit 2, 5 or 10 times (the API takes any whole number from 2 to 10) for 1 to 365 days,
   with a reason. Don't write addresses in the reason: it stays in the history. The target is an address, a
   range up to an IPv4 `/16` or IPv6 `/32`, or a provider such as `AS64500`. This also unblocks what
   it covers and closes its requests. If several raised limits match, the highest counts.
3. End a raised limit before its date, or dismiss a request.

A raised limit multiplies the attempts per network for the actions named above the table. Changing a
password starts with the same check as a password sign-in, so it is included. It never means unlimited, and it leaves everything else alone: password guesses on an account, mails per
day, second factors and the OAuth endpoints. An IPv6 `/64` that is raised still shares the limit of
its `/48`. Raise a provider with care, since it covers all its customers.

### Banned networks

An operator can also ban an address, a range or a provider for 1 to 365 days, with the same targets
as a raised limit. A block stops one kind of action for a while and comes from the counters. A ban
comes from an operator and refuses everything with `403` and the code `network_banned`, for people
who are signed in too, and even where a limit is raised. `/token` and `/revoke` answer
`access_denied`. Only `/`, `/live`, `/ready` and `/health` still answer. `OPTIONS`
requests, which browsers send first as a CORS preflight, still get their fixed answer. It reaches
no route; without it the console could only show a network error instead of the reason.

Each replica keeps the bans in memory and reads them again every 5 seconds, so a flood from a
banned network costs no database work. The replica that took the change applies it at once. While
the database is unreachable, known bans stay in force until they end. There can be 1000 bans.

A ban is refused when it covers the operator's own address or provider, or a trusted proxy. An
operator who moves to a banned network, or a second operator there, can still be locked out. Then
delete the row by hand; replicas notice within 5 seconds:

```sql
DELETE FROM network_bans WHERE network >>= '192.0.2.7' OR asn = 64500;
```

Keep these limits in mind:

- A provider ban works only when `--auth-client-asn-header` is set. Without a trusted address, as on
  a Unix socket whose proxy sends none, nothing is banned.
- Genesis doesn't know the bans. It still issues admission tokens to a banned network, which Permesi
  then refuses.
- Replicas older than this version ignore bans.
- The requests still reach Permesi. Against a large flood, block the network in the proxy too.

### History of changes

Each change is recorded in `network_limit_events` with the operator. Cleanup deletes blocked
networks and requests after 30 days, and removes the address from that history 30 days after the
change or after the raised limit or ban ended. Raised limits and bans keep their address until they
end.
Counters still hold keyed tags only.

Somebody with five or more networks can still use up the total. New browsers then have to wait
for the window to end, but browsers that signed in before do not: each full sign-in, including
the second factor, sets the cookie `__Host-permesi_known`. It holds a random ID, authenticated
together with the email address, for the last five accounts used in that browser. It survives
logout, lasts 90 days after the last sign-in (`--auth-known-browser-ttl-seconds`) and ends when the
password changes, except in the browser that changed it. It is not a credential: password and second factor are still required, and a
stolen one gives a thief no more guesses than one more network. When its budget is used up, the
browser is treated like any other. A missing, expired or foreign cookie is ignored without a hint
in the answer. Passkey sign-in has its own limits and doesn't use this cookie or the password guesses.

## Reading request bodies

A work slot stands for database or signing work, so a request gets one only after its whole
body has arrived. A body must arrive within `--header-read-timeout-seconds` (default 10) or the
answer is `408`; more than 256 KiB is `413`. One process reads at most 128 bodies at a time
and at most 16 for one client, counted separately for the OAuth endpoints and for the rest of
the API, so a flood on one side leaves the other working; beyond that the answer is `429` with `Retry-After`. `/token`
and `/revoke` say the same in the OAuth error format. Requests without a body do not wait
here. A client is one IPv4 address or one IPv6 `/48` here, because one customer can own that
many addresses.

Avatar uploads are larger and have their own work slots: the session is checked first, and
only then is the image read, within 20 seconds. One account uploads one image at a time on each
replica, or a few slow uploads of one account would hold every slot. It may start 10 uploads in
10 minutes, because each can leave four objects for the cleanup worker.

The client address is the verified one described below. Behind a proxy that is not listed as
trusted, all clients share the proxy's address and therefore its 16 places. On a Unix socket
without a trusted address header only the total applies.

An attacker with many addresses can still occupy all 128 places for 10 seconds at a time, so the
proxy or load balancer in front has to limit slow requests as well.

## Open connections

An open connection costs memory and a file descriptor even when nothing is sent over it. The TLS
listener of Permesi and of Genesis therefore keeps at most 4096 open (`--max-connections`,
`PERMESI_MAX_CONNECTIONS` / `GENESIS_MAX_CONNECTIONS`, 64 to 1,000,000) and closes any further one at
once. One peer, meaning an IPv4 address or an IPv6 `/48`, gets a thirty-second, which is 128. Peers
listed as trusted proxies may use them all, since their connections carry everybody's requests. A
proxy that is not listed gets 128 for all its clients together, so list it. The process also has
to be allowed that many open files (`ulimit -n`).

A connection has to send a complete request within `--header-read-timeout-seconds`, and one on which
nothing moves for that time plus `--request-timeout-seconds` (70 seconds by default) is closed. That
includes a client that doesn't read its answer. The Unix socket has no such limits, because only a
proxy on the same host uses it.

Somebody with thousands of addresses can still fill all places. A proxy or load balancer in front
stops that before it reaches the service, but only if the service can't be reached around it. While
all places are taken, health checks over TLS fail too, and an orchestrator that restarts the service
for that makes it worse. Raise the number if the machine has the memory, and let such checks fail
several times before a restart.

## What a browser may send

Two rules apply in front of every route, so a new endpoint cannot forget them:

- A `POST`, `PUT`, `PATCH` or `DELETE` under `/v1/` is refused with `403` when its `Origin` is not
  the console (`--frontend-base-url`) or listed in `--cors-allowed-origins`, or when a browser
  marks it as coming from another site. Programs that send neither header are not affected.
- On HTTPS the session, signup and known-browser cookies are named `__Host-permesi_session`,
  `__Host-permesi_signup` and `__Host-permesi_known`. Browsers accept such a name only from the host itself, so another
  host of the same domain cannot plant one. The names without the prefix exist only for
  plain-HTTP development and are ignored on HTTPS.

Versions before this one used the names without the prefix, and the two do not understand each
other's cookies. Stop all old replicas before starting new ones, and apply
`db/sql/02_permesi.sql` in between; a new replica refuses an older schema. Everyone signs in once
more. A verification link mailed before the change answers `409`: sign up again with the same
address to get a new one. To end the old sessions as well, delete the rows in `user_sessions`,
`user_mfa_bootstrap_sessions` and `user_mfa_challenge_sessions` while everything is stopped.

Responses are `Cache-Control: no-store` unless the handler chose another policy, and scripts of
other origins cannot read the `/authorize` pages.

Admission is checked before an attempt counts against the account it names. A caller without a
valid admission token therefore cannot use up someone else's sign-in, signup or reset attempts.
Per-address limits count an IPv6 `/64` as one client; sign-in history keeps the full address.

## Work budgets

Each process admits a fixed number of requests per second, with separate budgets for the public
API and the OAuth endpoints: 128 per second and a burst of 128 each
(`--public-requests-per-second`, `--public-burst`, `--protocol-requests-per-second`,
`--protocol-burst`), with at most 8 in progress. One client, meaning one IPv4 address or one
IPv6 `/64`, gets an eighth of the rate and a quarter of the burst, and an IPv6 `/48` as a whole
gets half. What a client is refused with `429` costs the others nothing, so one flooding client
can't stop everybody's sign-in. Many clients together still can, which is why a public
deployment also needs rate limiting in front of the service. The client address is the
[verified one](#transport-trust): behind a proxy that is not listed as trusted, all visitors
together are one client and get an eighth.

## Transport trust

TCP listeners supply their real peer address. The router removes incoming
`X-Permesi-Client-IP`, `X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP` and
`X-Real-IP` before installing its own canonical address. Browser forwarding headers
cannot change throttling identity.
IPv4-mapped IPv6 peers and forwarded addresses are canonicalized to IPv4, so IPv4
CIDRs match correctly on the production dual-stack listener and share the same
address identity as native IPv4 connections.

Only peers inside explicit `--auth-trusted-proxy CIDR` networks
(`PERMESI_AUTH_TRUSTED_PROXIES`, comma-separated) may supply one valid `X-Real-IP`.
The edge must overwrite this header from the actual client connection, never copy
an arbitrary forwarded chain. Invalid, duplicate or missing values fall back to
the peer. Do not trust networks containing untrusted callers. Supplied HAProxy
configurations overwrite `X-Real-IP` and strip spoofable inputs. By default no proxy
is trusted, so an unconfigured proxy shares its peer's budget.

Unix listeners accept forwarded identity only with `--auth-trust-unix-proxy`
(`PERMESI_AUTH_TRUST_UNIX_PROXY=true`). Restricted socket permissions and the
same-host edge are the trust boundary. Missing TCP connection metadata never
implicitly grants Unix trust. Deployment upgrades must configure the actual edge.
The local `just permesi` recipe explicitly trusts only loopback CIDRs for its
HAProxy; `just permesi-socket` explicitly enables the local Unix edge. Environment
overrides remain available; service defaults do not trust proxies.

The same trusted proxies may name the client's country, once and as two characters, in the header
set with `--auth-client-country-header` (`PERMESI_COUNTRY_HEADER`, default `CF-IPCountry`, as in
Genesis). Any source works: a CDN sends its own header, and a proxy with a GeoIP database such as
MaxMind can set one. The proxy must overwrite or remove a header that arrives from outside. The
country is stored with [sign-in activity](sign-in-activity.md) and operator login attempts. It
never decides whether somebody may sign in, because a VPN can choose it and people travel.

## Outcomes and deadlines

Pending capacity rejection returns 429 with `Retry-After`; authentication storage
or throttling dependency failure returns generic 503. Invalid, expired, consumed,
mismatched and rejected proofs retain 400/401 behavior. SQL details and submitted
authentication values never enter responses. Verification resend remains opaque
204 for ordinary limits but dependency failure returns 503. Revocation races deny
authority rather than being mistaken for proof success.

Each primary-login MFA challenge also has a durable terminal proof-failure budget.
The configured limit is stored on the challenge when issued, so later requests and
other replicas use the same value. The final failed proof returns 429 with the stable
`mfa_challenge_exhausted` code; ordinary shared rate limits remain distinct. Configure
`--mfa-challenge-max-attempts` / `PERMESI_MFA_CHALLENGE_MAX_ATTEMPTS` (1–20, default 5).
The browser hides further proof controls and offers a fresh sign-in. This does not
count registration/enrollment failures as password-login challenge failures.

`--opaque-exchange-timeout-ms` bounds pool acquisition, transaction locks and each
statement for exchanges and MFA authority operations. It is not a total HTTP
deadline; token exchange has its separate complete-request deadline. Cancellation
rolls back uncommitted changes. Consumption commits before proof interpretation,
so a downstream failure requires a new ceremony rather than reference replay.

Structured `authentication exchange outcome` tracing events carry only fixed flow,
operation, outcome and elapsed milliseconds. Aggregate these dimensions to monitor
capacity, rejected proofs and dependency outages. No subject tags, emails, IPs,
users, challenges, bearer values or ciphertext enter these events. They integrate
with existing tracing/OTLP, without adding a metrics exporter or Prometheus endpoint.
Email delivery has its own optional private listener, described below.

## Encryption lifetime and upgrades

Transient OPAQUE state now uses XChaCha20-Poly1305 with random 192-bit nonces and
a v2 key domain. Permanent OPAQUE registration/setup and password verification
are unchanged. WebAuthn uses a separate XChaCha key domain. Each encryption uses
fresh OS randomness and fails closed on entropy failure. Set an operational ceiling
of 2^48 encryptions per derived key: random-nonce collision probability at that
volume is approximately 2^-97. Pending row limits do not bound lifetime encryption
volume; monitor cumulative starts rather than just current pending rows.

Encryption keys currently derive from the long-lived OpenBao OPAQUE seed. Independent
exchange-key provisioning/rotation is a separate roadmap item. Rotating that root
also changes permanent OPAQUE setup and needs a deliberate password reenrollment/
recovery migration; do not rotate it merely to clean up transcripts. Encryption
does not promise forward secrecy or erasure from archived WAL/backups.

Apply schema and runtime grants first when upgrading from an older transient exchange
format. Drain old starts or let clients restart outstanding ceremonies; mixed old/new
replicas cannot finish older pending formats. There is no plaintext fallback. Permanent
passwords and WebAuthn credentials remain usable.

## Sessions per account

An account can be signed in with 50 browsers at once (`--max-sessions-per-account`,
`PERMESI_MAX_SESSIONS_PER_ACCOUNT`, 1 to 1000). One more sign-in works as usual and signs out the
browser that was unused for longest. Refusing it instead would let whoever fills up the account lock
its owner out. The account's activity shows the ended session.

A session that a request is using at that moment is skipped, and two sign-ins at the same moment can
leave one session too many; the next sign-in removes it. After lowering the number, each account is
trimmed at its next sign-in. Give all replicas the same number.

## Database work per authenticated request

A full session is read from the database on every request, so a logout, suspension or
removed role takes effect on the next one. Its activity time, `last_seen_at`, is written
at most once a minute per session, so the session list can be up to a minute behind. No
access decision reads it; an idle timeout built on it would have to allow for that minute.

The numbers below led to that limit. They were measured on 25 December 2026 at commit
`709067d`, when every request still wrote `last_seen_at`, by calling the real router with a
full operator session on a warm pool of 10 connections. Checkouts were counted by the
pool, statements by the `sqlx` query log. One lookup of column types per connection and
type is left out, because it happens once per connection and not per request.

| Request | Checkouts | Statements | Of these, session and permission work |
| --- | --- | --- | --- |
| `GET /v1/me`, `/v1/me/sessions`, `/v1/me/public-profile`, `/v1/me/oauth/grants`, `/v1/me/mfa/security-keys` | 4 | 4 | 3 checkouts, 3 statements |
| `GET /v1/orgs`, `/v1/users`, `/v1/users/{id}`, `/v1/admin/orgs` | 4 | 4 | 3 checkouts, 3 statements |
| `GET /v1/orgs/{slug}/projects` | 5 | 5 | 3 checkouts, 3 statements |
| `GET /v1/auth/session` | 5 | 5 | 2 checkouts, 2 statements |
| `GET /v1/auth/admin/status` | 6 | 6 | 3 checkouts, 3 statements |
| `PATCH /v1/me` | 4 | 4 | 3 checkouts, 3 statements |
| `POST /v1/orgs` | 4 | 11 and a commit | 3 checkouts, 3 statements |

Every one of them wrote: the session lookup was followed by an `UPDATE` of
`user_sessions.last_seen_at`, which committed on its own. For every read above it was the
only write. Now a request within the same minute skips it, which is one checkout and one
statement less than shown. The third statement loads the operator flag and the role. The pool also checks
each connection with a ping when it is checked out (`test_before_acquire`), so every
checkout costs one more round trip than the statements shown.

The cost of that write was measured with 8 clients repeating `GET /v1/me` for 4 seconds,
twice, against PostgreSQL in a container on the same machine with `fsync` and
`synchronous_commit` on. This was a debug build, so compare the rows with each other
and do not read them as capacity.

| `last_seen_at` | Clients sharing one session | Each client its own session |
| --- | --- | --- |
| Written on every request (before) | 2,930 and 2,930 requests/s | 3,910 and 3,750 requests/s |
| Written at most once a minute | 4,970 and 4,020 requests/s | 4,930 and 4,570 requests/s |
| Never written | 4,900 and 4,420 requests/s | 4,970 and 4,230 requests/s |

Sharing one session was slower because the updates of its row waited for each other, which
is what the console did when a page loads several things at once.

**What this justified:** writing `last_seen_at` at most once a minute gave 22 to 26% more
requests per second with separate sessions and 37 to 70% more with a shared one, about
the same as not writing it at all. The measured version still ran the `UPDATE` and let it
match nothing; the current code does not run it.

**What it does not justify yet:** loading the session, the activity write and the
permissions in one statement would remove two of the four checkouts, but its effect was not measured. Do
not cache sessions or permissions in the process: a logout or a removed role must take
effect on the next request on every replica.

## Regression checks

Real PostgreSQL tests cover fair shared account/IP quotas, independent flow capacity,
concurrent abusive starts with one subject winner, legitimate-subject admission,
bounded saturated-pool waits, expiry/replay and schema reapplication. Existing
metadata/lifecycle and real cryptographic regressions stay enabled. Transport tests
reject forged/duplicate hints and implicit proxy trust; clap/dispatch tests preserve
explicit policy and reject invalid limits/networks. Run
`cargo test --locked -p permesi pending_ --lib`,
`cargo test --locked -p permesi operations --lib` and workspace gates.

Advisory locking serializes starts within each store. Contention regressions
verify safety and bounded waits rather than production throughput; multi-host load/fault
exercises and independent exchange-key rotation are tracked in
[load benchmarks](https://github.com/permesi/permesi/issues/52) and [exchange-key rotation](https://github.com/permesi/permesi/issues/53).

## Registration and delivery

[Registration security](registration-security.md) documents public/restricted/closed
signup, reserved-domain rejection, pending-account activation, bounded user-row
coordination and the sealed durable outbox with verified-TLS SMTP delivery
([email delivery](registration-security.md#email-delivery)). Email network operations run
after a durable claim commits, so a slow provider holds no database locks or pooled
connection. Domain admission, mail verification and application ownership checks
are independent trust decisions.

## Email delivery metrics

`--email-metrics-addr` (`PERMESI_EMAIL_METRICS_ADDR`) is off when unset. A bare flag
binds `127.0.0.1:9899`; any other value must be a literal loopback IP with a nonzero
port, or startup refuses it. Replicas on one host need distinct ports. The listener is
separate from the public IAM router and serves only `GET /metrics`, which renders
in-process state and sends no SQL. Scrape it from a local agent; never publish it.
It has no effect on readiness.

Series carry the prefix `permesi_email_` and only fixed labels, never addresses,
links, job ids or provider text:

- `events_total{purpose,event}` counts outbox events: `enqueued`,
  `durable_accepted`, `permanent_failure`, `retry_scheduled`, `expired`, `cancelled`, `lease_recovered` and
  `local_failure`. Workers and authentication handlers count the jobs they retire
  after PostgreSQL acknowledges the transaction. This includes verification, password
  changes, recovery and account suspension. A local preparation failure counts when
  the worker observes it.
- `attempts_total{purpose,outcome}` counts actual relay submissions: `accepted`,
  `transient`, `permanent_rejection`, `unknown_scope_rejection`, `ambiguous`, `operational`,
  `tls_failure`, `authentication_failure` and `interrupted`. A local failure is not an attempt.
- `attempt_seconds`, `queue_wait_seconds` and `time_to_positive_seconds` are histograms
  with buckets 0.01, 0.1, 1, 5, 15, 60, 300, 1800 seconds and `+Inf`.
- `relay_state{state}` is this replica's last observation: `not_tested` until the first
  real attempt, `healthy` after an accepted submission, `degraded` after a transient,
  rejected, ambiguous or operational result. It is not a network probe.
- `worker_heartbeat_timestamp_seconds` advances on every worker pass, idle or not. The
  worker has a sender for each purpose; the value is of the one that is further behind.
- `retained_depth` and `retained_capacity` show shared slot usage and its limit, including terminal jobs awaiting purge.
- `pending_depth`, `oldest_pending_seconds`, `live_leases`, `expired_leases` and
  `queue_snapshot_stale` describe the shared table. PostgreSQL is sampled every 15
  seconds within a short budget; when a sample is missing or old the gauges are omitted
  and `queue_snapshot_stale` is `1`, never a misleading zero.

For `tls_failure` check relay mode, hostname, trust roots and certificate validity.
For `authentication_failure` check the OpenBao SMTP username and password, advertised
authentication mechanisms and relay policy. Reload the workload after rotating its
startup-cached credentials. For `operational` check reachability, port, connect timeouts
and protocol settings. After these outcomes the sender of that purpose pauses.

Every replica reports the same shared queue, so aggregate those gauges with `max`,
for example `max(permesi_email_pending_depth)`, and never `sum` them. Event, attempt
and histogram series belong to one process, so combine them across replicas with
`sum(rate(permesi_email_attempts_total[5m]))`. The `accepted` outcome means the relay
took the message, not that a mailbox received it.
