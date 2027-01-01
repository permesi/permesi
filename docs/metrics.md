# Metrics

Permesi and Genesis can report how they are doing in the text format of [Prometheus](https://prometheus.io/). This is
off by default.

## What the numbers are for

Each metric answers a question of whoever runs an instance. Nothing else is collected.

| Question | Look at |
| --- | --- |
| Does it work? | The share of `5xx` answers, by route |
| Is it fast? | The time 95% of the requests stay under, by route |
| Can people sign in? | Sign-ins that worked, compared to passwords that were entered |
| Is a sign-in provider down? | Its failures |
| Is somebody attacking? | The rate of `4xx` answers, by route, and requests from banned networks |
| Is OpenBao fine? | Failed requests, and when the credentials end |
| Do the background tasks run? | The time since the last success of each |
| Do mails go out? | [Mail delivery](authentication-operations.md#email-delivery-metrics) |
| Are there enough places for requests at the same time? | Requests that had to wait, and how many of them were refused |
| Is the limit of database connections close? | Connections in use compared to the maximum |

## Turn it on

```bash
PERMESI_METRICS_ADDR=127.0.0.1:9899
GENESIS_METRICS_ADDR=127.0.0.1:9900
```

Up to 0.7.2 the setting of Permesi was `PERMESI_EMAIL_METRICS_ADDR`. Rename it: Permesi does not start
while the old one is set.

Each value is an IP address and a port. The service then answers `GET /metrics` there, and nothing else.
The public port never serves the metrics. If the address cannot be used, the service logs an error and
runs without metrics.

**Never publish this port.** It has no TLS and asks nobody who they are. Use a loopback address when the
collector runs on the same host. In Kubernetes the collector reads each Pod, so the address has to be
`0.0.0.0:9899` or `[::]:9899`; leave the port out of the Service and the Ingress, and allow only the
collector in a network policy.

## What is reported

The names start with `permesi_` or `genesis_`.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `…_http_requests_total` | `route`, `method`, `status` | Answered requests, also those a limit refused |
| `…_http_request_seconds` | `route` | Time until the answer was ready, as a histogram |
| `…_request_waits_total` | `result` | Requests that found all places of their budget taken and were within the rate: `admitted` after a short wait, `refused` after it, or `full` when too many were waiting already, in total or from the same client. Callers that went away are not counted. Missing when the wait is switched off |
| `…_db_connections_open` | | Database connections this replica holds |
| `…_db_connections_in_use` | | How many of them are working |
| `…_db_connections_max` | | The most it may open |
| `…_db_connection_wait_seconds` | | How long the last health check, every five seconds, waited for a connection |
| `…_openbao_requests_total` | `result` | Requests to OpenBao: `ok`, `refused` (a client error, such as a denied policy) or `failed`, also when there was no answer in time |
| `…_openbao_credential_expiry_timestamp_seconds` | `credential` | When the `token` (`agent_token` with an OpenBao Agent) and the `database_login` end unless they are renewed |
| `permesi_sign_ins_total` | `method`, `result` | Steps of signing in, see below |
| `permesi_provider_failures_total` | `provider` | Sign-ins and new connections of an account that ended because the provider gave no usable answer. All servers that operators added share the name `custom`; the log names them. A refused ID token is only in the log |
| `permesi_provider_key_refreshes_total` | `result` | Requests for the signing keys of added servers: `ok` or `failed` |
| `permesi_banned_requests_total` | | Requests refused because their network is banned |
| `permesi_machine_tokens_total` | `result` | Token requests of [machines](applications.md#machines): `issued`; `invalid_client`, for everything that is no working secret, but not for a secret in the form, which only the next counter has; `revoked_secret`, for the right secret of a machine after it was ended; `wrong_method`, for a client of people; `invalid_scope`; `limited`; `unavailable` |
| `permesi_oauth_sign_in_demands_total` | `demand`, `result` | Requests of applications for [a new sign-in](step-up.md). `demand` is `login` (also for `max_age=0`) or `max_age`. `met_at_once`: the session was recent enough; `asked`: the sign-in page was shown; `refused_silent`: `prompt=none`, so the application got an error; `declined`: people who went back later, who are in `asked`, too. The log names the client |
| `permesi_client_secrets_in_form_total` | | Secrets that programs sent in the form of `/token`, `/revoke` or `/introspect` instead of the `Authorization` header. They are refused whatever they are |
| `permesi_task_last_success_timestamp_seconds` | `task` | When each background task last worked, or when it started if it has not worked yet |

`permesi_sign_ins_total` has these results: `success`; `second_factor_required`, when the first factor was right and
another one follows; `failed`, when Permesi refused a passkey, a second factor or an account of a provider; and `started`, for each password that was entered. Only the
browser learns that a password was wrong, so a wrong one stays `started` without a result.

The tasks are `admission_keys` (the public keys of Genesis; without them nobody can sign in after some minutes),
`network_bans`, `human_check_mode`, `sign_out_messages`, and once an hour `sign_in_activity_cleanup` and
`used_admissions_cleanup`.

`route` is the pattern of the route, such as `/token`. All requests that match no route share the value
`unmatched`. `status` is a class such as `2xx`. Labels never contain an address, a name, an ID of a user,
client or session, or the path that was requested.

Every replica counts for itself, from its start. Add the replicas up with `sum`. Reading the metrics
uses neither PostgreSQL nor OpenBao.

```promql
# Share of failed requests
sum(rate(genesis_http_requests_total{status="5xx"}[5m])) / sum(rate(genesis_http_requests_total[5m]))
# 95% of the token requests are faster than this, in seconds
histogram_quantile(0.95, sum by (le) (rate(genesis_http_request_seconds_bucket{route="/token"}[5m])))
```

## Dashboard and alerts

- [`contrib/grafana/permesi.json`](../contrib/grafana/permesi.json) is a dashboard: import it in Grafana and choose the
  Prometheus data source.
- [`contrib/prometheus/alerts.yml`](../contrib/prometheus/alerts.yml) has the alerts: failing requests, passwords that
  lead to no sign-in, a failing provider, a machine secret that is used after it was ended, waiting for database connections, OpenBao credentials that end soon, a
  background task that stopped, and mail that waits. Name it under `rule_files` in Prometheus, or put its `groups` into a
  `PrometheusRule` for the Prometheus Operator.

They work with one or several installations: each keeps the labels that Prometheus adds, such as `job` or `namespace`. The
thresholds are a start. An installation with few visitors may want a longer time before `PermesiSignInsFail`, a busy
one a lower share for `PermesiErrors`.

`just metrics-check` tests the alerts with made-up faults and refuses a query for a metric that no service reports.

## Traffic in the admin console

An enabled operator can open **Traffic & Limits** with a live full session. It reads the same
response as **Admin Dashboard**, which identifies the replica with a random ID assigned at
startup and reports up to one hour of 30-second slots from that replica. The last
slot is still open. Restarts clear the history. A later read can reach a different
replica.

Request, 5xx, latency and sign-in counts come from the same instrumentation as
Prometheus. The 429 count is a subset of the HTTP 4xx count. Latency counts are
cumulative within each reported bound. Admissions count successful checks for the
purpose required by each authentication step. A token checked at two steps can
contribute twice. Console diagnostics contribute no admission or sign-in count.

The readiness worker measures connection acquisition separately from a trivial
PostgreSQL query. A slot counts pool acquisition timeouts and reports the most
recent connection and query measurements available at sampling time. A missing
query time means the probe obtained no connection. The OpenBao health worker probes
once per slot, and a slot without that observation has no OpenBao reading.

The console keeps the last 100 changes in database and OpenBao health, high pool
use, overdue tasks, credentials nearing expiry and high 5xx rates. Recovery also
creates an event. Task timestamps, pool usage and credential deadlines use the
Prometheus thresholds. The 5xx event requires more than 5% failures in a closed
slot with at least 20 answers. Prometheus evaluates its own rolling windows and
alert durations and retains history across service restarts.

A request limit change adjusts the public and protocol rate on each replica.
Refusals still contribute to the same 429 count. The `request_limits` background
task timestamp records when the replica last read its policy.
