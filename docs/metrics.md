# Metrics

Permesi and Genesis can report how they are doing in the text format of [Prometheus](https://prometheus.io/). This is
off by default.

## What the numbers are for

Each metric answers a question of whoever runs an instance. Nothing else is collected.

| Question | Look at |
| --- | --- |
| Does it work? | The share of `5xx` answers, by route |
| Is it fast? | The time 95% of the requests stay under, by route |
| Is somebody sending too much? | The rate of `4xx` answers, by route |
| Do mails go out? | [Mail delivery](authentication-operations.md#email-delivery-metrics) |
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
| `…_db_connections_open` | | Database connections this replica holds |
| `…_db_connections_in_use` | | How many of them are working |
| `…_db_connections_max` | | The most it may open |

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
