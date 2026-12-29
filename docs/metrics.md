# Metrics

A service can report how it is doing in the text format of [Prometheus](https://prometheus.io/). This is
off by default. Genesis has it now; Permesi reports only its
[mail delivery](authentication-operations.md#email-delivery-metrics) so far.

## What the numbers are for

Each metric answers a question of whoever runs an instance. Nothing else is collected.

| Question | Look at |
| --- | --- |
| Does it work? | The share of `5xx` answers, by route |
| Is it fast? | The time 95% of the requests stay under, by route |
| Is somebody sending too much? | The rate of `4xx` answers on `/token` |
| Is the limit of database connections close? | Connections in use compared to the maximum |

## Turn it on

```bash
GENESIS_METRICS_ADDR=127.0.0.1:9899
```

The value is an IP address and a port. The service then answers `GET /metrics` there, and nothing else.
The public port never serves the metrics. If the address cannot be used, the service logs an error and
runs without metrics.

**Never publish this port.** It has no TLS and asks nobody who they are. Use a loopback address when the
collector runs on the same host. In Kubernetes the collector reads each Pod, so the address has to be
`0.0.0.0:9899` or `[::]:9899`; leave the port out of the Service and the Ingress, and allow only the
collector in a network policy.

## What is reported

| Metric | Labels | Meaning |
| --- | --- | --- |
| `genesis_http_requests_total` | `route`, `method`, `status` | Answered requests, also those a limit refused |
| `genesis_http_request_seconds` | `route` | Time until the answer was ready, as a histogram |
| `genesis_db_connections_open` | | Database connections this replica holds |
| `genesis_db_connections_in_use` | | How many of them are working |
| `genesis_db_connections_max` | | The most it may open |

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
