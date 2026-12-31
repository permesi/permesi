# Load

How much one Permesi replica does with its default limits, and how to measure it again.

## What is measured

| Workload | One step |
| --- | --- |
| `sign-in` | A password sign-in: start and finish, each with an admission token of Genesis. The password hash that the browser computes is part of the time |
| `token` | What an application does when somebody who is signed in opens it: a code for a consent that is remembered, then an access token and an ID token for the code |
| `both` | Half of the people do one, half the other |

8, 16 and 32 people do one workload at a time. Each starts again as soon as a step is done, without a pause to
think, and waits a tenth of a second after a refusal. That finds out how much a replica finishes, and not how long
people would wait who arrive independently of each other. The tokens all belong to one session and one application,
and the sign-ins to 16 accounts.

| Column | Meaning |
| --- | --- |
| `done/s` | Steps that worked per second, until the last one ended |
| `429` | Steps that a limit refused |
| `503` | Steps that ended because the service was not available: no place for another token exchange, or something Permesi needs has failed |
| `failed` | Steps with any other end |
| `p50`, `p95`, `max` | Time that half, 95% and all of the steps that worked stay under |
| busy database sessions | What PostgreSQL shows for all replicas of Permesi, looked at every few milliseconds. The two replicas without load do a little work too, so it can be above the maximum of one replica |

A step that fails, or a kind of step that never works, fails the run. In a real installation the same questions are
answered by the [metrics](metrics.md): requests by route and status, response times, and connections in use
compared to the maximum.

## Run it

```sh
just load-test
just load-test --load-seconds 30 --db-max-connections 20
```

It starts PostgreSQL, OpenBao, Genesis, a mail catcher, a browser for the first consent, and three replicas on this
computer, puts the load on one replica, prints a table and removes everything. It needs Podman and takes about two
minutes plus the build. The whole run may take 15 minutes; for more than about 60 seconds a row raise
`--timeout-seconds` as well. Never aim load at an installation that others use: it sends mail and fills the limits of
other people. The command cannot be pointed at one.

These settings differ from the defaults, because all requests come from one address: 100,000 attempts for sign-ins and
tokens per address, account and application, and 1,024 requests a second for each kind of request. The limits on
simultaneous requests and on unfinished sign-ins keep their defaults.

## Results

Version 0.7.4 on 2026-12-30, 10 seconds for each row, on one computer with 16 threads that also ran the clients. Two
runs with 10 connections, two with 20 and one with 4. Steps that worked per second:

| Database connections | `token`, 8 people | `both`, 16 people: sign-ins | `both`, 16 people: tokens |
| --- | --- | --- | --- |
| 4 | 121, and 192 steps ended with 503 | 85 | 73, and 150 steps ended with 503 |
| 10 (default) | 234 and 280 | 97 and 107 | 106 and 120 |
| 20 | 166 and 254 | 85 and 119 | 90 and 148 |

With 10 and 20 connections no step in this table was refused, and none ended with 503 in any other row either.

What follows from that:

- **The default of 10 connections is enough for the default limits.** Permesi exchanges at most one code less at a time
  than it has connections. From 9 connections on, that is no longer tighter than the 8 simultaneous requests of
  `PERMESI_PROTOCOL_MAX_IN_FLIGHT`. The results with 10 and 20 overlap, so these runs show no gain from 20.
- **Fewer connections refuse applications first.** With 4, a replica exchanges 3 codes at a time and answers 503 to the
  others. The 503 answers in the table fit that, but the measurement does not record their cause. That can be enough
  for a small installation. Watch the `5xx` answers of `/token`.
- **A replica that gets far too much finishes less.** In these runs, requests above a limit were refused at
  once. A sign-in needs several requests, and one refusal ends it: 8 people signed in 70 to 137 times a second,
  32 people only 47 to 63 times. Since then a request that finds all places taken
  [waits a moment](../services/permesi/README.md#request-limits). That helps with a short peak. Its effect was not
  measured, so add a replica before the refusals become normal.
- **Many sign-ins to one account that are never finished block it for that network for a while.** Permesi keeps 16 of them
  for an account and network (`PERMESI_AUTH_PENDING_SUBJECT_LIMIT`). The measurement forgets them between two rows.

These numbers say nothing about several computers, a slow network, or a database far away.
