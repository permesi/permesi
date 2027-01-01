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
| `p50`, `p95`, `p99`, `max` | Time that half, 95%, 99% and all of the steps that worked stay under |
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

`just load-test-machines` asks whether people notice machines. 16 people, a third each with a password, a passkey and
as in `token`, do their steps alone, while 1,000 [machines](machine-identities.md) renew their tokens in the same second,
and during three floods: 200 wrong machine secrets a second, 32 connections that send wrong secrets as fast as they are
answered, and the same for a page that doesn't exist. The last one shows what any flood costs on the computer. Every
machine and every connection with a secret has an address of its own; the one for the page sends none. Three rounds and one more renewal behind a single address take about
15 minutes.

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

### With machines

The version with client credentials on 2027-01-01, 20 seconds for each row, 10 connections. Steps that worked per second
in three rounds. Other work ran on the computer, so compare only the numbers of the same round:

| 16 people and | Password | Passkey | `token` |
| --- | --- | --- | --- |
| nobody else | 99, 66, 80 | 116, 70, 86 | 102, 62, 78 |
| 1,000 machines that renew at once | 93, 66, 75 | 108, 69, 81 | 95, 62, 74 |
| 200 wrong machine secrets a second | 87, 75, 78 | 95, 79, 83 | 93, 81, 83 |
| wrong machine secrets without a pause, about 12,000 a second | 70, 59, 68 | 77, 63, 73 | 61, 53, 60 |
| a missing page without a pause, about 14,000 a second | 79, 65, 80 | 88, 69, 89 | 72, 58, 73 |

No step was refused and none failed. The slowest 1% of password sign-ins took 100 to 174 ms alone, 114 to 164 ms beside the
1,000 machines and 120 to 160 ms in the flood of secrets.

- **1,000 machines at once are hardly noticed.** Half had a token after 8 to 17 seconds and all after 34 to 69, although
  one replica answers 128 of their requests a second and would need 8 seconds. The rest are mostly the pauses of the
  clients, which double after each refusal. Behind one address, where that is 16 a second, half had one after
  2 minutes and all after 5 and a half.
- **The budget holds.** A replica compares about 130 machine secrets a second, however many arrive. At 200 a second that
  cost nothing that stands out from the noise.
- **Refusing thousands of requests a second still takes processor time**, here up to a third of the sign-ins and up to
  two fifths of the token exchanges. A missing page cost between nothing and 73% of that, on average 44% for both kinds
  of sign-in and 57% for the exchanges. That is the price of any flood on this computer, which also sends it. A limit in
  front of Permesi helps. Fewer places for machines would not, because the same checks cost nothing visible at 200 a
  second.

These numbers say nothing about several computers, a slow network, or a database far away.
