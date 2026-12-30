# Load

How much one Permesi replica does with its default limits, and how to measure it again.

## What is measured

| Workload | One step |
| --- | --- |
| `sign-in` | A password sign-in: start and finish, each with an admission token of Genesis. The password hash that the browser computes is part of the time |
| `token` | What an application does when somebody who is signed in opens it: a code for a consent that is remembered, then an access token and an ID token for the code |
| `both` | Half of the people do one, half the other |

8, 16 and 32 people do one workload at a time. Each starts again as soon as a step is done, without a pause to
think, so 8 of them stand for far more real people. Whoever is refused starts over after a tenth of a second.

The outcomes are the steps that worked per second, the steps a limit refused, the time that half and that 95% of the
steps stay under, and the database connections in use. A step that ends in any other way fails the run. In a real
installation the same questions are answered by the [metrics](metrics.md): requests by route and status, response
times, and connections in use compared to the maximum.

## Run it

```sh
just load-test
just load-test --load-seconds 30 --db-max-connections 20
```

It starts PostgreSQL, OpenBao, Genesis and three replicas on this computer, puts the load on one replica, prints a
table and removes everything. It needs Podman and takes about three minutes plus the build. Never aim load at an
installation that others use: it sends mail and fills the limits of other people. The command cannot be pointed at one.

## Results

Version 0.7.4, 10 seconds for each row, on one computer with 16 threads that also ran the clients. Each network limit
was raised, because all requests came from one address. The limits on simultaneous requests had their defaults.

| Database connections | `token`, 8 people | `both`, 16 people |
| --- | --- | --- |
| 4 | 117 a second, 201 refused | 151 a second, 440 refused |
| 6 | 145 a second, 186 refused | 168 a second, 221 refused |
| 10 (default) | 145 to 286 a second, none refused | 187 to 228 a second, 231 to 303 refused |
| 20 | 275 a second, none refused | 183 a second, 226 refused |

8 people signed in 94 to 136 times a second with any of these numbers, and none was refused. Two runs with the same
settings differed by up to a factor of two, so only large differences count.

What follows from that:

- **The default of 10 connections fits.** Permesi exchanges at most one code less at a time than it has connections, so
  that one stays free for other work. With the 8 simultaneous requests that `PERMESI_PROTOCOL_MAX_IN_FLIGHT` allows,
  9 connections are the least that never refuse an exchange. 20 brought nothing.
- **Fewer connections refuse applications first.** With 4, a replica exchanges 3 codes at a time. That is enough for
  a small installation. Watch the `5xx` answers of `/token`.
- **A replica that gets far too much finishes less.** Requests above the limit are refused at once and do not wait. A
  sign-in needs several requests, and one refusal ends it: with 32 people about 10 sign-ins a second worked, not
  130. Add a replica before the refusals become normal.

These numbers say nothing about several computers, a slow network, or a database far away.
