# Deadlines for changes to applications

Changes to applications and to the people allowed in them take row locks in PostgreSQL. This policy
bounds creating, changing and deleting an application and adding, changing or removing a person. Changing
an OAuth client and protocol exchanges have their own limit, `--oauth-lock-timeout-ms`. Creating a client and
changing scopes use the limits of the connection pool. No
process-local coordination or sticky session is required. The settings kept the names they had before 0.7.0.

| CLI flag | Environment variable | Default | Accepted range |
| --- | --- | --- | --- |
| `--application-lock-timeout-ms` | `PERMESI_APPLICATION_LOCK_TIMEOUT_MS` | 1000 ms | 1–10000 ms |
| `--application-change-timeout-ms` | `PERMESI_APPLICATION_CHANGE_TIMEOUT_MS` | 5000 ms | 1–30000 ms |

The lock budget cannot exceed the handler budget. Clap validates these values; dispatch
independently revalidates the ranges and their relationship before constructing router
state.

## Flow overview

After framework input extraction, one handler deadline covers session lookup,
operator and application resolution, connection acquisition, all persistence attempts and
commit. Each mutation transaction installs local PostgreSQL `lock_timeout` and
`statement_timeout` before taking row locks. Stricter nonzero database
limits remain in force. Commit and rollback restore the connection's prior settings.

The shared `service_utils::database::begin` acquires a pool connection in the cancellable
caller, then finishes BEGIN in an owned task. This closes SQLx 0.9's cancellation window
between server-side BEGIN and client-side transaction tracking. If the caller disappears,
the task finishes tracking the transaction and drops it, scheduling rollback before pool
reuse. It holds one existing pool permit, queues no additional pool acquisition, and
executes no application writes. Permesi's application, authentication, OAuth, factor and
background transactions use this shared startup path. Dropping a tracked transaction
also schedules rollback. A cancelled SQL statement remains bounded by its server deadline;
connection recovery and lock release can finish after the HTTP deadline.
If PostgreSQL stops acknowledging BEGIN, its already checked-out permit can remain
held until the socket recovers or errors. This policy bounds the HTTP response; it
does not establish network-partition recovery or replace database/network liveness policy.

Handler exhaustion, write-storage lock/statement timeouts, deadlocks and write transaction
pool saturation return generic `503 dependency_unavailable` errors. These responses expose
no SQL, resource identifiers, names, lock targets or budgets. Other storage
failures log only SQLSTATE. Existing authentication/read-only preflight error mappings
remain unchanged when they fail before the handler timer; this policy does not convert
all 500s to 503s. Invalid sessions, missing operator rights, unknown applications and name conflicts
keep their 401, 403, 404 and 409 answers.

Pausing or deleting an application, or restricting it to assigned people, ends the saved consent of
everybody affected in the same transaction. In a local test 80,000 people took 2.6 seconds, and 200,000 did
not fit into the default 5 seconds: the answer was 503 and nothing changed. Raise
`--application-change-timeout-ms` for an application of that size. Until then, disabling each of its clients
stops sign-ins and has no such deadline. Changing one person does not depend on the number of people.

Transient or ambiguous mutations are never automatically replayed. A deadline or lost
response during commit can leave its outcome uncertain; refresh authoritative state
before deliberately retrying. Neither timeout nor a failed lock attempt authorizes a
partial mutation. Broader console reconciliation remains a separate UX milestone.

Independent three/five-reader pools cover bounded writer failure and recovery. This does
not establish writer fairness, multi-host partition handling, throughput, a production
latency SLO, or an HTTP body-read deadline. Fair coordination, sanitized
operational metrics and load benchmarks remain follow-ups.

## Testing

Run the focused mutation and policy regressions with:

```sh
cargo test --locked -p permesi --lib mutation_deadlines -- --nocapture
cargo test --locked -p permesi --lib mutation_policy
```

The PostgreSQL regressions cover the write routes under lock contention
and pool exhaustion, and `BEGIN`-acknowledgement cancellation through a loopback relay.
Note that `service_utils::database::begin` relies on SQLx 0.9's
doc-hidden owned-connection transaction constructor; verify the `BEGIN` cancellation
regression whenever upgrading SQLx.
