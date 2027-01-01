# PostgreSQL with Patroni

Permesi and Genesis work on a PostgreSQL 19 cluster that [Patroni](https://patroni.readthedocs.io/) manages. They need one address
that always leads to the leader, here HAProxy. This page says only what differs from [Setup](../SETUP.md). It was tested on
Debian 13 with three database servers in containers, Patroni 5.0 and `pg_cron` 1.6.8.

## Settings of the cluster

Patroni writes `postgresql.conf`, `pg_hba.conf` and `pg_ident.conf` itself. What you add there by hand is gone after the next restart.

1. Install the same packages on every server: `postgresql-19`, `postgresql-19-cron` and `patroni`. On Red Hat also
   `postgresql19-contrib`, which has `citext`. Use the same port, socket directory and file paths everywhere.
2. Create the cluster with the encoding `UTF8`. On Debian, put `initdb_options = '--encoding=UTF8 --locale=C.UTF-8'` into
   `/etc/postgresql-common/createcluster.conf` on every server before the first start.
3. Give every server a certificate that contains **the name of the HAProxy address**, because all clients check that name.
4. Put the settings into the configuration that all servers share. Save this with your network and paths, and apply it with
   `patronictl -c <config> edit-config --apply <file>`. Each list replaces the old one, so keep other lines that you need:

   ```yaml
   postgresql:
     parameters:
       ssl: 'on'
       ssl_cert_file: /etc/postgresql/tls/server.pem
       ssl_key_file: /etc/postgresql/tls/server.key
       password_expiration_warning_threshold: 0
       shared_preload_libraries: pg_cron
       cron.database_name: postgres
       cron.use_background_workers: 'on'
       cron.max_running_jobs: 4
       max_worker_processes: 20
     pg_ident:
     - cronmap postgres openbao_permesi
     - cronmap postgres openbao_genesis
     pg_hba:
     - local permesi,permesi_aside openbao_permesi peer map=cronmap
     - local genesis,genesis_aside openbao_genesis peer map=cronmap
     - local all all peer
     - hostssl all all 192.0.2.0/24 scram-sha-256
     - local replication all peer
     - hostssl replication replicator 192.0.2.0/24 scram-sha-256
   ```

   `max_worker_processes` counts only here; Patroni ignores it in the file of a single server. PostgreSQL sees the address of
   HAProxy instead of the client's.
5. Restart the standbys, then the leader: `patronictl -c <config> restart <cluster> --role replica`, then `--role primary`.
   `patronictl list` shows who still needs it.
6. Set up the databases as in [Setup](../SETUP.md#3-database-configuration-postgres-19), through the address of HAProxy. The
   standbys get everything from the leader, also the jobs.

## HAProxy

**Use HAProxy 3.2 or later.** Version 3.0.11 of Debian 13 has an error: connections that are just being made when a server is marked as down
never end. OpenBao then waits for more than a minute, and they fill up `maxconn`. The project has
[newer packages for Debian](https://haproxy.debian.net/).

```text
listen postgres
    mode tcp
    bind 192.0.2.10:5432
    retries 2
    timeout connect 4s
    timeout check 2s
    timeout client 30m
    timeout server 30m
    option httpchk OPTIONS /primary
    http-check expect status 200
    option clitcpka
    option srvtcpka
    default-server inter 2s fastinter 1s downinter 1s fall 2 rise 1 on-marked-down shutdown-sessions
    server db1 192.0.2.11:5432 check port 8008
    server db2 192.0.2.12:5432 check port 8008
    server db3 192.0.2.13:5432 check port 8008
```

Keep `on-marked-down shutdown-sessions` and the quick checks. Until HAProxy notices a change, connections go to the old leader, which is a standby
now. Permesi and Genesis don't use such a connection: they close it and connect again until they reach the new leader. Until then requests wait
up to `--db-acquire-timeout-ms` and fail, [`/ready` answers `503`](#what-ready-shows), and the log says `PostgreSQL takes no changes`. Set `maxconn` above the sum of all connections: 10 for
each replica of a service by default, and those of OpenBao. A single HAProxy is a weak point; run two with a shared address.

Everything uses this address: both services, OpenBao (`DB_HOST` for the OpenTofu module) and the upgrade. With the Helm charts, put it into
`database.dsn` of both, and into `schemaUpgrade.database.host`:

```text
postgres://db.example.com:5432/permesi?sslmode=verify-full&sslrootcert=/path/to/ca.pem
```

## Daily cleanup

Use `pg_cron` with `cron.use_background_workers: 'on'`, as above. It needs no login, and `cron.host` has no effect. The way with
`cron.host` in [Setup](../SETUP.md#pg_cron-setup-one-time) works too. **With the Helm charts, leave `cleanup.enabled` off** in both.

The jobs run only on the leader, and after a change only on the new one. A run that the change interrupts is undone and shows as `failed`. If there
is no leader in the minute of a job, it is left out. Neither is repeated; the next night does the work.

## When the leader changes

- **Planned** (`patronictl switchover`): changes fail for about 3 seconds. **Server lost:** about 30 seconds, most of it Patroni's `ttl`.
  Permesi and Genesis continue without a restart. An application gets `503` from `/token` and may try again with the same refresh token.
  That nearly always works; otherwise the user signs in again.
- **Without synchronous replication the last changes can be lost**, although people got an answer. Then the newest refresh token is
  unknown and its user signs in again, but a used token or code counts again, and an ended session is back. If a new login of OpenBao is
  lost, the service stops and needs a restart, which systemd and Kubernetes do.
- So set `synchronous_mode: true` in the shared configuration. If the synchronous standby dies, changes wait about 9 seconds and nothing
  is lost. If the leader dies when no standby was in step, Patroni waits for it instead of losing data. To go on without it, choose
  a standby with `patronictl failover`, then end all sign-ins with [`after_restore.sql`](backup-recovery.md#restoring).
- Turn on Patroni's [watchdog](https://patroni.readthedocs.io/en/latest/watchdog.html). If Patroni hangs, the old leader can otherwise still be changed,
  and its `pg_cron` goes on, until Patroni answers again.

### What `/ready` shows

`/ready` answers `503` within about 10 seconds when the database takes no changes, and `200` within about 10 seconds after it does
again. `/live` stays `200`, so nothing restarts a service because of it. Use `/live`, never `/ready` or `/health`, to decide about a restart.

All replicas use the same database, so all of them become unready together. Give the check some patience, so that a short change of the
leader doesn't take every replica away at once. The Helm charts do: a replica gets no more requests after six failed checks, about a
minute. A planned change or a lost server is over before that.

## Upgrade and restore

[Upgrade](../SETUP.md#upgrading-the-database) through HAProxy or with the [peer login](../SETUP.md#log-in-as-the-owner) **on the leader**. The lines for it are in the settings
above. `patronictl pause` is not needed. If the leader changes meanwhile, nothing of the upgrade stays; repeat it. The Job of the Helm
chart does that itself, up to three times.

[Restore the dumps](backup-recovery.md#restoring) through HAProxy too. In a new cluster the roles of Patroni exist already. Leave them out, or
the command stops; use the names from your Patroni configuration:

```sh
grep -vE '^(CREATE|ALTER) ROLE (postgres|replicator|rewind)[ ;]' roles.sql | psql -X -v ON_ERROR_STOP=1 -d postgres
```
