# Setup & Deployment Guide

Use [`just start`](README.md#quick-start-full-local-stack) for local development.
This guide describes a fresh deployment rehearsal with matching application
images, PostgreSQL 19, and OpenBao. For Kubernetes, use the
[Helm candidate procedure](https://github.com/permesi/permesi-helm/blob/sandbox/docs/install-guide.md#qualifying-candidate-application-images).

1. Provision an empty PostgreSQL cluster, OpenBao, an SMTP relay, and HTTPS
   origins for the services and browser.
2. Run [`00_init.sql`](#3-database-configuration-postgres-19) with two distinct
   owner passwords. It creates the schemas and verifies grants. The services
   expect that schema to exist when they start. They do not run migrations.
   For an incompatible prototype schema, initialize a fresh database.
   [Create the frontend’s Genesis client](#register-the-frontend-with-genesis)
   while the bootstrap owner credentials are available.
3. [Provision OpenBao](#4-openbao-configuration-opentofu) with OpenTofu. It needs
   the database roles from the previous step.
   [Initialize admission authority](#initialize-admission-authority) and [provision the mail key ring](#c2-provision-the-mail-records) before
   starting the services.
4. Configure and start Genesis, Permesi, and the web console from the same
   application revision. Use the [service settings](#5-service-configuration)
   and [frontend guide](#6-frontend-deployment) for URLs and TLS. Check
   `/ready` on the HTTPS origin of each service before testing signup.
5. Verify a signup, then
   [claim the first operator](#7-initial-platform-bootstrap) from that account.

![Fresh deployment from dependencies through the first operator](docs/diagrams/fresh-install.svg)

[Diagram source](docs/diagrams/fresh-install.d2)

## 1. Prerequisites

- **Postgres 19**: The primary data store.
- **OpenBao**: Used for secret storage and cryptographic operations (Transit engine).
- **OpenTofu** (1.11 or later; 1.13 is tested): Required to provision and configure the OpenBao instance.
- **SMTP relay.** Permesi requires SMTP configuration for verification mail. The
  local stack uses Mailpit. For other environments, use a relay with verified
  TLS and provision the outbox key ring in OpenBao. See [registration and
  delivery setup](docs/registration-security.md).
- **Container Runtime**: Podman, to run the pre-built service images.
- **Web Server**: (Nginx, HAProxy, or similar) To serve the static frontend assets. On Red Hat, Rocky and Alma, SELinux
  keeps nginx from reaching the services behind it until you run `sudo setsebool -P httpd_can_network_connect 1`.

---

## 2. Artifacts & Images

Permesi publishes container images and build artifacts for testing deployments.

- **Genesis Service**: `ghcr.io/permesi/genesis` ([Package Info](https://github.com/orgs/permesi/packages/container/package/genesis))
- **Permesi Service**: `ghcr.io/permesi/permesi` ([Package Info](https://github.com/orgs/permesi/packages/container/package/permesi))
- **Frontend (Web Console)**:
  - Container image: `ghcr.io/permesi/web`
  - Static artifact: `permesi-web-dist-[version].tar.gz` from the [Latest Releases](https://github.com/permesi/permesi/releases).
- **Packages for servers with systemd**: `.deb` and `.rpm` for both services, for x86_64 and ARM, from the same
  releases page.

Check a downloaded package before you install it. The RPM files carry no signature of their own, so `gh` is what
proves where they come from:

```sh
gh attestation verify permesi-VERSION-1.x86_64.rpm --repo permesi/permesi \
  --signer-workflow permesi/permesi/.github/workflows/release.yml

sudo dnf install ./permesi-VERSION-1.x86_64.rpm    # Red Hat, Rocky, Alma, Fedora
sudo apt install ./permesi_VERSION_amd64.deb       # Debian, Ubuntu
```

The package creates the system user `permesi` and the directory `/etc/permesi`, and does not start anything. The
service also needs the settings from `/usr/share/doc/permesi/permesi.env.example` and an
[OpenBao Agent](openbao/contrib/opentofu/README.md#4-pki-bootstrap-and-openbao-agent-cert-auth), for which the same
directory has examples. Genesis works the same way. An update does not restart a service: apply the SQL of the new
version first when its release notes ask for it.

---

## 3. Database Configuration (Postgres 19)

To run another Permesi and Genesis on servers that already have one, read [A second instance](docs/second-instance.md) first.

Permesi requires a Postgres 19 instance. You can find the initialization and service schemas in the repository under `db/sql/`. On Red Hat, Rocky and Alma also install `postgresql19-contrib`, which has the extension `citext`.

Create the server or its databases with the encoding `UTF8` (`SHOW server_encoding`). A cluster made with `LC_ALL=C` gets `SQL_ASCII`, which counts bytes instead of characters and refuses some names that are not plain ASCII.

PostgreSQL 19 warns at login when a role's password expires within `password_expiration_warning_threshold` (7 days by default). OpenBao creates the services' database users with a `VALID UNTIL` only hours ahead, so every new pooled connection would log that warning. Set `password_expiration_warning_threshold = 0` in `postgresql.conf` on servers the services connect to with password authentication.

1.  **Bootstrap the databases and roles**: `db/sql/00_init.sql` is the only production entrypoint, and you run it unchanged. It creates the `genesis` and `permesi` databases, the OpenBao root roles (`openbao_permesi`, `openbao_genesis`) and the runtime roles (`permesi_runtime`, `genesis_runtime`), then applies both service schemas and the permission verifier itself, so there are no separate schema scripts to run. It loads no test data, and Genesis has no client afterwards. There's no default password either: the two owner passwords come from `PERMESI_DB_OWNER_PASSWORD` and `GENESIS_DB_OWNER_PASSWORD`, and the script rejects missing, empty, equal or placeholder values before it changes anything. The [database SQL README](db/sql/README.md#bootstrapping) covers the ownership checks and rerun rules.

    The script reconnects to each service database over the same TCP connection settings, first as the administrator and then as that database's owner. libpq therefore needs a mode-0600 passfile with three entries: the administrator, `openbao_permesi` on `permesi` and `openbao_genesis` on `genesis`. The snippet below builds that file inside a Bash subshell, points libpq at it alone, runs the bootstrap and deletes only its own temporary directory on exit, failure, hangup, interrupt or termination. The administrator password never leaves that subshell and nothing is left to clean up.

    Start by putting the two owner passwords in your shell. Generate them explicitly here, or inject them from your secret manager so they reach the environment without appearing on a command line. Switch shell tracing off first (or use a shell that never traces), because a traced assignment prints its value:

    ```bash
    set +x
    PERMESI_DB_OWNER_PASSWORD=$(openssl rand -hex 32)
    GENESIS_DB_OWNER_PASSWORD=$(openssl rand -hex 32)
    ```

    Store the pair in your secret manager (through stdin, never as an argument and never echoed). Section 4 needs the same two values, and a rerun needs the originals. The snippet refuses to start without them. Then run it from the repository root, after editing the first line for your server:

    ```bash
    DB_HOST=db.internal DB_PORT=5432 DB_CA=/etc/permesi/db-ca.pem DB_ADMIN=postgres
    (
      set +x -eu
      umask 077
      for v in $(compgen -v PG); do unset "$v"; done
      export PGHOST=$DB_HOST PGPORT=$DB_PORT PGSSLMODE=verify-full PGSSLROOTCERT=$DB_CA PGCONNECT_TIMEOUT=10
      : "${PERMESI_DB_OWNER_PASSWORD:?set both owner passwords first}"
      : "${GENESIS_DB_OWNER_PASSWORD:?set both owner passwords first}"
      export PERMESI_DB_OWNER_PASSWORD GENESIS_DB_OWNER_PASSWORD
      [ -f db/sql/00_init.sql ] || { echo 'run this from the repository root' >&2; exit 2; }
      entry() {
        local out= x
        for x in "$@"; do
          case $x in '' | *$'\n'* | *$'\r'*) echo 'empty or multi-line passfile field' >&2; exit 2 ;; esac
          x=${x//\\/\\\\}; out+=${out:+:}${x//:/\\:}
        done
        printf '%s\n' "$out"
      }
      d=
      trap '[ -z "$d" ] || rm -rf -- "$d"' EXIT
      trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
      unset ADMIN_PW
      IFS= read -rsp 'Administrator password: ' ADMIN_PW; echo >&2
      d=$(mktemp -d)
      export PGPASSFILE=$d/pgpass
      {
        entry "$PGHOST" "$PGPORT" '*' "$DB_ADMIN" "$ADMIN_PW"
        entry "$PGHOST" "$PGPORT" permesi openbao_permesi "$PERMESI_DB_OWNER_PASSWORD"
        entry "$PGHOST" "$PGPORT" genesis openbao_genesis "$GENESIS_DB_OWNER_PASSWORD"
      } > "$PGPASSFILE"
      unset ADMIN_PW
      psql -X --no-password -U "$DB_ADMIN" -d postgres -f db/sql/00_init.sql
    )
    status=$?; [ "$status" -eq 0 ] && echo 'bootstrap finished' || { echo "bootstrap FAILED with status $status, see the error above" >&2; false; }
    ```

    The snippet keeps shell tracing off, clears inherited PostgreSQL connection
    settings, and deletes the temporary passfile when the subshell exits. It
    returns a nonzero status on failure.

    The SQL creates missing databases and roles and rejects an unsupported
    layout. Reapplying the bootstrap requires the current owner credentials
    and does not rotate them. If OpenBao rotated those credentials after the
    first apply, follow your credential recovery procedure before rerunning.

2.  **Connectivity.** Configure each service with a URL for its database.
    OpenBao supplies the runtime login, so leave the username and password
    out of the URL. Use verified TLS for remote PostgreSQL, as in this example.

    ```text
    postgres://db.internal:5432/permesi?sslmode=verify-full&sslrootcert=/etc/permesi/db-ca.pem
    ```

    Use the `genesis` database in the Genesis URL. Supported query parameters
    include `sslmode`, `sslrootcert`, `sslcert`, `sslkey`, `host`, `hostaddr`,
    `port`, `dbname`, `application_name`, `options` and
    `statement-cache-capacity`. The services reject `connect_timeout`, `user`
    and `password` in the query.

3.  **Load pg_cron jobs** (see the pg_cron setup section below, or
    [Daily cleanup without pg_cron](#daily-cleanup-without-pg_cron)):

    ```sh
    psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/cron_jobs.sql
    ```

4.  **Verify the setup**:

    ```sh
    psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/check.sql
    ```

    This reads system catalogs only and works at any time, also after OpenBao has rotated the owner
    passwords. On the first install, run steps 3 and 4 in the subshell of step 1, after the bootstrap
    `psql` command. The temporary passfile is still there, so the owners can sign in for the full check,
    which includes the recorded schema revision:

    ```sh
    psql -X --no-password -U "$DB_ADMIN" -d postgres -v ON_ERROR_STOP=1 -f db/sql/cron_jobs.sql
    psql -X --no-password -U "$DB_ADMIN" -d postgres -v ON_ERROR_STOP=1 -v owner_login=1 -f db/sql/check.sql
    ```

5.  **Verify OpenBao DB connectivity** (after OpenTofu applies):

    ```sh
    export BAO_ADDR="https://openbao.example.com:8200"
    export BAO_TOKEN="your-root-token"
    bao read database/creds/permesi
    bao read database/creds/genesis
    ```

    These reads are safe in production; they only request short-lived credentials.

### Register the frontend with Genesis

For the first install, run this immediately after the bootstrap `psql`
command inside the same subshell. It connects as the Genesis owner using the
temporary passfile and verified TLS settings.

```bash
psql -X --no-password -v ON_ERROR_STOP=1 -U openbao_genesis -d genesis <<'SQL'
INSERT INTO public.clients (name, is_reserved)
VALUES ('Permesi web', false)
RETURNING uuid;
SQL
```

Run the insert once per frontend and environment; environments don't share an ID. Set the returned UUID as `client_id` in the
[`config.js`](apps/web/README.md#settings-of-an-instance) of the web app and keep it for later releases. The disposable local
stack configures its own test client.

### Web application and server versions

Use the web application and the server of the same release; only this pair is tested. Update both while visitors are
kept out, in the order of [the upgrade](#upgrading-the-database), and ask people to reload pages that were open.

Since 0.7.3 an [admission token can name its purpose](docs/registration-security.md#admission-tokens), and since 0.7.4 it
has to. So Genesis and a web application of 0.7.2 or older do not work with this version at all.

The web application compares both versions when a page is loaded. If the server is older, or is 0.7.1 or
older and reports no version, every page says so. **System status**, at `/health` of the web application,
shows both versions and both commits. Builds between two releases have the same version, so compare their
commits there. The Helm charts deploy both from one release.

### Upgrading the database

One supported way exists: an offline upgrade with Permesi and Genesis stopped. You can come from any
release since 0.7.0 and skip the ones in between. `db/sql/upgrade_permesi.sql` and
`db/sql/upgrade_genesis.sql` each recognize the schema of their database, upgrade it and check the
result. Use the `db/sql` directory of the version you are about to install. `00_init.sql` is for a new
installation and refuses an older database.

| Permesi schema found | Result |
| --- | --- |
| revisions 3 to 11, from 0.7.0 through 0.7.8 | upgraded to revision 12 without data loss |
| revision 12, which this version creates | applied again without data loss |
| 0.6 or older, newer, unknown, or not Permesi | refused, unchanged |

0.7.0 starts on an empty database. A database of 0.6 cannot be upgraded.

| Genesis schema found | Result |
| --- | --- |
| no revision, with the tables of 0.7.0 and 0.7.1 | upgraded to revision 1; nothing is lost |
| revision 1, which 0.7.2 and later versions create | applied again; nothing is lost |
| a column missing or different, a newer revision, or not Genesis | refused, unchanged |

**Some versions need more than these steps.** Look up yours in
[What an upgrade needs from your version](docs/upgrade-by-version.md) before you start.

To upgrade:

1. Optional: turn user images off in the console. The backup holds no image files, and a replaced image is
   deleted from the bucket. So if you go back, images that people replaced since the backup are missing.
   Nobody can replace one while all replicas are stopped; this step only covers the time from the start of the
   new version until you decide to keep it. It doesn't cover everything: people can still delete their image or
   account. A copy of the bucket, made in step 4, does.
2. Pause everything that could use the databases or start the services again: the daily cleanup, a
   supervisor, an autoscaler, and tools such as Flux or Argo CD. Write down what was active; only that is
   started again later. For `pg_cron`, as the administrator in the database `postgres`, with the names of
   your databases:

   ```sql
   SELECT jobid, jobname, database FROM cron.job WHERE active AND database IN ('permesi', 'genesis');
   SELECT cron.alter_job(jobid, active := false) FROM cron.job
   WHERE active AND database IN ('permesi', 'genesis');
   ```

   Set `suspend: true` on a Kubernetes CronJob. Turn off the entries of any other scheduler. Pause
   `openbao/prune_transit_versions.sh` too, until you are sure that you don't [go back](#going-back).
3. Keep visitors out, for example with a maintenance page at your proxy, until step 7. Stop every Permesi
   and Genesis replica. A paused job that already runs goes on, so wait until this shows nothing but idle
   connections of OpenBao:

   ```sql
   SELECT datname, usename, application_name, state, query_start FROM pg_stat_activity
   WHERE datname IN ('permesi', 'genesis') AND pid <> pg_backend_pid();
   ```

   Also check that no Job of a CronJob is still running.
4. Back up both databases, the roles and OpenBao, and try the backup: restore it on another server as in
   [backup and recovery](docs/backup-recovery.md#on-new-servers). A backup that was never
   restored may be none. If you use user images, copy the bucket too.
5. Run each upgrade as the role that owns the tables, with its password in a `PGPASSFILE`. If OpenBao replaced the
   passwords, nobody knows them: [log in as the owner](#log-in-as-the-owner) in another way, and run these two scripts there.

   ```sh
   psql -X -w "host=<host> port=<port> dbname=permesi user=openbao_permesi sslmode=verify-full" \
     -f db/sql/upgrade_permesi.sql
   psql -X -w "host=<host> port=<port> dbname=genesis user=openbao_genesis sslmode=verify-full" \
     -f db/sql/upgrade_genesis.sql
   ```

   First [try it](#try-the-upgrade-first) on a restored copy.

   A [second instance](docs/second-instance.md) uses its own databases and owners, here and in the
   queries above. They end with `The Permesi database is up to date.` and `The Genesis database is up to
   date.`, and exit code 0.
6. Start the new version of Genesis and Permesi, then publish its web application. See
   [web application and server versions](#web-application-and-server-versions). With the packages, install both files
   with `apt install ./*.deb` or `dnf install ./*.rpm`. That doesn't start stopped services, so run
   `systemctl start genesis.service permesi.service` afterwards.
7. Sign in yourself while visitors are still kept out. If that works, let them in, start again what you
   wrote down in step 2, except the script for old keys. For `pg_cron`, use the numbers from there. If you
   turned user images off, leave them off until this sign-in worked and you are sure that you don't go back.

   ```sql
   SELECT cron.alter_job(jobid, active := true) FROM cron.job WHERE jobid IN (<numbers>);
   ```

If something fails on the way, keep visitors out and the jobs paused until one version works again, the new or
the old one.

Each database is upgraded on its own. Its schema and revision are committed together, after the result
was checked, so a failed upgrade leaves that database as it was. One exception: if the connection was
lost at the very end, the upgrade may be done although `psql` failed. Just repeat it, or look with
`SELECT to_regclass('public.schema_revisions')` first: a Genesis of 0.7.0 or 0.7.1 has no such table, so an
empty answer there means that it was not upgraded. Otherwise `SELECT max(revision) FROM schema_revisions`
says it. For every other failure the message says what to do:

| Message | What to do |
| --- | --- |
| `Permesi is still connected to this database`, or `Genesis is …` | stop the remaining replicas, or wait until their connections are gone |
| `This database belongs to Permesi 0.6 or older` | start with an empty database |
| `Schema revision … is newer than this script` | use the SQL files of the release that runs on this database, or a later one |
| `The schema of this database is unknown` | no release made these tables, or the table `schema_revisions` was lost; restore the backup |
| `Tables that belong to revision … are missing`, or `The schema of this database is not the one of Genesis, these columns are missing or different` | something was lost or changed by hand; restore the backup, or put back what is named. Tables and columns that you added are no problem, see below |
| `The rows … of identity_providers use the reserved beginning oidc_` | [rename them](docs/upgrade-by-version.md#a-sign-in-provider-written-by-hand) |
| `The database … has schema revision …, older than …`, or `… has no schema revision`, from `00_init.sql` | run the upgrade that the message names |
| `The database … has lost tables of …`, from `00_init.sql` | restore the backup |
| `Genesis could not store a receipt` | the rest of the message names the cause, for example a rule that you added to `tokens` |
| `The database … has schema revision …, newer than …`, from `00_init.sql` | use the SQL files of the release that runs on this database, or a later one |
| `Run the upgrade as the role that owns the Permesi tables` | connect as `openbao_permesi`, or with the login that OpenBao issues for the upgrade |
| `Run the upgrade as the role that owns the Genesis tables` | connect as `openbao_genesis` |
| `The table … is in use by process …` | something else uses this table, such as a backup. The message says who. Wait for it, or end it with `SELECT pg_terminate_backend(<process>)` as the administrator, and repeat |
| `The full trial was not started, because it could move sequences` | see [Try the upgrade first](#try-the-upgrade-first) |
| `There is no option trial`, or `The option offline belongs to a trial` | use the [scripts that try the upgrade](#try-the-upgrade-first) |
| `Another upgrade works on this database: process …` | wait until the other upgrade or `00_init.sql` is done |
| `terminating connection due to transaction timeout` | it took longer than the [time limit](#time-limit). What `psql` adds about a server that terminated abnormally means only this connection |

#### Try the upgrade first

Each upgrade has a script that tries it: `try_upgrade_permesi.sql` and `try_upgrade_genesis.sql`. They never
upgrade. The last lines say what ran: `ONLY THE FIRST CHECKS RAN` or `THIS WAS A FULL TRIAL`.

**The full trial** does the whole upgrade, checks the result and undoes it. Do it days before on a
[restored backup](docs/backup-recovery.md#on-new-servers): that tries your real data and disturbs nobody. It says from
which revision to which it goes, which tables and columns are new, and how long it took:

```sh
psql -X -w "host=<copy> port=<port> dbname=permesi user=openbao_permesi sslmode=verify-full" \
  -q -v offline=yes -f db/sql/try_upgrade_permesi.sql
```

Without `-q` you also see every step, such as `CREATE TABLE`, although a trial keeps none of them. If OpenBao replaced
the password, [log in as the owner](#log-in-as-the-owner) on the server of the copy. Its `pg_hba.conf` and `pg_ident.conf`
need the same lines for that, because a dump doesn't contain them.

`offline=yes` says that this is a copy, or that every replica of the service is stopped. Until the trial ends, nobody
else can use the tables. Never say it where the service can still run or start.

**The first checks** are what you get without that option, also if you misspell it. They find lost tables and the like,
and lock no table against the service. Your data and the new rules are not compared.

No definitions or rows change, but the statistics of PostgreSQL count what a full trial did. It doesn't start if the
database has sequences of another owner, because it could not set them back. On the copy, make `openbao_permesi` the
owner of those sequences, or of the tables that they belong to. The real upgrade doesn't need that. If you added
triggers that reach outside the database, a trial runs them as well.

A trial and an upgrade don't prove everything. They try the daily cleanup on empty copies of its tables: not on
your rows, with your triggers, or with the references between tables. So they don't say either how long the cleanup takes.

With 1 million users and as many sessions, sign-ins and consents, and 3 million tokens, the upgrade from 0.7.0
took 2 to 4 seconds on our test server, and a dump of that database one minute. So the backup decides how long the
services are down. Yours depends on your disks.

#### Time limit

The upgrade ends and undoes everything after 10 minutes, because a login from OpenBao lasts 15. For a very large
database add, for example, `-v time_limit=30min`; `0` means no limit. Then use a login that lasts longer, such as
the [one on the server](#log-in-as-the-owner).

**Put your own tables into a schema or a database of their own.** The service can read every table in the schema
`public` of the Permesi database that belongs to the same owner, also one that you added. The upgrade and
`00_init.sql` give it that right.

#### If only one of the two upgrades worked

Keep both services stopped, fix the cause and repeat only the one that failed. Repeating both does no
harm. If you cannot fix it now:

- **Permesi failed, Genesis worked.** The Permesi database is unchanged. Start the old version of both
  services. The tables that Genesis uses have not changed since 0.7.0, so the old Genesis runs on them.
- **Genesis failed, Permesi worked.** Do not start the old Permesi on the new database: it would start, but
  nobody tested that. [Go back](#going-back) with the Permesi database only.

Start the old version with its old settings and its web application, sign in, and only then let visitors in
and start again what you paused.

#### Going back

Installing an older version without restoring is not supported. The databases, the programs, the web application
and their settings go back together, with the copy of the image bucket if you use one, and everything since the backup is
lost. Follow
[the order of a restore](docs/backup-recovery.md#restoring) from its first step; it also says what stays in
OpenBao and how to spare other instances on the same servers.

#### Log in as the owner

After `bao write -f database/rotate-root/…` only OpenBao knows the passwords of `openbao_permesi` and
`openbao_genesis`. Here is how to log in without them. **Which script to run is said where you come from**: in the
commands below, put its name where it says `<script>`. Keep Permesi and Genesis stopped until you are done.

**On the database server**, without any password. The system user `postgres` may log in as the owners through the
Unix socket. Put these lines in once. If you have the ones for `pg_cron` already, only add the names with `_aside`,
which [going back](docs/backup-recovery.md#in-place) needs:

```text
# at the end of pg_ident.conf
cronmap  postgres  openbao_permesi
cronmap  postgres  openbao_genesis

# in pg_hba.conf, before the other lines that start with "local"
local  permesi,permesi_aside  openbao_permesi  peer  map=cronmap
local  genesis,genesis_aside  openbao_genesis  peer  map=cronmap
```

`SHOW ident_file` and `SHOW hba_file` name the files. A reload is enough:
`sudo -u postgres psql -c 'SELECT pg_reload_conf()'`. Then, in the directory of the release, copy the scripts to a new
place that `postgres` can read, and run the one you need. For Genesis use `openbao_genesis` and `genesis`:

```sh
SQL=$(sudo -u postgres mktemp -d) && sudo cp -r db/sql/. "$SQL" && sudo chown -R postgres "$SQL"
sudo -u postgres psql -X -U openbao_permesi -d permesi -f "$SQL/<script>"
```

**Without access to the server**, for example with a managed database, use a temporary password. Do this once for
`openbao_permesi` with `permesi`, and once for `openbao_genesis` with `genesis`:

1. Check that you reach the right OpenBao and may do the later steps. A
   [second instance](docs/second-instance.md) also needs `BAO_NAMESPACE`. The first command must show this server and the
   owner. Its `connection_url` ends with the database `permesi` for Permesi, and with `postgres` for Genesis. The other
   two must show `root`, or a list with `update`. Otherwise stop here:

   ```sh
   bao read database/config/permesi
   bao token capabilities database/config/permesi
   bao token capabilities database/rotate-root/permesi
   ```

2. As the administrator, in the database `postgres`. `\password` asks for the new one. Keep it until step 5 is done:

   ```sql
   SET password_encryption = 'scram-sha-256';
   \password openbao_permesi
   ```

3. Tell OpenBao right away. Its other settings stay:

   ```bash
   IFS= read -rsp 'Temporary password: ' NEW; echo
   printf '%s' "$NEW" | bao write database/config/permesi password=-
   unset NEW
   ```

   **If this fails**, OpenBao can't issue logins for now. Keep the password, fix the cause and repeat this step.
4. Run the script with that password.
5. Let OpenBao replace it with one that only it knows, and check that it can still issue a login:

   ```sh
   bao write -f database/rotate-root/permesi
   bao read -field=username database/creds/permesi
   ```

   If the first command fails, the temporary password still works. Repeat it before you start the services.

**On Kubernetes**, OpenBao can also issue a login for the database of Permesi, as follows. After a restore it works
only if the backup was made after `separate_owner.sql`.

An older version is a risk of its own for applications that [ask for a new sign-in](docs/step-up.md#older-versions). It starts on
the new schema, but gives them a time that is no proof. Never let one run beside the new version, not even for a moment. Before you go back, tell
the operators of these applications to turn off whatever needs a new sign-in there.

#### Upgrade with a login that OpenBao issues

The tables of Permesi can belong to a role of their own, for which OpenBao issues a login that lasts 15
minutes. The Helm chart has a [Job](https://github.com/permesi/permesi-helm/blob/main/docs/install-guide.md#75-upgrade-the-database-with-a-job)
that uses it. This covers the database of Permesi only; Genesis is upgraded as above.

1. Take a backup and run `separate_owner.sql` once, as the database administrator. Permesi may keep
   running. The tables then belong to `permesi_schema_owner`, a role without a login:

   ```sh
   psql -X -w "host=<host> dbname=permesi user=postgres sslmode=verify-full" -f db/sql/separate_owner.sql
   ```

   If you used this script from 0.7.5 or older, run the one of 0.7.6 once more. It also checks that
   nobody else holds the role, and says how to take it away from them.

2. Set [`permesi_kubernetes_upgrade`](openbao/contrib/opentofu/README.md#login-for-the-schema-upgrade-job)
   and apply the OpenTofu module. Only the Job's own ServiceAccount can get the login; the running
   service cannot.

`openbao_permesi` can still run the upgrade, and running `00_init.sql` again keeps the new owner. Going
back is not supported.

Both services compare the revision when they start and refuse an older one. Upgrades with old and
new replicas running together are not supported yet.

### Daily cleanup

Permesi and Genesis need a cleanup once a day. It creates the daily tables of Genesis for the next days,
drops its old ones, and deletes expired rows of Permesi. One scheduler has to run it. `pg_cron` is only one
of them; **nothing requires `pg_cron`**. If no scheduler runs the cleanup, old data stays, but sign-ins go on:
Genesis then uses its table `tokens_default`.

Choose one, never two:

| PostgreSQL | Scheduler |
| --- | --- |
| Your own server or VM | [`pg_cron`](#pg_cron-setup-one-time), with `cron.host` set to the directory of the socket |
| Your own servers with Patroni | [`pg_cron` with background workers](docs/patroni.md#daily-cleanup) |
| CloudNativePG | the [CronJobs of the Helm charts](https://github.com/permesi/permesi-helm/blob/main/docs/install-guide.md#cleanup-without-pg_cron) |
| Managed PostgreSQL | `pg_cron` if the provider has it, otherwise those CronJobs or [another scheduler](#daily-cleanup-without-pg_cron) |

The Helm charts do not install `pg_cron`, because it belongs to the PostgreSQL server. Their own CronJobs are
off until you set `cleanup.enabled`. So a new installation has no cleanup until you set up one of the two.

The official images of CloudNativePG do not contain `pg_cron`: two of its files have a license that the
project may not publish. You may still use `pg_cron`. A
[community image](https://github.com/cnpg-extensions/postgres-extensions-containers/tree/main/pg-cron) exists;
it was not tested with Permesi.

### pg_cron setup (one-time)

Permesi uses `pg_cron` for scheduled maintenance tasks when available:

- Genesis partition rollover (`genesis_tokens_rollover()` from `db/sql/partitioning.sql`)
- Permesi token cleanup (`cleanup_expired_tokens()` from `db/sql/02_permesi.sql`)
- Job registration is centralized in `db/sql/cron_jobs.sql` (run against `postgres`)

With Patroni these settings belong somewhere else, see [PostgreSQL with Patroni](docs/patroni.md).

To enable `pg_cron` (copy/paste recipe):

1. Install the extension package for your Postgres version:

```sh
# Debian/Ubuntu
sudo apt-get update
sudo apt-get install postgresql-19-cron

# Red Hat, Rocky, Alma: from the repository of the PostgreSQL project
# (https://www.postgresql.org/download/linux/redhat/)
sudo dnf install pg_cron_19
```

2. Enable `pg_cron` in `postgresql.conf` and restart Postgres (cron is centralized in the
   `postgres` database):

```
shared_preload_libraries = 'pg_cron'
cron.database_name = 'postgres'
# The directory of the Unix socket, see SHOW unix_socket_directories;
cron.host = '/var/run/postgresql'
```

   Without `cron.host` the jobs connect to `localhost` over TCP, where the `peer` rules described in
   `db/sql/cron_jobs.sql` do not apply, and every run ends with `connection failed`. Set up those rules
   in `pg_ident.conf` and `pg_hba.conf` as well.

   A job keeps the address it was created with. If you set `cron.host` when the jobs already exist, remove
   them in the database `postgres`, and create them again as in step 5:

   ```sql
   SELECT cron.unschedule(jobid) FROM cron.job
   WHERE jobname IN ('permesi_cleanup_expired_tokens', 'genesis_tokens_rollover');
   ```

3. Restart Postgres (example):

```sh
sudo systemctl restart postgresql      # Debian, Ubuntu
sudo systemctl restart postgresql-19   # Red Hat, Rocky, Alma
```

4. The bootstrap already loaded the maintenance functions (`partitioning.sql` through the
   Genesis schema and `cleanup_expired_tokens()` through the Permesi schema), so there's
   nothing to run before registering the jobs.

5. Register cron jobs from the `postgres` database:

```sh
psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/cron_jobs.sql
```

6. The jobs run shortly after midnight in the time zone `SHOW cron.timezone` prints. Look at the
   result the next day, also after you add a pair; each job should say `succeeded`:

```sql
SELECT jobname, status, return_message, start_time
FROM cron.job_run_details JOIN cron.job USING (jobid) ORDER BY start_time DESC LIMIT 10;
```

### Daily cleanup without pg_cron

A PostgreSQL without `pg_cron`, for example CloudNativePG or a managed one, needs another scheduler. Use either
`pg_cron` or the other scheduler, never both.

Run `cleanup_role.sql` once in each database, as the administrator:

```sh
psql "postgres://<admin>@<host>:5432/permesi" -f db/sql/cleanup_role.sql
psql "postgres://<admin>@<host>:5432/genesis" -f db/sql/cleanup_role.sql
```

It creates the function `daily_cleanup()`, which does the same as the job of `pg_cron`, and the roles
`permesi_cleanup` and `genesis_cleanup`, which may call it and do nothing else. Give your job a login with
that role. Once a day, soon after midnight UTC, it runs this in both databases:

```sql
SELECT public.daily_cleanup();
```

It fails if another cleanup of Genesis is still running. Genesis creates the tables of the next two days with its call. If the job stops, old data stays, but
sign-ins go on as long as the table `tokens_default` exists. Make sure that you notice a failed run.

From then on use the SQL files of this version or a later one. An older `00_init.sql` does not know the
roles and stops with `OpenBao database owner has unexpected role memberships`. If `cleanup_role.sql` says
that somebody else holds a role or that it has other rights, the name was already in use: look at that role
with `\du+`, drop it if nothing needs it, and run the script again.

On Kubernetes the Helm charts have a CronJob for each service. It fetches a login that lasts minutes from
OpenBao; see [Logins for the cleanup CronJobs](openbao/contrib/opentofu/README.md#logins-for-the-cleanup-cronjobs).

`check.sql` expects the jobs of `pg_cron`. Tell it when something else runs the cleanup:

```sh
psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -v external_cleanup=1 -f db/sql/check.sql
```

For a one-off cleanup in Permesi, run `db/sql/maintenance.sql` against the `permesi` database.

### Reset / Uninstall (dev/test only)

If you need to remove everything created by the bootstrap SQL (databases, schemas, roles),
run the reset script against the `postgres` database as a superuser:

```sh
psql "postgres://<admin>@<host>:5432/postgres" -v ON_ERROR_STOP=1 -f db/sql/reset_all.sql
```

This terminates active connections, drops the `genesis` and `permesi` databases, and removes
the OpenBao root and runtime roles. It does not touch a [second instance](docs/second-instance.md). It is destructive and cannot be undone.

---

## 4. OpenBao Configuration (OpenTofu)

OpenBao is central to the security of the stack. We provide an **OpenTofu** module in `openbao/contrib/opentofu` that automates the setup of secret engines, transit keys, policies, cert-auth roles, and the OpenBao-managed PKI hierarchy for future service certificates. It is the recommended way to keep the configuration consistent, reproducible, and easy to maintain.

The module writes its state only encrypted. The data key comes from a Transit key on the same OpenBao, `transit/opentofu/keys/permesi-state`, which the module cannot manage itself, so create it once before the first apply. The PostgreSQL root passwords are write-only: they reach OpenBao but never the state or a saved plan.

### Running OpenTofu
```bash
cd openbao/contrib/opentofu
# The API-compatible hashicorp/vault provider reads VAULT_*; the state key provider reads BAO_*.
export VAULT_ADDR="https://openbao.example.com:8200" VAULT_TOKEN="your-root-token"
export BAO_ADDR="$VAULT_ADDR" BAO_TOKEN="$VAULT_TOKEN"
bao secrets enable -path=transit/opentofu transit
bao write -f transit/opentofu/keys/permesi-state type=aes256-gcm96
tofu init -lockfile=readonly
```

The apply takes the database target, `database_sslmode` and the two owner passwords from `TF_VAR_*`, which is the lowest-precedence input. A `terraform.tfvars` or `*.auto.tfvars` file, a `-var` or `-var-file` argument, or arguments injected through `TF_CLI_ARGS` and `TF_CLI_ARGS_apply` all outrank it, and a stray one could silently replace the host or move `database_sslmode` away from `verify-full`. The snippet therefore refuses to run if any of those files or variables is present, and it refuses `TF_LOG*` too, because debug logging can capture provider traffic. It reserves every database input for itself: any inherited `TF_VAR_*` is refused, except the nonsecret settings named in the snippet: the `pki_*` inputs, the DNS names, the addresses for the renewal of bootstrap certificates, the AppRole switch, the Kubernetes auth roles and the name of a [second instance](docs/second-instance.md). The module's PKI URLs default to `*.example.invalid` placeholders, so for a real deployment export `TF_VAR_pki_root_issuing_certificates_url`, `TF_VAR_pki_root_crl_distribution_points_url`, `TF_VAR_pki_int_issuing_certificates_url` and `TF_VAR_pki_int_crl_distribution_points_url` with your reviewed values (and any other `pki_*` input you need to change) before running it. The DNS names default to the development ones, so also export `TF_VAR_permesi_dns_sans` and `TF_VAR_genesis_dns_sans`, for example `'["auth.example.com"]'`. For Agents on Kubernetes, add the [Kubernetes auth role inputs](openbao/contrib/opentofu/README.md#kubernetes-auth-roles-for-the-agent). If nothing of Permesi logs in with AppRole, or this OpenBao already has an `approle` mount for something else, export `TF_VAR_enable_approle=false` as described in [Running without AppRole](openbao/contrib/opentofu/README.md#running-without-approle). This path takes no variable file, because a file would outrank everything the snippet protects. The snippet switches tracing off first and exports the passwords only inside its own subshell. It reads `DB_HOST` and `DB_PORT` from the shell where you ran section 3 and refuses to run if either is unset or empty; it never sets them itself.

```bash
(
  set +x -eu
  for v in $(compgen -e); do
    case $v in
      TF_VAR_pki_* | TF_VAR_permesi_dns_sans | TF_VAR_genesis_dns_sans) ;;
      TF_VAR_instance | TF_VAR_enable_approle | TF_VAR_kubernetes_auth_mount | TF_VAR_kubernetes_auth_audience) ;;
      TF_VAR_permesi_bootstrap_renewal_cidrs | TF_VAR_genesis_bootstrap_renewal_cidrs) ;;
      TF_VAR_permesi_kubernetes_agent | TF_VAR_genesis_kubernetes_agent) ;;
      TF_VAR_permesi_kubernetes_upgrade | TF_VAR_permesi_upgrade_seconds) ;;
      TF_CLI_ARGS* | TF_LOG* | TF_VAR_*) echo "unset $v first: it can override the reviewed inputs" >&2; exit 2 ;;
    esac
  done
  for f in terraform.tfvars terraform.tfvars.json *.auto.tfvars *.auto.tfvars.json; do
    [ ! -e "$f" ] || { echo "move $f away: it outranks the TF_VAR_* inputs" >&2; exit 2; }
  done
  : "${DB_HOST:?set DB_HOST and DB_PORT as in section 3 first}"
  : "${DB_PORT:?set DB_HOST and DB_PORT as in section 3 first}"
  : "${PERMESI_DB_OWNER_PASSWORD:?set both owner passwords first}"
  : "${GENESIS_DB_OWNER_PASSWORD:?set both owner passwords first}"
  export TF_VAR_database_host=$DB_HOST TF_VAR_database_port=$DB_PORT TF_VAR_database_sslmode=verify-full
  export TF_VAR_permesi_database_password=$PERMESI_DB_OWNER_PASSWORD
  export TF_VAR_genesis_database_password=$GENESIS_DB_OWNER_PASSWORD
  tofu apply
)
status=$?; [ "$status" -eq 0 ] && echo 'apply finished' || { echo "apply FAILED or was refused with status $status, see the error above" >&2; false; }
```

OpenBao must trust the database CA for `verify-full`. The passwords are the very pair `00_init.sql` used, so OpenBao can log in as `openbao_permesi` and `openbao_genesis`. They reach OpenBao but never the state or a saved plan. After the first apply, rotate them with `bao write -f database/rotate-root/permesi` and `.../genesis`, then drop them from your shell:

```bash
unset PERMESI_DB_OWNER_PASSWORD GENESIS_DB_OWNER_PASSWORD
```

The provider lock file is committed, so `-lockfile=readonly` installs exactly the reviewed provider builds. Losing the Transit key makes the state unreadable; it is backed up with OpenBao itself, and the module's [README](openbao/contrib/opentofu/README.md#state-encryption) covers recovery, other key providers and migrating an existing Terraform state.

Refer to [openbao/README.md](openbao/README.md) for provisioned resources and its [production readiness checklist](openbao/README.md#production-readiness-checklist) (HA failover, auto-unseal, backups/restore drills, and renewal alerts).

### OpenTofu tests
`just openbao-tofu-test` checks formatting, validates the module and runs `tofu test` against mocked providers, so the plan-time assertions on PKI, cert auth, DNS names, Kubernetes roles, the AppRole switch, database TLS, write-only passwords and quota paths need no server. `just openbao-tofu-test-live` provisions throwaway OpenBao and PostgreSQL containers from zero and checks every engine the services use, including the refusals between Permesi and Genesis, that neither service can use the state key, a re-apply after OpenBao rotates the root passwords, and an install without AppRole next to another tool's `approle` mount.

### Cert auth sanity check (CLI)

To verify cert-auth roles and TLS client material, run:

```sh
export BAO_ADDR="https://openbao.example.com:8200"
export BAO_CACERT="/etc/permesi/bootstrap/ca_cert.pem"
export BAO_CLIENT_CERT="/etc/permesi/bootstrap/cert_file.pem"
export BAO_CLIENT_KEY="/etc/permesi/bootstrap/key_file.pem"

bao login -method=cert -path=auth/cert name=permesi-agent
```

Repeat with the Genesis bootstrap certificate and the `genesis-agent` role.

### OpenBao Agent sidecar (cert auth)

Use OpenBao Agent to authenticate with a client certificate, proxy requests
through a local socket, and render the service TLS material. The [OpenTofu
examples](openbao/contrib/opentofu/README.md) include certificate authentication
and TLS templates.

Keep the agent running continuously so it can renew the cert-auth token and re-issue TLS
certificates before the 24h TTL expires. If the agent stops long enough for the runtime certs or
auth token to expire, the services will lose TLS material and can get stuck until the agent is
restarted with valid bootstrap certificates.

The bootstrap certificate itself ends after 7 to 30 days. Turn on
[its renewal](openbao/contrib/opentofu/README.md#renew-the-bootstrap-certificate), or replace it in time.

Run the agent as a long-lived service so it can renew tokens and rotate certificates:

```sh
bao agent -config=/etc/openbao/agent.hcl
```

Keep the single Agent by default. For a trial on a
plain server see [optional Proxy with a template Agent](openbao/README.md#optional-proxy-on-a-systemd-server).

### Initialize admission authority

Before starting the services, initialize the core OpenBao KV record using
`scripts/admission-authority initialize 1` with the bootstrap operator identity
for a fresh Transit key. Set `GENESIS_ADMISSION_SIGNING_VERSION=1` so Genesis
signs with the version Permesi approves. The local provisioning recipe performs
this step automatically.

### Manual OpenBao commands (reference)

The commands below document individual OpenBao resources. For a fresh install,
use the OpenTofu procedure above. The manual commands omit resources listed in
section F, including the PKI hierarchy, database engine and quotas.

### A. Enable Secret Engines and Auth Methods
```bash
# Enable cert auth for OpenBao Agent and bootstrap workflows
bao auth enable cert

# Enable Transit for TOTP secret protection and token signing
bao secrets enable -path=transit/permesi transit
bao secrets enable -path=transit/genesis transit

# Enable KV v2 for OPAQUE server seeds
bao secrets enable -path=secret/permesi kv-v2

# (Optional) Enable Database engine if using OpenBao-managed DB credentials
bao secrets enable database
```

### B. Configure Transit Keys
Permesi uses ChaCha20-Poly1305 to protect TOTP data-encryption keys and the client secrets of
sign-in providers, and RSA-2048 to sign
OAuth and OIDC tokens, while Genesis uses Ed25519 for signing admission tokens. These
match `openbao/contrib/opentofu/transit.tf`.

```bash
# Permesi TOTP protection key
bao write transit/permesi/keys/totp type=chacha20-poly1305
bao write transit/permesi/keys/totp/config auto_rotate_period=30d

# Client secrets of sign-in providers, such as Google
bao write transit/permesi/keys/identity-providers type=chacha20-poly1305
bao write transit/permesi/keys/identity-providers/config auto_rotate_period=30d

# Permesi OAuth/OIDC signing key; earlier versions stay published for verification
bao write transit/permesi/keys/oidc-signing type=rsa-2048 exportable=false allow_plaintext_backup=false
bao write transit/permesi/keys/oidc-signing/config auto_rotate_period=30d deletion_allowed=false

# Genesis admission signing key. It is not rotated automatically: an operator stages,
# publishes and activates each version through the admission authority described above.
bao write transit/genesis/keys/genesis-signing type=ed25519
```

### C. Configure OPAQUE Seed
Permesi requires a persistent 32-byte base64-encoded seed for the OPAQUE protocol.
If this seed changes, all existing OPAQUE registrations will no longer validate; users
will need to re-register or reset their credentials.

```bash
$ SEED=$(openssl rand -base64 32)
$ PEPPER=$(openssl rand -base64 32)
$ bao kv put secret/permesi/config opaque_server_seed="$SEED" mfa_recovery_pepper="$PEPPER"
```

### C2. Provision the mail records
Permesi won't start without the KV v2 record `email-outbox`, which holds its mail key ring.
It also reads the record `smtp`, the relay login, when
`PERMESI_SMTP_CREDENTIAL_SOURCE=openbao`. Neither record comes from OpenTofu and neither
appears in this recipe's snippets, so create them by hand after the OPAQUE seed and before
the first start of Permesi.

Three things have to be in place first. The KV v2 mount from section A must exist, because
both records live on it. The credential you write with must be your core operator
boundary's KV administration credential, not the service's AppRole, since the `permesi`
policy from section D can only read these records. And the database must be freshly
provisioned from section 3, because Permesi refuses one without the canonical mail layout.
The section D policies already carry the read grants for both records, so applying them
before or after this step makes no difference.

The record shapes, the stdin and create-only write forms, the startup errors and the
staged key rotation (add the new key, activate it, confirm that no pending job needs the
old one, then remove it) are in the
[OpenTofu README](openbao/contrib/opentofu/README.md#5-provision-the-mail-key-ring-and-relay-credentials).
Follow it for the writes, and keep key material out of command arguments, shell history
and OpenTofu variables.

For a separately authorized one-message check of an external relay, see the
[operator SMTP smoke](docs/smtp-external-smoke.md). It sends one synthetic message and
reports relay acceptance, not inbox delivery. Do not run it in ordinary QA.

### D. Define Service Policies
The policies are the files the OpenTofu module applies. Write them from the repository
instead of copying their contents, so a manual install cannot drift from what the
services are tested against. Each service policy limits lease renewal to the service's
own database leases, and the Genesis policy pins the parameters of a signing request.

```bash
bao policy write permesi openbao/contrib/opentofu/policies/permesi-policy.hcl
bao policy write genesis openbao/contrib/opentofu/policies/genesis-policy.hcl
bao policy write permesi-agent openbao/contrib/opentofu/policies/permesi-agent.hcl
bao policy write genesis-agent openbao/contrib/opentofu/policies/genesis-agent.hcl
bao policy write permesi-operators openbao/contrib/opentofu/policies/operator-policy.hcl
```

The `permesi` policy reads the admission authority record at
`secret/permesi/data/admission-authority`. Create it before starting Permesi with
`scripts/admission-authority initialize 1`, as described above; until it exists Permesi rejects
every admission token.

### E. Cert Auth Setup
Create cert-auth roles for the OpenBao Agent bootstrap certificates so the agent can
authenticate, issue the service's TLS material and proxy the service's own requests. Each
role carries the agent policy and the service policy, and not the `default` policy,
mirroring `openbao/contrib/opentofu/auth_cert.tf`. The DNS SANs must match the bootstrap
certificates. Cert auth was enabled in section A.

```bash
bao write auth/cert/certs/permesi-agent \
  display_name="permesi-agent" \
  token_policies="permesi-agent,permesi" \
  token_no_default_policy=true \
  token_ttl=7200 token_max_ttl=86400 \
  certificate=@/path/to/pki-int.pem \
  allowed_dns_sans="auth.permesi.localhost"

bao write auth/cert/certs/genesis-agent \
  display_name="genesis-agent" \
  token_policies="genesis-agent,genesis" \
  token_no_default_policy=true \
  token_ttl=7200 token_max_ttl=86400 \
  certificate=@/path/to/pki-int.pem \
  allowed_dns_sans="genesis.permesi.localhost"
```

### F. What This Recipe Does Not Create
The module also provisions the resources below. Create them from its files; the settings
named here are the ones a hand-made equivalent most easily gets wrong.

- **PKI** (`pki.tf`): the root and intermediate CAs and four roles on `pki-int`. The
  `permesi-runtime` and `genesis-runtime` roles, which the Agent policies issue from,
  must be server-only: `server_flag=true client_flag=false ext_key_usage=ServerAuth`.
  OpenBao sets `client_flag=true` by default. A runtime certificate shares its issuer
  and DNS SAN with the bootstrap certificate, so one that also allowed client
  authentication could be presented to cert auth to obtain the service's OpenBao
  token. Only the `*-bootstrap` roles issue client certificates.
- **AppRole** (`approle.tf`), with roles for direct service login, separate roles for
  Agents with runtime PKI access, and dedicated issuers. Each role has
  `token_no_default_policy=true`, `secret_id_num_uses=1` and `secret_id_ttl=3600`.
  With `enable_approle=false` the module creates none of this.
- **Kubernetes auth roles** (`auth_kubernetes.tf`), optional, for Agents in pods. They have
  the policies and token limits of the Agent AppRoles and name one exact ServiceAccount,
  namespace and audience.
- **Database engine** (`databases.tf`): the connections, and the roles whose creation
  statements grant each dynamic user only its service's runtime role (section 3).
- **Rate-limit quotas** (`quotas.tf`): seven `genesis-*` quotas on the Genesis edge
  paths: signing, database credentials, the runtime PKI role its Agent issues from,
  the bootstrap PKI role an operator issues from, and its three login roles. The
  optional Genesis Kubernetes role adds another, `genesis-kubernetes-agent`, and
  `enable_approle=false` leaves out the two for AppRole. The
  quotas limit those paths; they grant nothing. Neither Genesis nor its Agent may
  issue bootstrap certificates. The optional
  [renewal](openbao/contrib/opentofu/README.md#renew-the-bootstrap-certificate) has a
  login of its own, with two more quotas.

### Revoke the root token

The setup above uses the root token of OpenBao. It may do everything and never ends. Revoke it when all of this is
done: the module is applied, the owner passwords are rotated, the records and the bootstrap certificates exist, and
both services have started once.

You need a root token again for every later `tofu apply`, and since 2.5.3 OpenBao does not let anybody without a login
ask for one. So first show that you can get a new one, and only then revoke the old one.

1. **Choose the login that may ask.** If an administrator of OpenBao already has a login of their own that does not
   depend on this root token, write only the policy below and add it to that login. Otherwise run all of it and make a
   login that can do nothing else. In Bash:

   ```bash
   bao policy write root-request - <<'EOF'
   path "sys/generate-root-token/attempt" { capabilities = ["create", "read", "update", "delete"] }
   path "sys/generate-root-token/update" { capabilities = ["create", "update"] }
   EOF
   bao auth enable userpass
   read -rsp 'New password: ' password
   printf %s "$password" | bao write auth/userpass/users/root-request password=- token_policies=root-request \
     token_no_default_policy=true token_ttl=15m token_max_ttl=15m
   unset password
   ```

   It does not get far alone: the unseal keys are needed too, or the recovery keys if OpenBao unseals itself. Whoever
   has the password must not be able to read the keys, and the password must not be lost with them.

2. **Get a new root token with the people who hold the keys.** As many of them as OpenBao asks for take part, each
   with the key from where it is really kept. In a new shell without the old token, log in. With `root-request`:

   ```bash
   read -rsp 'Password: ' password
   BAO_TOKEN=$(printf %s "$password" | bao write -field=token auth/userpass/login/root-request password=-)
   export BAO_TOKEN; unset password
   ```

   Or with the administrator's own login. Here it is a password for `alice`; use the method and the mount you have:

   ```bash
   BAO_TOKEN=$(bao login -method=userpass -token-only username=alice)
   export BAO_TOKEN
   ```

   Then, in the same shell:

   ```bash
   bao operator generate-root -init      # prints a one-time password (OTP) and how many keys it needs
   bao operator generate-root            # asks for one key; each holder runs it, until it prints the encoded token
   bao operator generate-root -decode="<encoded token>" -otp="<OTP>"
   ```

   The last command prints the new root token. Check it: `BAO_TOKEN="<new root token>" bao token lookup` shows the policy
   `root`. If it does not get that far, for example because a key is missing, stop here and keep the old token.

3. **Revoke both,** the new one and then the first one, each with `BAO_TOKEN="<root token>" bao token revoke -self`.

Later, step 2 gives you a root token when you need one. Revoke it afterwards. This also ends the tokens that were
made with it, unless they were made with `-orphan`. The Agents and services log in by themselves and keep running.
Delete what is left of the root token in files, in the saved output of `bao operator init` and in the shell history.

---

## 5. Service Configuration

Both services are configured via environment variables.

### Agent login on Kubernetes and VMs

On Kubernetes, let the Agent log in with Kubernetes auth: the pod's projected
ServiceAccount token is the credential and nothing has to be delivered. Follow
[Agent with Kubernetes auth](openbao/README.md#agent-with-kubernetes-auth).

On VMs, use AppRole. It also works on Kubernetes when Kubernetes auth is not
available. Deploy one wrapped SecretID delivery stream per Agent into a private memory
volume. On a VM, supervise delivery and the Agent as separate processes. On
Kubernetes, use a memory-backed per-pod volume shared by the Agent and the
operator-supplied delivery component. OpenBao authenticates the Agents and the
issuer with AppRole on both platforms. Configure the application with its
Agent's Unix socket. Follow the [Agent AppRole guide](openbao/README.md#agent-approle-with-single-use-secretids)
for role selection, issuer bootstrap, Agent configuration and recovery.

### Common OpenBao Variables
Each service reads its own copy of these, prefixed with `PERMESI_` or `GENESIS_` (for example `PERMESI_OPENBAO_URL`). Unprefixed names are not read.
- `<PREFIX>_OPENBAO_URL`: The OpenBao API endpoint. Selects the transport and authentication method:
  - **TCP with AppRole**: `https://openbao.internal:8200` with a RoleID and a SecretID or wrapped token. This is the default for TCP.
  - **Agent**: `/run/openbao/proxy.sock` or `unix:///run/openbao/proxy.sock` (Recommended; requires OpenBao Agent with `api_proxy`).
- **Native Kubernetes login (opt-in).** Use an HTTPS OpenBao origin, set `<PREFIX>_OPENBAO_AUTH_METHOD=kubernetes` and `<PREFIX>_OPENBAO_KUBERNETES_ROLE`, and mount a projected service-account token. Omit AppRole credentials. See the [OpenBao Kubernetes guide](openbao/README.md#native-kubernetes-authentication).
- `<PREFIX>_OPENBAO_WRAPPED_TOKEN`: A short-lived wrapped token provided by OpenBao Agent (TCP mode only).
- `<PREFIX>_OPENBAO_ROLE_ID`: AppRole RoleID (TCP mode only).
- `<PREFIX>_OPENBAO_SECRET_ID`: AppRole SecretID (TCP mode only).

### Service Specifics
- **Genesis**: Requires `GENESIS_DSN`.
- **Permesi**: Requires `PERMESI_DSN` and read access to the core KV admission authority.

These settings name the instance. None has a default, and a service does not start without its own:

| Setting | Example | Meaning |
| --- | --- | --- |
| `GENESIS_ADMISSION_ISS`, `PERMESI_ADMISSION_ISS` | `https://genesis.example.com` | Address of Genesis; both must be the same |
| `PERMESI_OIDC_ISSUER` | `https://auth.example.com` | Address of Permesi, the OIDC issuer. Choose it before creating the first application |
| `PERMESI_OPAQUE_SERVER_ID` | `auth.example.com` | Bound into every password: changing it invalidates them all |
| `PERMESI_FRONTEND_BASE_URL` | `https://example.com` | Address of the web app |

Permesi enforces authentication limits in PostgreSQL across replicas. The
defaults use a 600-second window, 100 attempts per IP/action, 10 attempts per
account/action (for passwords: 10 per account and network, 50 per account in total), and cluster-wide per-purpose pending-state ceilings (10,000 login,
1,000 reauthentication, 1,000 per registration purpose, and 1,000 MFA, with 16
pending rows per subject/purpose). Override them with
`PERMESI_AUTH_RATE_LIMIT_WINDOW_SECONDS`, `PERMESI_AUTH_RATE_LIMIT_IP_ATTEMPTS`,
`PERMESI_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS`, `PERMESI_AUTH_RATE_LIMIT_ACCOUNT_TOTAL`,
`PERMESI_AUTH_MAX_PENDING_STATES`,
and `PERMESI_AUTH_PENDING_*`. Forwarded client-IP headers are trusted only when
explicitly configured via `PERMESI_AUTH_TRUSTED_PROXIES` (or
`PERMESI_AUTH_TRUST_UNIX_PROXY` for a restricted same-host Unix edge); see
[authentication operations](docs/authentication-operations.md).

Password reset by email is off by default. Set `PERMESI_PASSWORD_RESET_ENABLED=true` on
every replica to offer it; the console hides "Forgot password?" while it is off, and
Permesi logs the setting at startup (level `info`). See
[incident containment](docs/registration-security.md#incident-containment).

### Listen address

Permesi and Genesis listen on every address of the server. If their proxy runs on the same server, let them
listen on loopback only:

```sh
GENESIS_LISTEN_ADDR=127.0.0.1
PERMESI_LISTEN_ADDR=127.0.0.1
```

Nobody can then reach them around the proxy, whatever the firewall says. Point the proxy at `127.0.0.1` and the
ports of both services. In the setting of the trusted proxies (`PERMESI_AUTH_TRUSTED_PROXIES`, `GENESIS_TRUSTED_PROXIES`) the
proxy is `127.0.0.1/32` too. If the proxy runs on another server, name the address of the private network, and let the
firewall admit only the proxy.

The setting takes one IP address, without a port and not a name. A service whose address is missing on the server does
not start, and never listens on more addresses instead. Leave it unset in containers and on Kubernetes, where
requests and health checks arrive at the address of the pod. Metrics have [their own address](docs/metrics.md).

### The units for systemd

The packages install `permesi.service` and `genesis.service`; the units of the Agents are examples in the same
documentation directory. All four may only do what the services need: no capabilities, no devices, a read-only system
and a short list of system calls.

- **A port below 1024** needs a drop-in, `systemctl edit permesi.service`, with `AmbientCapabilities=CAP_NET_BIND_SERVICE`
  under `[Service]`.
- **Files** such as the CA of the database belong in `/etc/permesi` and `/etc/genesis`. The units see neither
  `/home` nor `/root`, and write only to their runtime directory. For another one add `ReadWritePaths=` in a drop-in.
- **Start.** A service waits until its Agent has written the TLS bundle and opened the socket. It looks at the paths in
  `PERMESI_TLS_PEM_BUNDLE` and `PERMESI_OPENBAO_URL`, or the same settings of Genesis, so other paths in
  `/etc/permesi/permesi.env` work too. Its journal says `Waiting for /run/permesi/tls.bundle.pem of the OpenBao Agent` meanwhile,
  and `systemctl start` does not return. If OpenBao stays sealed, systemd begins again after 90 seconds, for as long as it
  takes.
- **Paths in a drop-in.** A drop-in that gives the paths as arguments of `ExecStart` is not seen by this wait. Move them
  into the file with the settings, or name them for the wait as well, here in `systemctl edit permesi.service`:

  ```ini
  [Service]
  Environment=PERMESI_TLS_PEM_BUNDLE=/run/other/bundle.pem
  Environment=PERMESI_OPENBAO_URL=unix:///run/other/agent.sock
  ```

  An empty `ExecStartPre=` instead turns the wait off. The service then ends and starts again until the files are there.
- **Failures.** A service starts again after every end, also for hours while the database is away. After a wrong setting
  it ends with the status 2, and the unit stays failed until you correct it and start it. A file that a setting names
  and that is missing or not complete is no such case: the service tries again until it is there, and its journal names
  the setting. An Agent waits for
  OpenBao by itself, and has failed after five ends within two minutes. Let your
  [monitoring watch the units](openbao/contrib/opentofu/README.md#renew-the-bootstrap-certificate).

### Log format

Both services log in a multi-line, coloured format meant for a terminal. For a log
collector, including Kubernetes, set `PERMESI_LOG_FORMAT=json` and
`GENESIS_LOG_FORMAT=json` (or `--log-format json`). Each event is then one JSON object on
one line, without colour codes: `timestamp` and `level`, the `message` and the event's own
fields in `fields`, and the surrounding spans with their fields, including `request_id`, in
`spans`. Levels and filters are the same in both formats, so JSON does not log more. An
error that stops the service is also written this way, whatever the filter. Two things are still plain text on
standard error: a command line that cannot be parsed, which is reported before logging
starts, and a Rust panic.

---

## 6. Frontend Deployment

The frontend is a static bundle that runs entirely in the browser. You can deploy it either as static files or from the published `ghcr.io/permesi/web` image.

1.  **Download**: Get the latest `permesi-web-dist-<version>.tar.gz` from the release page.
2.  **Extract**: Unpack the archive into your web server's root directory: `tar -xzf permesi-web-dist-<version>.tar.gz --strip-components=1 -C /var/www/permesi`.
3.  **Configure**: Write the four settings of your instance into `config.js` in the extracted folder, or mount
    the file over `/usr/share/nginx/html/config.js` in the container. The build contains none of them: without
    a complete file the container stops and the site says what is missing.

    ```js
    window.PERMESI_CONFIG = {
      api_base_url: "https://auth.example.com",       // PERMESI_OIDC_ISSUER
      token_base_url: "https://genesis.example.com",
      client_id: "…",                                 // this web app's ID in Genesis
      opaque_server_id: "auth.example.com",           // PERMESI_OPAQUE_SERVER_ID
    };
    ```
4.  **Serve**: Configure your web server to serve the directory. Ensure it handles Single Page Application (SPA) routing by redirecting unknown paths to `index.html`.

To serve public keys, `profile.json` and vCard on the web domain, for example
`https://permesi.example.com/<public id>.keys`, set `PERMESI_WEB_API_URL` on the web container. See
[profile files on the web domain](docs/public-identity.md#profile-files-on-the-web-domain) for the
other settings and the order of the steps.

### Mail links and the front door

`PERMESI_FRONTEND_BASE_URL` does two separate jobs. Its origin part is the trusted frontend origin for CORS and the OAuth and WebAuthn checks. The optional path after it is only the public mail base that Permesi puts in front of `/verify-email` and `/reset-password` when it composes a link. Adding a prefix to mail links never changes the OAuth origin.

Write the origin as a canonical HTTPS origin, exactly as Permesi serializes it: `https://`, a lowercase host, no userinfo, no default `:443`, and no path in the origin part. The prefix is a run of slash-separated segments with no trailing slash. Each segment is nonempty and uses only letters, digits and `-._~`, and a segment that is just `.` or `..` is rejected.

Both links carry the one-time token in the URL fragment, for example `https://permesi.example.com/console/verify-email#token=...`. With no prefix (`https://permesi.example.com`) the links already point at the pages, and you need no redirect. The bundled prefix is `/console`, and a link under it needs a fixed alias on your front door. A browser keeps the original fragment across a redirect whose `Location` carries none (RFC 9110, section 10.2.2), so the browser doesn't send the fragment in the navigation or redirect HTTP requests, and the page sends the token to the API when the user takes the verification or reset action.

Add exactly these two aliases, each a fixed same-origin 308 to the page, and nothing broader. A target never uses the request host, scheme, query or token.

The shipped OCI image (`apps/web/nginx.conf`) already contains:

```nginx
location = /console/verify-email {
    absolute_redirect off;
    return 308 /verify-email;
}

location = /console/reset-password {
    absolute_redirect off;
    return 308 /reset-password;
}
```

The Cloudflare Pages bundle (`apps/web/public/_redirects`) already contains:

```
/console/verify-email /verify-email 308
/console/reset-password /reset-password 308
```

For a custom prefix such as `https://permesi.example.com/mail/a`, write the same pair with your prefix and keep each rule an exact match: `location = /mail/a/verify-email` and `location = /mail/a/reset-password` in nginx, or `/mail/a/verify-email /verify-email 308` and `/mail/a/reset-password /reset-password 308` in a Pages `_redirects` file. The allowed prefix characters hold no wildcard or placeholder syntax for either format. Don't use a prefix wildcard, a regular expression or a catch-all for this: a path like `/mail/a/verify-email/` or `/mail/a/verify-emailx` must not gain an alias. The shipped nginx comment says its `return` drops the query. Nothing here shows how Pages treats a query, and a mail link has none, so don't depend on either.

The check below sends a few HEAD requests to your own front door. It needs no token or mailbox and doesn't follow redirects. Set `FRONT_DOOR` to your canonical HTTPS origin and `MAIL_PREFIX` to your prefix. `-q` must be curl's first argument, so a stray `.curlrc` can't change the result. If your front door uses a private CA that your system doesn't trust, add `--cacert` with that CA file and nothing else. Never add `--insecure`. The subshell stops with curl's own error if a transfer fails, so a failed request can't pass as an empty result.

```bash
(
  set -eu
  FRONT_DOOR=https://permesi.example.com
  MAIL_PREFIX=/console
  for path in /verify-email /reset-password /verify-email/ /reset-password/ /verify-emailx /reset-passwordx; do
    url="$FRONT_DOOR$MAIL_PREFIX$path"
    headers=$(curl -q --silent --show-error --head "$url")
    printf '== %s\n%s\n' "$url" "$(printf '%s\n' "$headers" | tr -d '\r' | grep -iE '^(HTTP/|location:)' || true)"
  done
)
```

For the first two paths, expect status `308` and a `Location` that points at the fixed page. With the shipped nginx rules the header is exactly the relative path `/verify-email` or `/reset-password`. For a Pages deployment the file sets fixed same-origin path targets, and this guide doesn't assert the exact wire form. Accept a `Location` that is root-relative, meaning it begins with a single `/`, or an absolute URL on your own HTTPS origin, whose path is the correct fixed target, and that carries no token and no fragment. Reject one that begins with `//`, one on another origin, and one with a fragment. For the other four paths, expect no 308 whose `Location` is one of those two pages. Judge anything else on those nearby URLs yourself, because this guide doesn't predict how each front door answers them. A `Location` on another origin, or one that repeats a path or query from the request, means a rule is broader than the pair above.

### Deploying with Helm

Use application images, SQL files and a
`permesi-helm` chart of the same version. For unpublished builds, prepare a candidate fixture from the exact
application commit and all three locally built image digests. The chart
repository documents the [candidate procedure](https://github.com/permesi/permesi-helm/blob/sandbox/docs/install-guide.md#qualifying-candidate-application-images).

For production, set `permesi.smtp.host`, `port`, `from`, `tls` and
`credentialSource` in the stack values. For a private relay CA, set
`permesi.smtp.ca.existingConfigMap` and its PEM `key`. The chart mounts the
public CA read-only. Store the `email-outbox` key ring and optional `smtp`
credentials in OpenBao as described in section C2. Restore the original ring
with the database so queued links remain usable. Set the frontend HTTPS base
and its trusted browser origin together.

To put a human check before signup and password reset, add your own Cloudflare Turnstile
keys or turn on a puzzle in the browser, as described in [human check](docs/human-check.md).
Without them the feature stays off.

The disposable quickstart passes distinct owner passwords to canonical SQL,
seeds its synthetic Genesis client, and serves the browser and API on a
single HTTPS origin. Its private Mailpit relay requires verified STARTTLS.
The verifier obtains the signup link from the captured email and checks
browser binding and single use. Production deployments use the operator's
relay. The [Helm chart guide](https://github.com/permesi/permesi-helm/blob/sandbox/charts/permesi/README.md#smtp-and-authentication-email)
describes the deployment values.

---

## 7. Initial Platform Bootstrap

Once the services are ready, sign up with the configured frontend and verify the email. Then sign in with that account.

The steps below need an OpenBao token. To hand the instance to somebody who has none, make a
[one-time link](docs/operator-designation.md#the-first-operator) with `permesi operator-link` instead.

1.  **Generate Operator Token**: Create a short-lived OpenBao token with the `permesi-operators` policy:
    ```bash
    bao token create -policy=permesi-operators -ttl=10m
    ```
2.  **Claim Admin**:
    - Sign in and select **Set up administration** on the account page, or visit `https://your-domain.com/console/admin/claim`.
    - Provide the OpenBao token.
    - While bootstrap is open, this claims the first **Platform Operator** for your signed-in account.
3.  **Elevate**: Whenever you need to perform sensitive tasks, use the "Elevate" feature with a fresh OpenBao token to gain temporary admin privileges. To use your passkey instead from then on, tick "Use my passkey from now on"; see [operator designation](docs/operator-designation.md#opening-the-admin-pages-with-a-passkey).
