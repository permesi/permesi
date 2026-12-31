# A second instance on the same servers

One PostgreSQL cluster and one OpenBao can serve more than one pair of Permesi and Genesis, for
example a production and a staging pair of the same operator. Each further pair gets a short name.
Without a name everything works as before, and an existing installation needs no change.

The name has 1 to 16 lowercase letters and digits and starts with a letter. `pg`, `default`,
`permesi`, `genesis`, `openbao` and the names of OpenBao paths such as `secret` are refused. An instance cannot be renamed later.
This guide uses `shop`.

| Object | First pair | Pair `shop` |
| --- | --- | --- |
| Databases | `permesi`, `genesis` | `shop_permesi`, `shop_genesis` |
| Owner roles | `openbao_permesi`, `openbao_genesis` | `openbao_shop_permesi`, `openbao_shop_genesis` |
| Runtime roles | `permesi_runtime`, `genesis_runtime` | `shop_permesi_runtime`, `shop_genesis_runtime` |
| Scheduled jobs | `genesis_tokens_rollover`, … | `shop_genesis_tokens_rollover`, … |
| OpenBao | root namespace | namespace `shop` |

## Set up the pair with the script

Run from a checkout with Python 3.11 or later, PostgreSQL 19's `psql`, OpenBao's `bao` and
OpenTofu 1.11 or later. Prepare the first pair using [SETUP.md](../SETUP.md), including the
database mounts, PKI and `pg_cron`, or see [cleanup without pg_cron](#cleanup-without-pg_cron). The PostgreSQL host in the file must resolve from both this
shell and OpenBao, and both must trust its TLS certificate. OpenBao must be reachable over HTTPS
from this shell and from the Agents. PostgreSQL must ask the two new owner roles for their password
with `scram-sha-256`; the script stops when a rule in `pg_hba.conf` lets them in without one. It can
only test this from where it runs. Check that the rule for the address OpenBao connects from says the
same, for the database `<name>_permesi` and, for the owner of Genesis, `postgres`. PostgreSQL must also
write its errors in English, `lc_messages = 'C'` or `en_US.UTF-8`: the script recognizes a changed password by them.

Copy [second-instance.example.toml](second-instance.example.toml) and give all three services
distinct DNS names. Set a fresh web client UUID, for example with
`python3 -c 'import uuid; print(uuid.uuid4())'`. The file is public configuration, and it also says to
which PostgreSQL and OpenBao the script sends your credentials. Use only a file you trust. The script
prints both addresses before it signs in.

Keep credentials in your secret manager, with shell tracing off, and provide these environment
variables. Other processes of the same user can read them, also from the programs the script starts, so
run it under an account that nothing else uses. On Linux the passwords for `psql` stay in memory. On
other systems they are in a private file for the time of each call; if the script is killed, delete the
directory `permesi-instance-…` in your temporary directory.

- `INSTANCE_BAO_TOKEN` is the OpenBao root namespace operator token. Namespace creation and
  the Genesis rate-limit quotas require root namespace access.
- `INSTANCE_PG_PASSWORD` authenticates the PostgreSQL administrator named in the file.
- `INSTANCE_PG_CA_FILE` and `INSTANCE_BAO_CA_FILE` point to public CA bundles when the servers
  use private CAs. PostgreSQL uses certificate and host name verification, including from OpenBao.
- `INSTANCE_BOOTSTRAP_KEY` is 32 random bytes in lowercase hex. Generate it in your secret
  manager, or load it directly into the shell environment using
  `export INSTANCE_BOOTSTRAP_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"`.
  Keep the same value until apply succeeds. The script derives two distinct initial database
  owner passwords from it, and confirms a resumed run has the same key. A completed pair needs only
  operator credentials for later inspection.

```sh
scripts/instance check shop.toml
scripts/instance plan shop.toml
scripts/instance apply shop.toml
scripts/instance values --output-dir ./shop-values shop.toml
scripts/instance drift shop.toml
```

`check` validates the file offline. `plan` is the default and reads PostgreSQL, OpenBao and the
named OpenTofu workspace. As the PostgreSQL administrator the script reads only system catalogs and
the job list, never a table of a service. `apply` prints the same plan, asks you to type the instance name, and
runs pending steps in order. Use `--yes` for unattended apply. Read the printed DNS and TLS names,
PostgreSQL mappings, mail records and Agent setup before installing the services. Values output
includes both service Helm files, the web chart values, and a standalone `config.js` when you
give an output directory. The web file and Helm values contain public settings and Secret references.

The script compares the DNS names with those that the other pairs in this OpenBao use for Permesi and
Genesis. It does not know the web addresses of other pairs, and it does not look for the web client
UUID in other databases. Check yourself that both are new, that nothing else uses a DNS name, and that
the Kubernetes namespace and the Helm release names are free before you run the printed commands. If PostgreSQL has a certificate of a private CA, mount the CA into both
services and add `&sslrootcert=<path>` to the two generated addresses of the database.

"Done" for OpenTofu means that every resource is recorded in the encrypted state. `drift` compares them
with OpenBao and lists those that were changed or deleted there. It changes nothing. If a database
connection, its credential role or the signing key of Genesis is the problem, it stops with an error
about that object. `apply` does not repair drift. Do that with `tofu apply` in the workspace of the pair,
prepared as in the manual steps below, and read its plan first.

The scheduled jobs start at 00:05 and 00:15 in the time zone of `pg_cron`. They need the `cron.host`
setting and the login rules from [SETUP.md](../SETUP.md#3-database-configuration-postgres-19), which
also has the query that shows whether they ran.

### Cleanup without pg_cron

Set `cleanup = "external"` under `[database]` if this PostgreSQL has no `pg_cron`, or if something else shall
run the cleanup of this pair. The script then registers no jobs, and prints the call you have to
schedule in both databases. Until you do, old data stays. It stops if `pg_cron` already has a cleanup job
of this pair, because both would run.

For the CronJobs of the Helm charts, run `cleanup_role.sql` in `shop_permesi` and `shop_genesis` as described in
[SETUP.md](../SETUP.md#daily-cleanup-without-pg_cron), enable the Kubernetes auth mount in the namespace `shop`,
and apply the module in the workspace of the pair with
[both cleanup identities](../openbao/contrib/opentofu/README.md#logins-for-the-cleanup-cronjobs). `drift` does not
know these additions and lists them; that is expected.

To change a finished pair from `pg_cron` to `external`, remove its two jobs with `cron.unschedule` first. For
the way back, run `cron_jobs.sql` with `-v instance=shop`.

### When apply stops

Keep the named encrypted workspace alongside your infrastructure backups. The default location is
`openbao/contrib/opentofu/.instance-state/<name>`. Before the first apply you can set
`INSTANCE_STATE_DIR` to a private absolute directory and keep using that directory for later runs.
Keep its state and the corresponding namespace's Transit key together. If apply stops, run
`plan` and then repeat `apply` from the same checkout with the same bootstrap key. The script
checks the database owner logins and the named OpenBao connections before finishing rotation. It keeps
its progress for the web client, both rotations and the email outbox in the metadata of the namespace.
A mark counts only with the value `done`. If one is lost, for example after a restore, check that the
step is really done and set it again: `bao namespace patch -custom-metadata=web_client=done shop`.
The others are `permesi_owner_rotated`, `genesis_owner_rotated` and `email_outbox`.

A database connection that OpenBao took just before the run ended is written again while its owner
still has the first password and OpenBao has exactly the settings of the module.

Right before OpenTofu creates anything, the script looks at the place of
every new resource and stops if something is there, with its path. Compare it with the module, then
remove it or import it into the workspace by hand. OpenBao offers no way to create policies, roles and
rate limits only when they are missing. Between this look and the write, another operator of the root
namespace could still use the same name and be overwritten, so let nobody else change OpenBao during
`apply`. A run that stops right after OpenBao signed the intermediate certificate leaves that one
certificate unused; the next run issues another.

If the last encrypted state is lost, restore it before retrying. Preserve the outbox key ring after the
services have started.

**A password change that stopped halfway.** If `bao read -namespace=shop database/creds/permesi` fails
with a password error, PostgreSQL and OpenBao have different passwords for the owner. OpenBao tries to
repair this itself, so wait ten minutes and read again. If it still fails, set a new password in both
places. For Genesis use `openbao_shop_genesis` and `genesis`:

```sql
-- As the PostgreSQL administrator with psql, in the database postgres. It asks for the password.
SET password_encryption = 'scram-sha-256';
\password openbao_shop_permesi
```

```bash
# The same password for OpenBao, which then replaces it with one that only it knows.
IFS= read -rsp 'New password: ' NEW; echo
printf '%s' "$NEW" | bao write -namespace=shop database/config/permesi password=-
unset NEW
bao write -namespace=shop -f database/rotate-root/permesi
bao read -namespace=shop database/creds/permesi
```

Then run `apply` again if the plan still shows pending steps.

For a pair already configured by hand, use its existing workspace and the manual procedure
below. The script reserves new names and refuses to take over existing installations.

### Tune each pair

Keep the instance name, database endpoint, OpenBao origin, DNS names and web client UUID
fixed after provisioning. Generate fresh values when you change service or web tuning.

- `database_connections` caps each named database in PostgreSQL. Budget for every pair, job,
  and rolling update against the cluster's total connection limit.
- `replicas` and `pool_connections` control the number of service processes and the maximum
  pool size per process. Leave connections for overlap during updates and for maintenance.
- `requests_per_second`, `burst` and `max_in_flight` set each service's public request limits.
  Increase them according to measured load and available database capacity.
- `signup.mode` supports `public`, `restricted` with an explicit list of
  `allowed_domains`, or `closed`.
- SMTP and optional avatar or human-check settings may differ across pairs. Put SMTP credentials,
  avatar bucket credentials, and the Turnstile secret into the new namespace as applicable.
  Use the exact record names printed by the script.

Run `python3 scripts/test-instance.py` for the script checks. Run `just test-second-instance`
with Podman, the PostgreSQL 19 and OpenBao images, and the checkout's Rust toolchain to exercise
both pairs in a disposable stack. The fixture installs `pg_cron` in its own PostgreSQL image.
You can also pass `--postgres-image` with a local PostgreSQL 19 image that already includes it, or
`--external-cleanup` to use a PostgreSQL without `pg_cron`.

## What the two pairs share

Neither pair's services can read the other's databases, credentials, keys or secrets. The pairs are
not independent of each other, though, and they belong to **one operator**:

- CPU, memory, disk and `max_connections` of PostgreSQL. Each database has a connection limit, 48 for
  Permesi and 32 for Genesis unless `permesi_connection_limit` or `genesis_connection_limit` says
  otherwise. One pair cannot take all connections, but the limits of all pairs together must fit into
  `max_connections`.
- Backups, upgrades and outages of PostgreSQL and OpenBao.
- An OpenBao operator with a token of the root namespace manages both.

Use separate servers when the pairs belong to different parties.

## Set up the pair by hand

1. **PostgreSQL.** Check first that `shop/` is neither a mount nor a namespace in OpenBao. Generate two new owner passwords. Run the bootstrap of
   [SETUP.md](../SETUP.md#3-database-configuration-postgres-19) with these three lines changed:

   ```bash
   entry "$PGHOST" "$PGPORT" shop_permesi openbao_shop_permesi "$PERMESI_DB_OWNER_PASSWORD"
   entry "$PGHOST" "$PGPORT" shop_genesis openbao_shop_genesis "$GENESIS_DB_OWNER_PASSWORD"
   psql -X --no-password -U "$DB_ADMIN" -d postgres -v instance=shop -f db/sql/00_init.sql
   ```

   It stops before it creates anything if the name is not allowed, or if a database or role with one
   of its names belongs to something else. Like every bootstrap it revokes the right to
   connect to `postgres` and `template1` from `PUBLIC`. Register the web client with Genesis as for the first pair,
   as `openbao_shop_genesis` in `shop_genesis`.

2. **Scheduled jobs.** Add the new owners and databases to `pg_ident.conf` and `pg_hba.conf` if you
   use the `peer` login described in `cron_jobs.sql`. Then, in the `postgres` database:

   ```sh
   psql … -v ON_ERROR_STOP=1 -v instance=shop -f db/sql/cron_jobs.sql
   psql … -v ON_ERROR_STOP=1 -v instance=shop -v owner_login=1 -f db/sql/check.sql
   ```

   With `owner_login=1` the checks inside the two databases run as their owners, so `check.sql` needs the
   same three password entries as the bootstrap. After the passwords are rotated, leave it out; the
   check then reads system catalogs only. The jobs also need `cron.host`, see SETUP.md.

3. **OpenBao namespace and state key.** With a token of the root namespace:

   ```bash
   bao namespace create shop
   bao secrets enable -namespace=shop -path=transit/opentofu transit
   bao write -namespace=shop -f transit/opentofu/keys/permesi-state type=aes256-gcm96
   ```

4. **OpenTofu.** The second pair needs its own state, encrypted with the key in its namespace. Prepare
   the shell as in [SETUP.md](../SETUP.md#running-opentofu), without `VAULT_NAMESPACE`, then:

   ```bash
   tofu workspace new shop
   export BAO_NAMESPACE=shop TF_VAR_instance=shop
   tofu init -lockfile=readonly
   ```

   Keep this order. `tofu init` reads the state of the selected workspace, and the key of the new namespace
   cannot decrypt the state of the first pair.

   Run the apply snippet of SETUP.md with the new owner passwords and the DNS names of the new pair.
   The token stays one of the root namespace, because OpenBao accepts rate limits only there. The plan
   stops if the workspace and the name do not match. It cannot recognize a first pair whose state you
   keep in a workspace called `shop`, so choose a name that `tofu workspace list` does not show.
   Do not use `-target` here: a targeted plan can skip these checks. For later work on the first pair,
   unset both variables and select its workspace again, normally `tofu workspace select default`.

5. **Secrets.** Create the remaining records as for the first pair, with `-namespace=shop`:
   `admission-authority`, `email-outbox` and, if you use them, `avatar-s3` and `turnstile`. Never copy
   the values of the first pair. Afterwards rotate the owner passwords with
   `bao write -namespace=shop -f database/rotate-root/permesi` and `…/genesis`.

6. **OpenBao Agent.** The services of a further pair reach OpenBao through an Agent. Tell its login
   which namespace to use:

   ```hcl
   auto_auth {
     method "approle" {
       namespace = "shop"
       # config as for the first pair
     }
   }
   ```

   With the Helm charts, `openbao.namespace: shop` does this and step 7's namespace settings. With [single-use SecretIDs](../openbao/README.md#agent-approle-with-single-use-secretids)
   the Agent of the issuer needs the same line, and the issuer helper `--namespace shop`. For [Kubernetes auth](../openbao/README.md#agent-with-kubernetes-auth) create the auth mount inside
   the namespace.

7. **Services.** Give each service its database and its namespace. The Agent does not add the
   namespace to the requests it forwards, so both are needed:

   ```bash
   PERMESI_DSN='postgres://db.internal:5432/shop_permesi?sslmode=verify-full&…'
   PERMESI_OPENBAO_URL=/run/openbao/shop-permesi.sock
   PERMESI_OPENBAO_NAMESPACE=shop

   GENESIS_DSN='postgres://db.internal:5432/shop_genesis?sslmode=verify-full&…'
   GENESIS_OPENBAO_URL=/run/openbao/shop-genesis.sock
   GENESIS_OPENBAO_NAMESPACE=shop
   ```

   Forgetting the namespace is safe: the Agent's token has no rights outside it, and the service does
   not start. Direct logins over TCP have no namespace support, and the setting is refused there.

   Give the pair its own host names and mail sender. These settings name the instance and have no default:

   ```bash
   GENESIS_ADMISSION_ISS=https://genesis.shop.example
   PERMESI_ADMISSION_ISS=https://genesis.shop.example
   PERMESI_OIDC_ISSUER=https://auth.shop.example
   PERMESI_OPAQUE_SERVER_ID=auth.shop.example
   PERMESI_FRONTEND_BASE_URL=https://shop.example
   ```

   The images are the same for every pair, also the web image: only its
   [`config.js`](../apps/web/README.md#settings-of-an-instance) differs.

## Later

- **Upgrade** each pair on its own, with [`upgrade_permesi.sql`](../SETUP.md#upgrading-the-database)
  against `shop_permesi` as `openbao_shop_permesi`, and `upgrade_genesis.sql` against `shop_genesis` as
  `openbao_shop_genesis`. Each script takes the pair from the database it is
  connected to. It refuses when the database and the owner belong to different pairs, for example
  after a backup was restored under another name. Any other database name counts as the first pair
  when `openbao_permesi` or `openbao_genesis` owns it.
- **Reset.** `reset_all.sql` removes only the first pair. There is no script that removes one named
  pair.
