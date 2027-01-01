# Backup and recovery

Permesi keeps its state in two places that only work together: PostgreSQL holds the accounts, and
OpenBao holds the secrets without which nobody can sign in to them. Back up both, and rehearse
the restore before you need it.

`just rehearse-recovery` runs everything on this page on throwaway containers: it signs up in a
real browser on the last release, upgrades, destroys both servers, restores them and signs in again.
CI runs it on every push to `sandbox` with the images it just built.

## What to back up

| What | Contains | Without it |
| --- | --- | --- |
| PostgreSQL databases `permesi` and `genesis` | accounts, passkeys, connected sign-in providers, applications, OAuth clients, queued mail | everything is lost |
| PostgreSQL roles (`pg_dumpall --globals-only`) | owners, grants and password hashes | the restored databases refuse the services and OpenBao |
| OpenBao snapshot | OPAQUE seed, signing and encryption keys, mail key ring, database login | every password stops working, two-factor codes, queued mail and the client secrets of sign-in providers cannot be decrypted |
| OpenBao unseal keys, or access to the auto-unseal key | — | the snapshot cannot be opened |
| Bucket with user images, if you use one | uploaded images | profiles lose their images |

Keep the unseal keys apart from the snapshot: together they are all secrets in clear. The role dump
contains password hashes. Encrypt every backup and store copies outside the systems they protect.

## Taking a backup

The services can keep running. Take the PostgreSQL and OpenBao backups close together:

```sh
pg_dumpall --globals-only -f roles.sql
pg_dump --format=custom -f permesi.dump permesi
pg_dump --format=custom -f genesis.dump genesis
bao operator raft snapshot save openbao.snap
pg_restore --list permesi.dump >/dev/null && pg_restore --list genesis.dump >/dev/null
```

Dumps lose what happened since the last one. For a smaller gap, archive the PostgreSQL WAL with a
tool such as pgBackRest, which copies the whole cluster and therefore also the roles.

## Restoring on new servers

1. Keep Permesi and Genesis stopped, and keep visitors out.
2. Start an empty OpenBao of the same version, initialize and unseal it, and restore the snapshot:

   ```sh
   bao operator raft snapshot restore -force openbao.snap
   ```

   `-force` is needed because the new server has other keys. From now on the **original** unseal keys and
   tokens count, and the ones from this initialization are worthless.
3. Start an empty PostgreSQL of the same major version under the address OpenBao knows, and restore the
   roles, then the databases. The first command leaves out the administrator, here `postgres`: the new
   server has that role already, and the old one's password would replace its password halfway through.

   ```sh
   grep -vE '^(CREATE|ALTER) ROLE postgres[ ;]' roles.sql | psql -X -v ON_ERROR_STOP=1 -d postgres
   pg_restore --exit-on-error --create -d postgres permesi.dump
   pg_restore --exit-on-error --create -d postgres genesis.dump
   ```

4. End all sign-ins, because the backup also brings back those that were ended since. This covers
   browser sessions and the refresh tokens of connected applications, so everybody signs in again:

   ```sh
   psql -X -U openbao_permesi -d permesi -f db/sql/after_restore.sql
   ```

   If OpenBao rotated the password of `openbao_permesi`, nobody knows it: run the same command as the
   administrator instead, here `-U postgres`. It changes no ownership.

   Access tokens that applications already hold stay valid until they expire, 5 minutes by default.

5. Bring the mail relay up before Permesi. After a failed delivery Permesi waits up to a minute.
6. Start Genesis, Permesi and the web application. Sign in with a password and with a passkey, and
   request a password reset to see mail arrive. Then let visitors in.
7. Schedule the `pg_cron` jobs again as described in [setup](../SETUP.md#pg_cron-setup-one-time). They live
   in another database and are not part of these dumps.

A restore turns back time. Check what changed since the backup, above all if the restore follows an
attack: [deleted accounts](account-deletion.md) are back, and changed passwords, removed passkeys, disabled accounts, withdrawn application access, deleted
OAuth clients, rotated client secrets and bans are as they were before. So are stopped [machines](applications.md#machines)
and their ended secrets. Look for some that should not work any more:

```sql
SELECT a.name AS application, m.name AS machine, m.id, s.id AS secret, s.created_at, s.expires_at
FROM application_machines m
JOIN applications a ON a.id = m.application_id
JOIN application_machine_secrets s ON s.machine_id = m.id
WHERE a.deleted_at IS NULL AND a.disabled_at IS NULL AND m.deleted_at IS NULL AND m.disabled_at IS NULL
  AND s.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > now())
ORDER BY a.name, m.name;
```

 If OpenBao rotated the owner's database password between the two
backups, its login fails; set the password in PostgreSQL and in `database/config/permesi` again.

## Restoring one pair on a shared server

Use this when other instances or programs use the same PostgreSQL or OpenBao, for example to go back after an
upgrade. Only the two databases of this pair are replaced. The other ones, the roles and OpenBao stay as they
are, so `roles.sql` and the OpenBao snapshot are not used here, and the passwords in OpenBao still fit.

1. Keep visitors out, pause the jobs of this pair and stop its Permesi and Genesis.
2. As the administrator, in the database `postgres`, end what is still connected and move both databases
   aside. Repeat the two lines of a database if OpenBao connected again in between:

   ```sql
   SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'permesi';
   ALTER DATABASE permesi RENAME TO permesi_aside;
   SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'genesis';
   ALTER DATABASE genesis RENAME TO genesis_aside;
   ```

3. Restore the backup. This also brings back the owner, the grants and the connection limit of each database:

   ```sh
   pg_restore --exit-on-error --create -d postgres permesi.dump
   pg_restore --exit-on-error --create -d postgres genesis.dump
   ```

4. End all sign-ins with `after_restore.sql`, as in step 4 above.
5. If you applied the OpenTofu module for the upgrade, apply the one of the version you go back to, in the
   workspace of this pair. Read its plan first: it must not delete or replace a key.
6. Start the old version with its old settings and its web application, and sign in. Then let visitors in, start
   the jobs again that were active, and drop the two databases that you moved aside.

Everything written since the backup is lost, as after every restore. The list above says what to check.

## What to watch

| Signal | Meaning |
| --- | --- |
| `permesi_email_pending_depth` stays above zero, or `permesi_email_oldest_pending_seconds` keeps growing | the relay is down or refuses mail |
| Permesi or Genesis exits, or keeps restarting | it could neither renew nor replace its OpenBao token or database login. The services stop on purpose instead of running on with credentials about to end; the last `ERROR` line says why |
| `/health` of Permesi answers `503`, or `200` with the status `degraded` | the database cannot be reached, or the admission keys cannot be read from OpenBao |
| OpenBao is sealed or has no leader | the services run until their credentials end, then stop |
| Age of the newest backup, and of the last rehearsed restore | how much you would lose |

The mail metrics are off until you set `PERMESI_METRICS_ADDR`, see
[authentication operations](authentication-operations.md).

## Limits of the rehearsal

It uses one PostgreSQL and one OpenBao node with a single unseal key, logical dumps and small data. It
does not cover auto-unseal, a failover between nodes, WAL archives, the image bucket or how long your
data takes to restore. Rehearse those with your own backups on separate machines.
