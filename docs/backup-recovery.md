# Backup and recovery

Permesi keeps its state in two places that only work together: PostgreSQL holds the accounts, and
OpenBao holds the secrets without which nobody can sign in to them. Back up both, and rehearse
the restore before you need it.

`just rehearse-recovery` runs the restore on new servers on throwaway containers: it signs up in a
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

If you use user images, copy their bucket right after the databases, with the tool of your storage provider, and keep the
copy together with them.

Dumps lose what happened since the last one. For a smaller gap, archive the PostgreSQL WAL with a
tool such as pgBackRest, which copies the whole cluster and therefore also the roles.

## Restoring

This is the one order for every restore, after a disaster and when you go back after an upgrade. Use the names of your
databases and owners; those of a [second instance](second-instance.md) have its name in front.

1. Keep visitors out until step 7, for example with a maintenance page. Stop Permesi and Genesis, and everything that
   could start them. Pause the daily cleanup and the script that removes old key versions, and write down what was active.
2. Restore the servers or the databases:
   - [On new servers](#on-new-servers), if the old ones are lost.
   - [In place](#in-place), to go back. Always choose this if another instance or program uses the same PostgreSQL or
     OpenBao: the roles and the OpenBao snapshot cover all of them and would take the others back too.

   If you use user images, also copy back the files that are missing in the bucket, from the copy made with this database
   backup. Permesi deletes the files of images that people replaced or deleted since, and the restored database names
   them again. Files that are only in the bucket can stay: nothing shows them.
3. End what the backup brings back although it was ended or used since: sign-ins, and links that work once, such as those
   in mails for a new password or to confirm an address. Mails with such a link that still wait are cancelled. Run only
   this script, **not an upgrade**. It works for every release since 0.7.0:

   ```sh
   psql -X -w "host=<host> port=<port> dbname=permesi user=openbao_permesi sslmode=verify-full" \
     -f db/sql/after_restore.sql
   ```

   If you don't know the password, [log in as the owner](../SETUP.md#log-in-as-the-owner) in another way, and put
   `after_restore.sql` where it says `<script>`. Don't use the administrator: the tables could run code of their owner with
   the rights of whoever changes them. Then look which version the databases have, each in its own:

   ```sql
   SELECT max(revision) FROM schema_revisions;
   ```

   Permesi 0.7.0 has revision 3, 0.7.1 has 4, and so on until 11 for 0.7.8 and 12 for this version. Genesis has 1, and
   no such table before 0.7.2. If it is another version than the one you start next, restore again.

   Access tokens that applications already hold stay valid until they expire, 5 minutes by default. Recovery codes used
   since the backup work again; ask people who used one to make new ones.
4. Start the mail relay, then Genesis, Permesi and the web application of the version that made the backup, with the
   settings of that time. Visitors are still kept out.
5. Do again what was deleted, blocked or withdrawn [since the backup](#what-changed-since-the-backup).
6. Sign in with a password and with a passkey, and request a password reset to see mail arrive.
7. Let visitors in, and tell those who wait for a mail to ask for a new one. Start the jobs that you wrote down. Jobs of
   `pg_cron` are in no dump; on new servers [create them again](../SETUP.md#pg_cron-setup-one-time). Start the script that removes old key versions only when you are
   sure that you keep this state: the other one may need a version that it deletes.

### On new servers

1. Start an empty OpenBao of the same version, initialize and unseal it, and restore the snapshot:

   ```sh
   bao operator raft snapshot restore -force openbao.snap
   ```

   `-force` is needed because the new server has other keys. From now on the **original** unseal keys and
   tokens count, and the ones from this initialization are worthless.
2. Start an empty PostgreSQL of the same major version under the address OpenBao knows, and restore the
   roles, then the databases. The first command leaves out the administrator, here `postgres`: the new
   server has that role already, and the old one's password would replace its password halfway through.

   ```sh
   grep -vE '^(CREATE|ALTER) ROLE postgres[ ;]' roles.sql | psql -X -v ON_ERROR_STOP=1 -d postgres
   pg_restore --exit-on-error --create -d postgres permesi.dump
   pg_restore --exit-on-error --create -d postgres genesis.dump
   ```

3. The dumps don't contain who may connect to `postgres` and `template1`. Set it again as `00_init.sql` does, as the
   administrator. If this server has more pairs, name all their owners:

   ```sql
   REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;
   GRANT CONNECT ON DATABASE postgres TO openbao_permesi, openbao_genesis;
   ```

If OpenBao changed the password of an owner between the two backups, its login fails. Set
[a temporary one](../SETUP.md#log-in-as-the-owner) and let OpenBao replace it.

### In place

Only the databases of this pair go back. Everything in OpenBao stays current: keys, passwords and logins. They fit the
restored data, as long as no key version was deleted. Only if you applied the OpenTofu module for the upgrade, apply the one
of the old version before step 4, in the workspace of this pair. Its plan must not delete or replace a key.

1. Check both archives. The first command shows which database each one restores, the second one which roles it
   needs; every one of them has to exist.

   ```sh
   for dump in permesi.dump genesis.dump; do
     pg_restore --list "$dump" | grep 'dbname:'
     pg_restore --create --schema-only -f - "$dump" |
       sed -nE 's/^(ALTER .* OWNER|GRANT .*) TO ([^; ]+).*/\2/p' | sort -u
   done
   psql -X -d postgres -c 'SELECT rolname FROM pg_roles ORDER BY 1' -c 'SELECT datname FROM pg_database ORDER BY 1'
   ```

   The list of databases must not have `permesi_aside` or `genesis_aside` yet.
2. As the administrator in the database `postgres`, move the databases aside. Nothing can connect to them meanwhile:

   ```sql
   ALTER DATABASE permesi ALLOW_CONNECTIONS false;
   ALTER DATABASE genesis ALLOW_CONNECTIONS false;
   SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE datname IN ('permesi', 'genesis');
   ALTER DATABASE permesi RENAME TO permesi_aside;
   ALTER DATABASE genesis RENAME TO genesis_aside;
   ALTER DATABASE permesi_aside ALLOW_CONNECTIONS true;
   ```

3. Restore both. This brings back their owner, grants and connection limit too:

   ```sh
   pg_restore --exit-on-error --create -d postgres permesi.dump
   pg_restore --exit-on-error --create -d postgres genesis.dump
   ```

   **If one of them fails**, its database is half finished. Fix the cause, remove only this database, and run its command
   again. With `psql`, this removes `permesi` only if the original is still aside:

   ```sql
   SELECT 'DROP DATABASE IF EXISTS permesi WITH (FORCE)'
   WHERE EXISTS (SELECT FROM pg_database WHERE datname = 'permesi_aside') \gexec
   ```

   To give up, remove it the same way and give the original its name back with `ALTER DATABASE … RENAME TO …` and
   `ALLOW_CONNECTIONS true`.
4. Go on with step 3 of the order above. Drop the two databases with `_aside` only when you no longer need them.

To take back only one database, leave the other one out of every command.

### What changed since the backup

A restore turns back time: [deleted accounts](account-deletion.md) and old passwords are back, and so are removed passkeys,
suspended accounts, withdrawn access, deleted clients, replaced secrets, lifted bans and stopped machines. If you still have the
newer database, such as `permesi_aside`, ask it as its owner with `psql`. Put in the time of the backup:

```sql
\set backup '2027-01-01 00:00+00'
SELECT created_at, 'account deleted' AS what, target_id AS id FROM user_deletion_audit_log WHERE created_at > :'backup'
UNION ALL SELECT created_at, 'account: ' || action, target_id FROM user_lifecycle_audit_log WHERE created_at > :'backup'
UNION ALL SELECT created_at, 'operator: ' || action, target_id FROM platform_operator_audit_log
    WHERE created_at > :'backup' AND action <> 'elevate'
UNION ALL SELECT created_at, 'application: ' || action, target_id FROM application_audit_log WHERE created_at > :'backup'
UNION ALL SELECT created_at, 'passkey removed', user_id FROM passkey_audit_log WHERE created_at > :'backup' AND action = 'delete'
UNION ALL SELECT created_at, 'network banned: ' || coalesce(network::text, 'AS' || asn), id FROM network_bans
    WHERE created_at > :'backup'
ORDER BY created_at;
```

It doesn't show new passwords. Ask people who changed theirs to do it again, above all after an attack. Without the newer
database, look for secrets in the restored one that should not work any more:

```sql
SELECT a.name AS application, c.name AS client, s.id AS secret, s.created_at, s.expires_at
FROM oauth_client_secrets s JOIN oauth_clients c ON c.id = s.client_id JOIN applications a ON a.id = c.application_id
WHERE a.deleted_at IS NULL AND a.disabled_at IS NULL AND c.deleted_at IS NULL AND c.disabled_at IS NULL
  AND s.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > now())
ORDER BY a.name, c.name;
```

[Machines](applications.md#machines) exist from schema revision 11 on, `SELECT max(revision) FROM schema_revisions` shows it:

```sql
SELECT a.name AS application, m.name AS machine, m.id, s.id AS secret, s.created_at, s.expires_at
FROM application_machines m
JOIN applications a ON a.id = m.application_id
JOIN application_machine_secrets s ON s.machine_id = m.id
WHERE a.deleted_at IS NULL AND a.disabled_at IS NULL AND m.deleted_at IS NULL AND m.disabled_at IS NULL
  AND s.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > now())
ORDER BY a.name, m.name;
```

## What to watch

| Signal | Meaning |
| --- | --- |
| `permesi_email_pending_depth` stays above zero, or `permesi_email_oldest_pending_seconds` keeps growing | the relay is down or refuses mail |
| Permesi or Genesis exits, or keeps restarting | it could neither renew nor replace its OpenBao token or database login. The services stop on purpose instead of running on with credentials about to end; the last `ERROR` line says why |
| `/health` of Permesi answers `503`, or `200` with the status `degraded` | the database cannot be reached or takes no changes, or the admission keys cannot be read from OpenBao |
| OpenBao is sealed or has no leader | the services run until their credentials end, then stop |
| Age of the newest backup, and of the last rehearsed restore | how much you would lose |

The mail metrics are off until you set `PERMESI_METRICS_ADDR`, see
[authentication operations](authentication-operations.md).

## Limits of the rehearsal

It uses one PostgreSQL and one OpenBao node with a single unseal key, logical dumps and small data. It
does not cover auto-unseal, a failover between nodes, WAL archives, the image bucket or how long your
data takes to restore. Rehearse those with your own backups on separate machines.
