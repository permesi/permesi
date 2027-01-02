# Database SQL helpers

`db/sql/` is the single source of truth for Permesi IAM database schemas and bootstrap helpers.

## Bootstrapping

- `00_init.sql` — creates databases, roles, grants, and loads service schemas. Run it once at a time on a server.
- `preflight.sql` — part of `00_init.sql`: checks the databases of Permesi and Genesis first. If one has an older
  or newer schema, it stops before anything is changed and names the upgrade script.
- `required_tables.sql` — the tables of each revision of Permesi. Add a new table here; the bootstrap and the upgrade
  stop when one is missing.
- `01_genesis.sql` — Genesis schema (includes `partitioning.sql`).
- `02_permesi.sql` — Permesi schema, retained-history constraints and canonical runtime privilege policy.
- `upgrade_permesi.sql` — offline upgrade from every release since 0.7.0, but not from 0.6; see
  [SETUP.md](../../SETUP.md#upgrading-the-database). The first schema change after a release raises
  the revision in `02_permesi.sql` (twice), `preflight.sql`, this file, `upgrade_permesi_body.sql` and `SCHEMA_REVISION`; a test compares them.
  A step that was released is never changed afterwards, only followed by a new one.
  `just bump` adds the new version to
  [`releases.txt`](../../services/permesi/tests/integration_server/upgrade/releases.txt). Add the rows that only
  it can store to a file beside that list. The upgrade tests and CI take the releases from there, once they have a tag.
- `upgrade_genesis.sql` — the same for Genesis, whose revision is in `01_genesis.sql` (twice), in
  `preflight.sql`, this file, `upgrade_genesis_body.sql`, `verify_genesis.sql` and `SCHEMA_REVISION` of that service. A test compares them too.
- `try_upgrade_permesi.sql`, `try_upgrade_genesis.sql` — try the upgrade and never do it; see
  [SETUP.md](../../SETUP.md#try-the-upgrade-first).
- `upgrade_permesi_body.sql`, `upgrade_genesis_body.sql` — what the upgrade and its trial do. The file that somebody runs
  says which of the two it is; nothing from outside can change that.
- `upgrade_steps.sql` — part of both upgrades and their trials: the options, the locks, and the message that names who
  holds one. If the service is still connected, an upgrade prints the line `permesi-upgrade: service-connected` or
  `genesis-upgrade: service-connected` to the standard output and fails. A program that waits for the service should
  look for this whole line there, not for a part of the error message.
- `separate_owner.sql` — optional and once: gives the Permesi tables to a role without a login, so that
  OpenBao can issue a short-lived login for an upgrade. `act_as_owner.sql` makes the bootstrap and the
  upgrade act as that role where it exists.
- `cleanup_role.sql` — optional and once per database: a role that may only run the daily cleanup, for a
  scheduler other than `pg_cron`; see [SETUP.md](../../SETUP.md#daily-cleanup-without-pg_cron).
- `verify_genesis.sql` — check of the Genesis schema, which also stores one receipt as the service and undoes it; the upgrade and `check.sql` run it.
- `after_restore.sql` — ends the sign-ins and one-time links that a restored backup brought back; see
  [backup and recovery](../../docs/backup-recovery.md).
- `bootstrap_ownership.sql` — bounded application-object ownership transfer and runtime-role checks.
- `seed_test_client.sql` — optional test-only seed client for Genesis.
- `instance.sql` — names of the databases and roles a run is about. `-v instance=<name>` makes
  `00_init.sql`, `cron_jobs.sql` and `check.sql` work on a [second instance](../../docs/second-instance.md).
- `cron_jobs.sql` — **only place** where pg_cron jobs are registered (run against `postgres`).
- `check.sql` — post-bootstrap verification (run against `postgres`). The administrator reads system
  catalogs only; `-v owner_login=1` lets the owners check their own databases as well.
- `reset_all.sql` — destructive reset for dev/test (run against `postgres`).

Run the shipped `00_init.sql` with PostgreSQL 19 `psql` as the cluster
administrator, starting in the `postgres` maintenance database, using the invocation in
[SETUP.md](../../SETUP.md#3-database-configuration-postgres-19). Supply distinct,
nonempty passwords for `openbao_permesi` and `openbao_genesis` through
`PERMESI_DB_OWNER_PASSWORD` and `GENESIS_DB_OWNER_PASSWORD` in a protected
process environment; the former bootstrap placeholder is rejected. Use a
mode-0600 libpq passfile (`PGPASSFILE`) with entries for the administrator's
connections and the two database owners: schema setup reconnects as each
authenticated owner. That section builds the passfile.

Do not put passwords in arguments or run this session with external SQL or
parameter tracing. A current-format rerun uses the existing owner passwords
and does not rotate them. The canonical bootstrap does not load test data.
Apply `seed_test_client.sql` separately as the Genesis owner only in a
disposable development or test database that needs the test client.

`users.last_login_at` stays empty until the first completed sign-in, and
`last_login_tracking_since` says since when it is recorded. Full
OPAQUE/passkey login and completion of required MFA record UTC database time in the
same transaction as session issuance; reauthentication of an existing full session,
OAuth consent and refresh do not. Updates are monotonic even when an older transaction
commits later.


`02_permesi.sql` describes a new database. An existing one is changed only by `upgrade_permesi.sql`,
and one of Genesis only by `upgrade_genesis.sql`; see
[SETUP.md](../../SETUP.md#upgrading-the-database). An upgraded table has the same columns as a new one, but
maybe in another order: `oauth_clients.auth_method` is the sixth column in a new database and the last one after an
upgrade. The order is not guaranteed, so name the columns in your own queries and in `COPY`. There is no row-level security. Codes, browser bindings and
CSRF values of an authorization are stored as hashes, for a limited time and for one use. The cleanup function
removes expired OAuth state after seven days.

Confidential credential management adds nullable `oauth_client_secrets.expires_at`,
a unique index for the non-revoked current credential, and triggers that make identity/
hash fields immutable under updates, revocation irreversible under updates, initial
retirement bounded to 3600 seconds, existing deadlines nonextendable, and live retiring
overlap singular. Inserts require live initial state and assign creation time in PostgreSQL.
Credential APIs neither automatically delete history nor issue tokens. The schema also adds
independent credential-management and revocation actions to the existing shared rate-limit table.
Both schema reapplication and bootstrap revoke DELETE/TRUNCATE on credential history
from the runtime role. Applications and grants do not have runtime DELETE authority;
retained issuance/refresh foreign keys restrict indirect parent deletion.
Integration tests reapply the canonical script with an issued credential present,
run `verify_permesi.sql`, and verify that authentication still works afterward.

Current token issuance adds immutable hash-only receipts; refresh tokens add
`oauth_refresh_families` and `oauth_refresh_tokens`, retaining spent lineage until
absolute family expiry plus seven days. Runtime users can insert/read families and tokens, revoke families and
consume tokens, but cannot rewrite bindings or directly erase replay history. See
[refresh policy](../../docs/oauth-refresh-tokens.md) for rotation, consent and revision invalidation.
Deleting an account deletes its grants, receipts and refresh families with it; only an enabled operator cannot be
deleted ([account deletion](../../docs/account-deletion.md)). Deleting an application keeps its rows. See [database hardening](../../docs/database-hardening.md)
for the privilege matrix, migration boundary and completed validation evidence.

Both `cleanup_expired_tokens()` and `genesis_tokens_rollover()` explicitly search trusted
`public` objects before `pg_temp`, with PostgreSQL's implicit trusted catalog search.
Temporary tables/views must never execute caller-defined code under a function owner's
authority. OpenBao integration tests exercise harmless temporary-object rejection on
initial and replacement Permesi runtime credentials. Genesis runtime credentials are
denied parameterized partition maintenance; the maintenance owner retains execution,
including the temporary-catalog regression. Scheduled jobs already use `openbao_genesis`.
Bootstrap transfers only application objects in each dedicated service database and
fails on unexpected owners, privileged runtime roles or unsafe owner memberships.
Catalog-only administrator passes pin trusted lookup paths; separate authenticated
owner connections apply schemas and transactional verification. `SET ROLE`
inside an administrator connection is not an owner security boundary. Catalogs and extension-managed members retain their
own ownership. Future tables/sequences require explicit runtime grants; broad
default grants are removed. See [database hardening](../../docs/database-hardening.md)
for the privilege model, rollout guidance, and verification commands.

Each change to the public and protocol request rates appends a row to
`request_limit_events`. The latest event supplies the override for each surface.
A null rate selects the replica's deployment configuration. The runtime role
reads events and inserts an actor and the two rates. PostgreSQL assigns the event
order and timestamp, and enforces the inclusive 64–1024 override bounds.

## Runtime role & grant checks

Shared OPAQUE state adds `opaque_exchanges`: hashed external references, AEAD-sealed
server transcripts, purpose/user/password-revision/session bindings and bounded
database-clock expiration. Bootstrap
and reapplication apply narrow SELECT/INSERT/DELETE runtime privileges, explicitly
revoking MAINTAIN as well as mutation/DDL-related privileges. Expired
exchanges are pruned during new starts and existing maintenance. See
[deployment and retention](../../docs/opaque-exchanges.md); encrypted WAL/backups
follow ordinary database retention and are not cryptographically erased by row removal.

WebAuthn adds `webauthn_exchanges` with separate ceremony purposes, sealed protocol state,
hashed references and current user/session/subject bindings. Its runtime permissions and
single-attempt consumption match the shared exchange boundary described in
[WebAuthn exchanges](../../docs/webauthn-exchanges.md).

The first operator can be named by a one-time link. `operator_link` keeps the hash of its code, one
row at most. The runtime role can read and spend it but not make one: `create_operator_link` runs
with the rights of the owner and is granted to nobody by default. See
[the first operator](../../docs/operator-designation.md#the-first-operator).

Sign-in providers add `identity_providers` with the encrypted client secret, the append-only
`identity_provider_audit_log`, `user_identities` with the connected accounts, and the transient
`provider_exchanges`. The runtime role can't move a connection to another account. See
[sign-in providers](../../docs/sign-in-providers.md).

Revision 10 lets a confidential client ask for `openid` without a `nonce`. The trigger
`require_oauth_nonce` on `oauth_authorization_requests` and `oauth_authorization_codes` still refuses
that for public clients. `openid` alone decides whether a code leads to an ID token.
It also adds `end_lost_entry(start, portion)`, which ends what a limited number of accounts lost. The
service calls it for one portion after the other, and `end_lost_entry()` for the cleanup does all at once.

Revision 11 adds `oauth_clients.auth_method`, the one way a client may authenticate. Existing clients get
the way they use. Releases up to 0.7.7 do not know the column; when one adds a client, a trigger fills it from the
kind. Another trigger refuses a secret for a client that does not authenticate with one. The service
cannot change the method.

It also adds the machines of an application: `application_machines`, `application_machine_scopes` and
`application_machine_secrets`, `application_machine_tokens` with the hashes of issued tokens and
`application_machine_use` with the networks that used a secret. Foreign keys let a machine have only
scopes that its own application defines. Triggers keep an end from being undone and allow two valid
secrets at most. The service can delete rows only of `application_machine_scopes` and writes
`application_machine_use` through `record_application_machine_use`, which keeps 50 networks for each
machine. The daily cleanup removes tokens a day after their end, networks after 30 days and ended
secrets after 90. Releases up to 0.7.7 ignore all of these tables.

Revision 9 prepares `identity_providers` for servers that operators add; the service can't add one
yet. Their `provider` starts with `oidc_`, and they need every new column except `userinfo_endpoint`.
All other rows have none of them. `address` is the exact issuer, which only one added server can have.
The runtime role may delete rows of this table, but the trigger `protect_identity_provider` lets go only
of an added server that is off and has no entry rules, and the foreign keys keep one that has
connected accounts or accounts that came from there.

Revision 7 adds the append-only `email_registration_events` table. Each change records the operator
and the new setting. `email_registration_enabled()` reads the latest event by ID and defaults to
on before the first event. The `email_live_capability` view applies it to pending verification mail
only. See [registration with email](../../docs/registration-security.md#registration-with-email).

Public identity and universal avatars add `user_public_profiles`, `username_reservations`,
`user_avatars`, `avatar_storage_deletions`, and the append-only operator histories
`user_image_switch_events`, `avatar_moderation_events` and `username_withdrawal_events`, along with triggers for display-name revision
bumps, deletion quarantine, and S3 object cleanup, plus narrow `permesi_runtime` grants
(`DELETE` is withheld on `user_public_profiles`). PostgreSQL stores only avatar metadata and
versioned S3 object key prefixes (`avatars/{public_id}/{avatar_version}`)—all image binaries
live in S3-compatible object storage accessed via `s3m-core` (RustFS in local dev and
integration tests). `permesi` verifies the exact schema and required runtime privileges at startup and fails fast if the
database has not been initialized from the current `02_permesi.sql`. Existing user accounts
stay private (`state: "uninitialized"`) until the user opts in.

Use these psql commands to verify runtime roles and grants after bootstrap:

```sql
-- roles + membership
\du+ openbao_genesis
\du+ genesis_runtime
\du+ openbao_permesi
\du+ permesi_runtime

-- database-level grants (run in postgres)
\l+ genesis
\l+ permesi

-- schema/table grants (genesis)
\c genesis
\dn+ public
\dp public.clients
\dp public.tokens
\dp public.tokens_default

-- schema/table grants (permesi)
\c permesi
\dn+ public
\dp public.users
\dp public.user_sessions
\dp public.email_outbox

-- default privileges (future tables)
\c genesis
SELECT * FROM pg_default_acl WHERE defaclnamespace = 'public'::regnamespace;
\c permesi
SELECT * FROM pg_default_acl WHERE defaclnamespace = 'public'::regnamespace;

-- programmatic checks (examples)
\c genesis
SELECT has_column_privilege('genesis_runtime', 'public.clients', 'uuid', 'SELECT') AS client_lookup;
\c permesi
SELECT has_table_privilege('permesi_runtime', 'public.users', 'SELECT') AS users_select;
```
