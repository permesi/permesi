# Database ownership and runtime authority

Each service uses a dedicated PostgreSQL database. The trusted OpenBao database login
owns its service's application objects and can mint short-lived login roles. Those
logins inherit `permesi_runtime` or `genesis_runtime`; runtime roles never own schema
objects and have no login, role-creation, database-creation, replication or RLS-bypass
authority. A runtime role with additional memberships or privileged attributes makes
bootstrap fail rather than accepting an expanded trust boundary.

`00_init.sql` validates role attributes and memberships before granting authority.
Administrator passes pin `search_path` to trusted catalogs, qualify helper calls and
transfer ownership without executing application DDL/DML. Schemas and the
transactional verifier run through fresh connections authenticated as the service
owner. `SET ROLE` or `SET SESSION AUTHORIZATION` from an administrator session would
leave a restorable administrator identity and are not substitutes for this boundary.
`bootstrap_ownership.sql` transfers application relations, routines and
enum/domain types in the dedicated database's `public` schema and verifies the owner.
An unexpected object owner aborts the transaction. Extension members retain their
extension-managed ownership; PostgreSQL catalogs and shared objects are excluded.
There is no database-wide `REASSIGN OWNED BY postgres` or swallowed ownership error.
Owner membership is limited to its runtime group. The only
exception is PostgreSQL's ADMIN-only grant for safe login roles that belong
solely to that owner's runtime group; a live OpenBao lease must not prevent reapplication.
Unexpected inherited/settable or administrative memberships fail closed.

`separate_owner.sql` optionally moves the Permesi objects to `<prefix>permesi_schema_owner`, a role
without a login or memberships. The OpenBao login may administer and use that role, so it can mint a
login for a schema upgrade that acts as the owner for minutes. That login cannot create roles, reach
another database or become the OpenBao login, and runtime logins never get the role. A compromised
upgrade Job can change every Permesi table during that time, so it runs under an identity of its own.

`cleanup_role.sql` optionally creates `<prefix>permesi_cleanup` and `<prefix>genesis_cleanup` for a cleanup
that `pg_cron` does not run. Each may connect to its database and execute `daily_cleanup()`, which takes no arguments, and reads no
table. The script and the bootstrap refuse the role if anybody but the OpenBao login and the logins it made holds it.
OpenBao mints a login with that role for minutes. The Genesis runtime role still cannot execute the
partition maintenance.

The canonical runtime policy lives at the end of each service schema. Reapplication
revokes every table and column privilege before granting actual service operations.
Runtime roles have no table TRUNCATE, REFERENCES, TRIGGER or MAINTAIN privileges and
cannot create persistent schemas or tables. Applications and OAuth grants allow
revocation/soft deletion, not physical runtime deletion. Audit tables allow direct runtime
reads and inserts only; existing user-deletion cascades are not an audit-retention policy.
The fixed global role registry is read-only. Session/factor removal, authorization
configuration replacement and other existing child deletion operations retain their
required privileges. Refresh metadata and issuance receipts retain their existing
immutable and one-way transition rules. New tables and sequences require explicit
runtime grants instead of inheriting broad default authority.
Admin-attempt records permit only the existing `is_failure` success transition;
runtime credentials cannot rewrite their identity or timestamps.
Saved-consent checks retain PostgreSQL row-share locks. The runtime has UPDATE only on
`oauth_grant_scopes.scope_id` to acquire those locks; an immutable-binding trigger rejects
actual rewrites, including substitution with another registered, client-allowed scope.
It has no direct DELETE privilege on those rows. Explicit consent can still append
bindings, and existing client/scope retirement cascades still remove them.

These are service-role privileges, not database credentials per application or RLS.
Handlers continue enforcing identity, access to applications and delegated
authority. The trusted bootstrap/OpenBao owner credentials remain outside runtime
configuration and must be protected separately.

## Retained authorization history

The composite foreign keys from `oauth_refresh_families` and
`oauth_token_issuances` to `oauth_grants` use `ON DELETE CASCADE`. The runtime role has no direct DELETE on any of the three, nor on applications and clients,
so history goes only by expiry or with the account it belongs to. Nothing keeps an account from being deleted;
[deleting an account](account-deletion.md) says what remains. Deleting a user or
assigning a global role needs a recent sign-in. A role record in `role_audit_log` stays when the
account that got or gave the role is deleted, and prevents neither deletion. A deletion writes who deleted whom to `user_deletion_audit_log`, which keeps IDs only, for one year. A profile change made through user management is recorded the same way in
`user_profile_audit_log`: who changed which field of whom, without the values.  Privileged maintenance removes history under the existing expiry/retention
policy; live families and their spent predecessors remain protected.

`cleanup_expired_tokens()` is owned by the non-superuser service owner, explicitly
searches trusted tables before `pg_temp`, and is executable by the runtime role rather
than PUBLIC. The normal runtime cannot replace its implementation or bypass retention
by altering constraints or triggers. The trusted schema owner remains a privileged
maintenance identity and must not be used as the service runtime login.
Genesis partition rollover is executable only by its maintenance owner or an explicitly
authorized maintenance identity. Runtime credentials and PUBLIC cannot invoke its
parameterized retention/partition DDL. Scheduled jobs already run as `openbao_genesis`.

## Rollout and HA

A fresh deployment runs the unchanged `db/sql/00_init.sql` as
[SETUP.md](../SETUP.md#3-database-configuration-postgres-19) describes; the
[database SQL README](../db/sql/README.md#bootstrapping) has the bootstrap rules. The script
takes two distinct, nonempty owner passwords from `PERMESI_DB_OWNER_PASSWORD` and
`GENESIS_DB_OWNER_PASSWORD` and rejects missing, empty, equal or placeholder values before
it changes anything. It has no default password, loads no test data and creates no Genesis
client. It reconnects to each service database first as the administrator and then as that
database's owner. Those reconnects keep the administrator session's host, port and TLS
settings, so a verified connection (`sslmode=verify-full` with a root certificate) stays
verified, and each owner authenticates with its own password from a mode-0600 libpq passfile
with entries for the administrator and both owners. Inherited libpq variables such as
`PGPASSWORD` override that file, which is why the SETUP snippet clears them. Never
substitute a privileged session with `SET ROLE` to avoid an owner-login failure.

Ownership preflight, owner schema/grants and administrator post-verification use separate
transactions. A failed owner phase can leave a committed safe ownership repair; resolve the
failure and rerun with the original owner passwords, which a rerun uses and does not rotate.
Reapplying the same bootstrap format is the supported boundary, and writers should be
quiesced while it runs. Stop if ownership verification or the verifier fails. The bootstrap
creates what is missing, never drops a database or role, and refuses an unsupported existing
layout, such as an `email_outbox` that is not the current sealed-payload layout, instead of
migrating it. An existing database with an older or newer schema revision is refused before
anything changes, roles included; [the upgrade](../SETUP.md#upgrading-the-database) is a script of
its own. Once OpenBao has rotated its root credentials it owns the owner passwords: do
not change them with `ALTER ROLE`, and treat credential recovery on an existing cluster as a
separate operator procedure that this document doesn't cover.

The canonical bootstrap seeds no test client. Seeding is explicit and confined to
disposable development or test databases. After a schema change run `just db-upgrade`.
`just db-bootstrap` reapplies bootstrap and the
transactional verifier with that stack's per-checkout owner passwords, then applies
`seed_test_client.sql` as the Genesis owner. Production never applies that seed.

All replicas inherit the same PostgreSQL runtime policy through their own OpenBao-issued
credentials. No instance owns the shared tables, no authorization state moves into
process memory, and code/refresh transitions still use PostgreSQL locks and transactions.
The isolated runner now starts actual A/B/C processes, requires three distinct runtime
database identities, exchanges codes concurrently on all three, rotates A/B-issued
refresh authority on C, and checks replay-family revocation on every process.
This exercises three same-host replicas; it does not establish multi-host throughput
or network-failure coverage.
Keep PostgreSQL's `createrole_self_grant` empty for these OpenBao owners. An additional
INHERIT/SET grant on created logins is intentionally rejected during reapplication.

## Scope Boundaries & Verification

The schema owner is trusted to define its own schema and policy; the verifier cannot prove safety after that owner is compromised. Keep parameterized Genesis maintenance owner-only; validate its argument bounds before extending `EXECUTE` to a less-trusted maintenance role. The isolated scenario runner shares canonical SQL with `db/sql/` and keeps its Rust bootstrap orchestration aligned.

Run the database and OpenBao runtime privilege regressions with:

```sh
# Canonical bootstrap, ownership and grant repair, hostile role/object rejection,
# three independent runtime-login privilege checks, Genesis maintenance permissions,
# and receipts and refresh history that go only with their account:
cargo test --locked -p permesi --test database_privileges

# Real OpenBao credential issuance/revocation and non-superuser maintenance after reapplication:
cargo test --locked -p permesi --test openbao_db_runtime

# Multi-replica end-to-end runtime-role protocol suite and harness
# (requires Node 24 or later; install Better Auth fixture deps once on a clean checkout):
just oauth-scenario-better-auth-setup
just oauth-scenario --suite full --access-token-ttl-seconds 10
just oauth-scenario-harness-test
```

Database setup errors are failures and never count as skipped security coverage.

Genesis runtime can read the lookup columns `clients.id`, `uuid` and
`is_reserved`, insert four receipt columns through `tokens`, and read the
returned receipt ID. Maintenance owns the partitions. On the dedicated cluster
bootstrap, `genesis_connection_limit` (psql variable, default 32) and
`permesi_connection_limit` (default 48) bound the connections of all replicas together to
each database, so one instance cannot use up a shared server. New dynamic logins default to ten connections
each. Credential management connects to `postgres` so a full Genesis database
still permits revocation. Reserve cluster-wide connection capacity for the core
and management roles when sizing these limits. Restrict additional databases
through CONNECT ACLs or pg_hba rules. Shared storage, CPU and I/O remain shared.
