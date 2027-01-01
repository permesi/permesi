-- Run once as the owner of the Permesi tables after restoring a backup, before Permesi starts.
-- A backup brings back sign-ins that were ended since it was taken, so this ends all of them:
-- browser sessions, and the refresh tokens of connected applications. Everybody signs in again.
-- Not as the administrator: triggers of the tables run with the rights of whoever changes them.
-- docs/backup-recovery.md says how to get a login of the owner.
\set ON_ERROR_STOP on
BEGIN;
DELETE FROM user_sessions;
DELETE FROM provider_exchanges;
UPDATE oauth_refresh_families SET revoked_at = clock_timestamp(), revocation_reason = 'recovery'
    WHERE revoked_at IS NULL;
COMMIT;
