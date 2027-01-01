-- Run once as the owner of the Permesi tables after restoring a backup, before Permesi starts. It works
-- on the schema of every release since 0.7.0 and doesn't upgrade it.
--
-- A backup brings back what was ended or used since it was taken, so this ends all of it: sign-ins,
-- finished or not, and everything that works once, such as the link in a mail. Everybody signs in
-- again, and asks for a new mail. What stays is named at the end.
--
-- Not as the administrator: triggers of the tables run with the rights of whoever changes them.
-- docs/backup-recovery.md says how to get a login of the owner.
\set ON_ERROR_STOP on
BEGIN;
-- A schema named like the owner would come first, and could have tables with the same names.
SET LOCAL search_path = public, pg_temp;
-- Browser sessions, with the admin pages they opened, and the refresh tokens of applications.
DELETE FROM user_sessions;
UPDATE oauth_refresh_families SET revoked_at = clock_timestamp(), revocation_reason = 'recovery'
    WHERE revoked_at IS NULL;
-- Sign-ins that were not finished, with a password, passkey, second factor or provider.
DELETE FROM opaque_exchanges;
DELETE FROM webauthn_exchanges;
DELETE FROM user_mfa_bootstrap_sessions;
DELETE FROM user_mfa_challenge_sessions;
DELETE FROM provider_exchanges;
-- Sign-ins to applications, with their codes.
DELETE FROM oauth_authorization_requests;
-- The links to set a password and to confirm an address, with the mails that would still bring them.
UPDATE email_outbox SET status = 'failed', outcome = 'cancelled'
    WHERE status = 'pending' AND purpose IN ('password_reset', 'verify_email');
UPDATE password_reset_tokens SET consumed_at = GREATEST(clock_timestamp(), created_at) WHERE consumed_at IS NULL;
UPDATE email_verification_tokens SET consumed_at = GREATEST(clock_timestamp(), created_at) WHERE consumed_at IS NULL;
-- The link for the first operator, and operators that wait for the approval of a second one.
DELETE FROM operator_link;
DELETE FROM platform_operator_enable_requests;
-- Recovery codes stay, also those used since: without them, people who lost their device are locked
-- out. Notices about a change of an account are still sent; they let nobody in.
COMMIT;
