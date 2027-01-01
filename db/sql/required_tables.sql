-- The tables of Permesi and the schema revision that brought each of them.
--
-- upgrade_permesi.sql and preflight.sql read it. The schema file creates a missing table again, empty,
-- and nobody would notice that its rows are gone. So both stop when a table of the revision that they
-- found is missing. A new table belongs in the line of the revision that brings it; a test compares
-- this list with every release.
SELECT pg_catalog.set_config('permesi_bootstrap.tables',
    '3: admin_attempts application_audit_log application_users applications auth_rate_limits '
    'avatar_moderation_events avatar_storage_deletions email_outbox email_outbox_policy '
    'email_outbox_slot email_verification_tokens human_check_events identity_provider_audit_log '
    'identity_providers network_bans network_blocks network_limit_events network_limit_requests '
    'network_limits oauth_access_revocations oauth_authorization_codes oauth_authorization_requests '
    'oauth_client_redirect_uris oauth_client_scopes oauth_client_secrets oauth_clients '
    'oauth_grant_scopes oauth_grants oauth_logout_messages oauth_refresh_families '
    'oauth_refresh_tokens oauth_scopes oauth_token_issuances opaque_exchanges operator_link '
    'passkey_audit_log passkeys password_reset_tokens platform_operator_audit_log '
    'platform_operator_elevations platform_operator_enable_requests platform_operators '
    'provider_exchanges public_key_audit_log role_audit_log roles security_key_audit_log '
    'security_keys sign_in_activity sign_out_events totp_audit_log totp_credentials totp_deks '
    'user_avatars user_deletion_audit_log user_identities user_image_switch_events '
    'user_lifecycle_audit_log user_mfa_bootstrap_sessions user_mfa_challenge_sessions '
    'user_mfa_recovery_codes user_mfa_state user_profile_audit_log user_public_keys '
    'user_public_profiles user_roles user_sessions username_reservations username_withdrawal_events '
    'users webauthn_exchanges;'
    '5: entry_rule_audit_log entry_rules user_origins;'
    '6: spent_admissions;'
    '7: email_registration_events;'
    '8: request_limit_events;'
    '11: application_machine_scopes application_machine_secrets application_machine_tokens '
    'application_machine_use application_machines', false) \g /dev/null
