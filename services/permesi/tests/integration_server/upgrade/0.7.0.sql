-- What a used database of 0.7.0 holds. Later releases get these rows as well, and then those of
-- the files up to their own. Rows at the edge of a rule, and rows that the daily cleanup would
-- remove, are here on purpose. The test replaces https://issuer.example by the address of the
-- service, and {password} by the record of a real password.
INSERT INTO users (id, email, opaque_registration_record, display_name, locale, status, email_verified_at,
    created_at, last_login_at, last_login_tracking_since) VALUES
    ('a1000000-0000-4000-8000-000000000001', 'alice@example.com', {password}, 'Alice', 'en', 'active',
        now() - INTERVAL '400 days', now() - INTERVAL '400 days', now() - INTERVAL '1 day', now() - INTERVAL '400 days'),
    ('a1000000-0000-4000-8000-000000000002', 'bob@example.com', '\x02', NULL, NULL, 'disabled', now() - INTERVAL '9 days',
        now() - INTERVAL '9 days', NULL, now() - INTERVAL '9 days'),
    ('a1000000-0000-4000-8000-000000000003', 'carol@example.com', '\x03', NULL, NULL, 'pending_verification', NULL,
        now(), NULL, now()),
    ('a1000000-0000-4000-8000-000000000004', 'dave@example.com', '\x04', 'Dave', 'de', 'active', now(), now(), now(), now()),
    ('a1000000-0000-4000-8000-000000000005', 'erin@example.com', '\x05', NULL, NULL, 'active', now(), now(), now(), now()),
    -- Nobody confirmed this one. The daily cleanup removes it, the upgrade must not.
    ('a1000000-0000-4000-8000-000000000006', 'frank@example.com', '\x06', NULL, NULL, 'pending_verification', NULL,
        now() - INTERVAL '40 days', NULL, now() - INTERVAL '40 days'),
    -- The longest address.
    ('a1000000-0000-4000-8000-000000000007', repeat('a', 243) || '@example.com', '\x07', repeat('n', 255), 'en',
        'active', now(), now(), NULL, now());

INSERT INTO user_roles (user_id, role, assigned_by) VALUES
    ('a1000000-0000-4000-8000-000000000001', 'owner', NULL),
    ('a1000000-0000-4000-8000-000000000004', 'editor', 'a1000000-0000-4000-8000-000000000001');
INSERT INTO role_audit_log (actor_id, target_id, previous_role, new_role, created_at) VALUES
    (NULL, 'a1000000-0000-4000-8000-000000000001', NULL, 'owner', now() - INTERVAL '400 days'),
    ('a1000000-0000-4000-8000-000000000001', uuidv4(), 'member', 'admin', now() - INTERVAL '2 years');
INSERT INTO platform_operators (user_id, enabled, created_by, note) VALUES
    ('a1000000-0000-4000-8000-000000000001', TRUE, NULL, 'first'),
    ('a1000000-0000-4000-8000-000000000002', FALSE, 'a1000000-0000-4000-8000-000000000001', NULL);
INSERT INTO platform_operator_enable_requests (target_id, requested_by, reason) VALUES
    ('a1000000-0000-4000-8000-000000000004', 'a1000000-0000-4000-8000-000000000001', 'incident_recovery');
-- Every action and every proof that 0.7.0 knew.
INSERT INTO platform_operator_audit_log (actor_id, target_id, action, reason, requested_by, method)
SELECT alice, CASE WHEN action IN ('bootstrap','elevate') THEN alice ELSE bob END, action, 'administrative',
    CASE action WHEN 'enable' THEN dave END, method
FROM (VALUES ('a1000000-0000-4000-8000-000000000001'::uuid, 'a1000000-0000-4000-8000-000000000002'::uuid,
        'a1000000-0000-4000-8000-000000000004'::uuid)) AS people (alice, bob, dave),
    (VALUES ('bootstrap','openbao_token'), ('bootstrap','operator_link'), ('elevate','openbao_token'),
        ('elevate','passkey'), ('elevate',NULL), ('request_enable',NULL), ('enable',NULL), ('disable',NULL)) AS done (action, method);
INSERT INTO operator_link (code_hash, email, expires_at)
VALUES (sha256('link'), 'alice@example.com', clock_timestamp() + INTERVAL '6 days');
INSERT INTO user_lifecycle_audit_log (actor_id, target_id, action, reason, previous_status, new_status, outcome) VALUES
    ('a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000002', 'suspend', 'abuse', 'active', 'disabled', 'changed'),
    ('a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000002', 'suspend', 'administrative', 'disabled', 'disabled', 'unchanged'),
    ('a1000000-0000-4000-8000-000000000001', uuidv4(), 'reactivate', 'incident_resolved', 'disabled', 'pending_verification', 'changed');
INSERT INTO user_deletion_audit_log (actor_id, target_id, created_at) VALUES (uuidv4(), uuidv4(), now() - INTERVAL '2 years');
INSERT INTO user_profile_audit_log (actor_id, target_id, display_name_changed, locale_changed) VALUES (uuidv4(), uuidv4(), TRUE, FALSE);

-- Sessions: in use (its token is `session`), opened with a second factor only, ended, and past
-- the time after which the cleanup deletes them.
INSERT INTO user_sessions (id, user_id, session_hash, created_at, auth_time, local_auth_at, last_seen_at, expires_at) VALUES
    ('a2000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000001', sha256('session'),
        now() - INTERVAL '1 minute', now() - INTERVAL '1 minute', now() - INTERVAL '1 minute', now(), now() + INTERVAL '8 hours'),
    ('a2000000-0000-4000-8000-000000000002', 'a1000000-0000-4000-8000-000000000001', sha256('no local proof'),
        now(), now(), NULL, NULL, now() + INTERVAL '8 hours'),
    ('a2000000-0000-4000-8000-000000000003', 'a1000000-0000-4000-8000-000000000004', sha256('ended'),
        now() - INTERVAL '2 days', now() - INTERVAL '2 days', now() - INTERVAL '2 days', NULL, now() - INTERVAL '1 day'),
    ('a2000000-0000-4000-8000-000000000004', 'a1000000-0000-4000-8000-000000000004', sha256('old'),
        now() - INTERVAL '30 days', now() - INTERVAL '30 days', now() - INTERVAL '30 days', NULL, now() - INTERVAL '29 days');
INSERT INTO user_mfa_bootstrap_sessions (user_id, session_hash, local_auth, expires_at) VALUES
    ('a1000000-0000-4000-8000-000000000004', sha256('bootstrap'), TRUE, now() + INTERVAL '10 minutes'),
    ('a1000000-0000-4000-8000-000000000004', sha256('bootstrap of a provider'), FALSE, now() + INTERVAL '10 minutes');
INSERT INTO user_mfa_challenge_sessions (user_id, session_hash, failed_attempts, max_attempts, local_auth, created_at, expires_at) VALUES
    ('a1000000-0000-4000-8000-000000000004', sha256('challenge'), 4, 20, TRUE, now(), now() + INTERVAL '10 minutes'),
    ('a1000000-0000-4000-8000-000000000005', sha256('old challenge'), 0, 5, FALSE, now() - INTERVAL '2 days', now() - INTERVAL '1 day');

-- Passkeys, security keys, authenticator apps and recovery codes.
INSERT INTO passkeys (credential_id, user_id, label, passkey_data, trusted_at) VALUES
    ('\x0101', 'a1000000-0000-4000-8000-000000000001', 'Opens the admin pages', '\x01', now()),
    ('\x0102', 'a1000000-0000-4000-8000-000000000001', NULL, '\x01', NULL);
INSERT INTO passkey_audit_log (user_id, credential_id, action, ip_address, user_agent) VALUES
    ('a1000000-0000-4000-8000-000000000001', '\x0101', 'registered', '192.0.2.1', 'Example'),
    ('a1000000-0000-4000-8000-000000000001', NULL, 'deleted', '2001:db8::1', NULL);
INSERT INTO platform_operator_elevations (session_id, operator_revision, expires_at, credential_id)
SELECT 'a2000000-0000-4000-8000-000000000001', token_revision, now() + INTERVAL '10 minutes', '\x0101'::bytea
FROM platform_operators WHERE user_id = 'a1000000-0000-4000-8000-000000000001';
INSERT INTO security_keys (credential_id, user_id, label, public_key, sign_count)
VALUES ('\x0201', 'a1000000-0000-4000-8000-000000000005', 'Key', '\x01', 9223372036854775807);
INSERT INTO security_key_audit_log (user_id, credential_id, action)
VALUES ('a1000000-0000-4000-8000-000000000005', '\x0201', 'registered');
INSERT INTO totp_deks (dek_id, status, wrapped_dek) VALUES
    ('a3000000-0000-4000-8000-000000000001', 'active', 'vault:v1:active'),
    ('a3000000-0000-4000-8000-000000000002', 'decrypt_only', 'vault:v1:older'),
    ('a3000000-0000-4000-8000-000000000003', 'retired', 'vault:v1:retired');
INSERT INTO totp_credentials (credential_id, user_id, dek_id, seed_ciphertext, confirmed_at, last_step, failures, locked_until) VALUES
    ('a3000000-0000-4000-8000-000000000011', 'a1000000-0000-4000-8000-000000000004',
        'a3000000-0000-4000-8000-000000000002', '\x01', now(), 5, 3, now() + INTERVAL '1 minute'),
    ('a3000000-0000-4000-8000-000000000012', 'a1000000-0000-4000-8000-000000000005',
        'a3000000-0000-4000-8000-000000000001', '\x01', NULL, NULL, 0, NULL);
INSERT INTO totp_audit_log (user_id, credential_id, action)
VALUES ('a1000000-0000-4000-8000-000000000004', 'a3000000-0000-4000-8000-000000000011', 'enrolled');
INSERT INTO user_mfa_state (user_id, state, recovery_batch_id) VALUES
    ('a1000000-0000-4000-8000-000000000001', 'disabled', NULL),
    ('a1000000-0000-4000-8000-000000000004', 'enabled', 'a3000000-0000-4000-8000-000000000021'),
    ('a1000000-0000-4000-8000-000000000005', 'required_unenrolled', NULL);
INSERT INTO user_mfa_recovery_codes (user_id, batch_id, code_hash, used_at)
SELECT 'a1000000-0000-4000-8000-000000000004', 'a3000000-0000-4000-8000-000000000021', 'code ' || number,
    CASE number WHEN 1 THEN now() END FROM generate_series(1, 10) AS number;
-- Every purpose of a ceremony that waits for its second step.
INSERT INTO webauthn_exchanges (id_hash, purpose, origin, rp_id, user_id, session_hash, sealed_state, created_at, expires_at)
SELECT sha256(purpose::bytea), purpose, 'https://permesi.localhost', 'permesi.localhost',
    CASE WHEN purpose <> 'passkey_login' THEN 'a1000000-0000-4000-8000-000000000001'::uuid END,
    CASE WHEN purpose <> 'passkey_login' THEN sha256('session') END, convert_to(repeat('s', 40), 'UTF8'), now(), now() + INTERVAL '5 minutes'
FROM unnest('{passkey_registration,passkey_login,passkey_operator,security_key_registration,security_key_authentication}'::text[]) AS purpose;
INSERT INTO opaque_exchanges (id_hash, purpose, user_id, credential_hash, session_hash, sealed_state, created_at, expires_at) VALUES
    (sha256('unknown address'), 'login', NULL, NULL, NULL, convert_to(repeat('s', 41), 'UTF8'), now() - INTERVAL '2 hours', now() - INTERVAL '1 hour'),
    (sha256('login'), 'login', 'a1000000-0000-4000-8000-000000000001', sha256('c'), NULL, convert_to(repeat('s', 4096), 'UTF8'), now(), now() + INTERVAL '5 minutes'),
    (sha256('reauth'), 'reauth', 'a1000000-0000-4000-8000-000000000001', sha256('c'), sha256('session'), convert_to(repeat('s', 99), 'UTF8'), now(), now() + INTERVAL '5 minutes');

-- Mail in every state. Each one holds the places it was given.
INSERT INTO email_verification_tokens (id, user_id, token_hash, created_at, expires_at, consumed_at) VALUES
    ('a4000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000003', sha256('verify'), now(), now() + INTERVAL '1 day', NULL),
    (uuidv4(), 'a1000000-0000-4000-8000-000000000001', sha256('verified'), now() - INTERVAL '20 days', now() - INTERVAL '19 days', now() - INTERVAL '20 days');
INSERT INTO password_reset_tokens (id, user_id, token_hash, user_revision, created_at, expires_at, consumed_at)
SELECT 'a4000000-0000-4000-8000-000000000002'::uuid, id, sha256('reset'), authorization_revision, now(), now() + INTERVAL '30 minutes', NULL::timestamptz
FROM users WHERE email = 'dave@example.com'
UNION ALL SELECT uuidv4(), id, sha256('old reset'), uuidv4(), now() - INTERVAL '9 days', now() - INTERVAL '8 days', now() - INTERVAL '9 days'
FROM users WHERE email = 'dave@example.com';
INSERT INTO email_outbox_policy (pending_cap, retained_cap) VALUES (10000, 20000) ON CONFLICT DO NOTHING;
INSERT INTO email_outbox (id, to_email, purpose, user_id, user_revision, verification_id, reset_id, deliver_by, message_id,
    sealed_payload, key_id, claim_id, claim_expires_at, attempts)
SELECT 'a4000000-0000-4000-8000-000000000011'::uuid, email, 'verify_email', id, authorization_revision,
    'a4000000-0000-4000-8000-000000000001'::uuid, NULL::uuid, now() + INTERVAL '1 day', '<1@example.com>',
    convert_to(repeat('s', 42), 'UTF8'), 'old', NULL::uuid, NULL::timestamptz, 0 FROM users WHERE email = 'carol@example.com'
UNION ALL SELECT 'a4000000-0000-4000-8000-000000000012', email, 'password_reset', id, authorization_revision,
    NULL, 'a4000000-0000-4000-8000-000000000002', now() + INTERVAL '30 minutes', '<2@example.com>',
    convert_to(repeat('s', 8192), 'UTF8'), 'old', uuidv4(), now() + INTERVAL '1 minute', 3 FROM users WHERE email = 'dave@example.com';
INSERT INTO email_outbox (id, to_email, purpose, user_id, user_revision, deliver_by, message_id, status, outcome, created_at, terminal_at)
SELECT uuidv4(), 'alice@example.com', purpose, 'a1000000-0000-4000-8000-000000000001', uuidv4(), now() - INTERVAL '39 days', format('<%s-%s@example.com>', purpose, outcome),
    status::email_outbox_status, outcome, now() - INTERVAL '40 days', now() - INTERVAL '40 days'
FROM unnest('{verify_email,password_reset}'::text[]) AS purpose,
    (VALUES ('sent','smtp_accepted'), ('failed','smtp_rejected'), ('failed','expired'), ('failed','cancelled')) AS ended (status, outcome);
UPDATE email_outbox_slot SET holder = mail.id
FROM (SELECT id, (row_number() OVER (ORDER BY id))::integer AS number FROM email_outbox) AS mail
WHERE kind = 'retained' AND slot_no = number;
UPDATE email_outbox_slot SET holder = mail.id
FROM (SELECT id, (row_number() OVER (ORDER BY id))::integer AS number FROM email_outbox WHERE status = 'pending') AS mail
WHERE kind = 'pending' AND slot_no = number;

-- Every built-in provider, one of them turned off, and people connected to them.
INSERT INTO identity_providers (provider, client_id, client_secret, enabled, address) VALUES
    ('google', repeat('c', 255), 'vault:v1:google', TRUE, NULL),
    ('github', 'github', 'vault:v1:github', FALSE, NULL),
    ('gitlab', 'gitlab', 'vault:v1:gitlab', TRUE, 'https://gitlab.example.com'),
    ('microsoft', 'microsoft', 'vault:v1:microsoft', TRUE, 'common'),
    ('discord', 'discord', 'vault:v1:discord', TRUE, NULL),
    ('permesi', 'permesi', 'vault:v1:permesi', TRUE, 'https://' || repeat('a', 247));
INSERT INTO identity_provider_audit_log (provider, client_id, enabled, secret_replaced, actor_id, address, created_at)
SELECT provider, client_id, enabled, TRUE, CASE provider WHEN 'github' THEN NULL ELSE 'a1000000-0000-4000-8000-000000000001'::uuid END,
    address, now() - INTERVAL '2 years' FROM identity_providers;
INSERT INTO user_identities (user_id, provider, subject, last_used_at) VALUES
    ('a1000000-0000-4000-8000-000000000001', 'google', 'alice', now()),
    ('a1000000-0000-4000-8000-000000000001', 'github', repeat('1', 255), NULL),
    ('a1000000-0000-4000-8000-000000000004', 'google', 'dave', NULL);
INSERT INTO provider_exchanges (state_hash, browser_hash, provider, revision, purpose, user_id, session_hash, subject_tag, expires_at) VALUES
    (sha256('p1'), sha256('b'), 'google', uuidv4(), 'login', NULL, NULL, sha256('t'), clock_timestamp() + INTERVAL '10 minutes'),
    (sha256('p2'), sha256('b'), 'github', uuidv4(), 'connect', 'a1000000-0000-4000-8000-000000000001', sha256('session'), sha256('t'), clock_timestamp() + INTERVAL '10 minutes');

-- Applications: for everyone, for assigned people, turned off, and deleted with its name taken again.
INSERT INTO applications (id, name, access, issuer, created_by, disabled_at, deleted_at) VALUES
    ('a5000000-0000-4000-8000-000000000001', 'Shop', 'everyone', 'https://issuer.example', 'a1000000-0000-4000-8000-000000000001', NULL, NULL),
    ('a5000000-0000-4000-8000-000000000002', repeat('n', 255), 'assigned', 'https://issuer.example', 'a1000000-0000-4000-8000-000000000001', NULL, NULL),
    ('a5000000-0000-4000-8000-000000000003', 'Off', 'everyone', 'https://issuer.example', uuidv4(), now(), NULL),
    ('a5000000-0000-4000-8000-000000000004', 'Shop', 'everyone', 'https://issuer.example', uuidv4(), now(), now());
INSERT INTO application_users (application_id, user_id, status, assigned_by) VALUES
    ('a5000000-0000-4000-8000-000000000002', 'a1000000-0000-4000-8000-000000000001', 'allowed', 'a1000000-0000-4000-8000-000000000001'),
    ('a5000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000005', 'blocked', uuidv4());
INSERT INTO application_audit_log (application_id, actor_id, action, target_id, created_at) VALUES
    ('a5000000-0000-4000-8000-000000000001', uuidv4(), repeat('a', 40), uuidv4(), now() - INTERVAL '2 years');
INSERT INTO oauth_scopes (id, application_id, name, description, kind) VALUES
    ('a5000000-0000-4000-8000-000000000011', 'a5000000-0000-4000-8000-000000000001', 'orders:read', 'Read orders', 'application'),
    ('a5000000-0000-4000-8000-000000000012', 'a5000000-0000-4000-8000-000000000001', repeat('~', 128), repeat('d', 2048), 'application');
INSERT INTO oauth_clients (id, application_id, client_id, name, client_type, updated_at, disabled_at, deleted_at, backchannel_logout_uri) VALUES
    ('a5000000-0000-4000-8000-000000000021', 'a5000000-0000-4000-8000-000000000001', 'a5000000-0000-4000-8000-000000000031',
        'Web', 'public', now() - INTERVAL '1 day', NULL, NULL, 'https://shop.example/logout'),
    ('a5000000-0000-4000-8000-000000000022', 'a5000000-0000-4000-8000-000000000001', 'a5000000-0000-4000-8000-000000000032',
        'Server', 'confidential', now() - INTERVAL '1 day', NULL, NULL, NULL),
    ('a5000000-0000-4000-8000-000000000023', 'a5000000-0000-4000-8000-000000000001', uuidv4(), 'Off', 'public', now(), now(), NULL, NULL),
    ('a5000000-0000-4000-8000-000000000024', 'a5000000-0000-4000-8000-000000000001', uuidv4(), 'Deleted', 'confidential', now(), now(), now(), NULL);
INSERT INTO oauth_client_redirect_uris (client_id, redirect_uri) VALUES
    ('a5000000-0000-4000-8000-000000000021', 'https://shop.example/callback'),
    ('a5000000-0000-4000-8000-000000000021', 'http://127.0.0.1/callback'),
    ('a5000000-0000-4000-8000-000000000022', 'https://server.example/' || repeat('p', 2025));
INSERT INTO oauth_client_scopes (client_id, application_id, scope_id)
SELECT client.id, scope.application_id, scope.id FROM oauth_clients AS client JOIN oauth_scopes AS scope USING (application_id);
-- A secret that still works for a while, one that was ended long ago, and the current one.
INSERT INTO oauth_client_secrets (id, client_id, secret_hash) VALUES
    ('a5000000-0000-4000-8000-000000000041', 'a5000000-0000-4000-8000-000000000022', '$argon2id$retiring');
UPDATE oauth_client_secrets SET expires_at = clock_timestamp() + INTERVAL '50 minutes' WHERE id = 'a5000000-0000-4000-8000-000000000041';
INSERT INTO oauth_client_secrets (id, client_id, secret_hash) VALUES
    ('a5000000-0000-4000-8000-000000000042', 'a5000000-0000-4000-8000-000000000022', '$argon2id$ended');
UPDATE oauth_client_secrets SET revoked_at = clock_timestamp() - INTERVAL '100 days' WHERE id = 'a5000000-0000-4000-8000-000000000042';
INSERT INTO oauth_client_secrets (client_id, secret_hash) VALUES ('a5000000-0000-4000-8000-000000000022', '$argon2id$current');

-- Consents of both clients. The codes are `code 21` and `code 22`, and each was used.
INSERT INTO oauth_grants (id, user_id, client_id, application_id, audience)
SELECT ('a6000000-0000-4000-8000-0000000000' || right(client.id::text, 2))::uuid, 'a1000000-0000-4000-8000-000000000001', client.id, application.id, application.audience
FROM oauth_clients AS client JOIN applications AS application ON application.id = client.application_id
WHERE client.name IN ('Web', 'Server');
INSERT INTO oauth_grant_scopes (grant_id, client_id, application_id, scope_id)
SELECT g.id, client_id, application_id, scope_id FROM oauth_grants AS g JOIN oauth_client_scopes USING (client_id, application_id);
CREATE TEMP VIEW consented AS
SELECT g.id AS grant_id, g.client_id, g.application_id, g.user_id, g.audience, right(g.client_id::text, 2) AS number,
    application.issuer, account.authorization_revision,
    (SELECT min(redirect_uri) FROM oauth_client_redirect_uris AS uri WHERE uri.client_id = g.client_id AND redirect_uri LIKE 'https:%') AS redirect_uri,
    ARRAY(SELECT id FROM oauth_scopes AS scope WHERE scope.application_id = g.application_id AND name IN ('openid', 'offline_access', 'orders:read') ORDER BY name) AS scope_ids,
    ARRAY(SELECT name FROM oauth_scopes AS scope WHERE scope.application_id = g.application_id AND name IN ('openid', 'offline_access', 'orders:read') ORDER BY name) AS scope_names
FROM oauth_grants AS g JOIN applications AS application ON application.id = g.application_id JOIN users AS account ON account.id = g.user_id;
INSERT INTO oauth_authorization_requests (id, client_id, application_id, redirect_uri, scope_ids, scope_names, code_challenge, state, nonce,
    prompt, issuer, audience, browser_hash, csrf_hash, user_id, session_hash, expires_at)
SELECT ('a7000000-0000-4000-8000-0000000000' || number)::uuid, client_id, application_id, redirect_uri, scope_ids, scope_names, repeat('c', 43),
    repeat('s', 2048), repeat('n', 2048), 'consent', issuer, audience, sha256('browser'), sha256('csrf'), user_id, sha256('session'), now() + INTERVAL '30 minutes'
FROM consented;
-- Requests that wait, for somebody unknown and without openid, and one that nobody finished.
INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids, scope_names, code_challenge, state, nonce,
    prompt, issuer, audience, browser_hash, created_at, expires_at)
SELECT client_id, application_id, redirect_uri, scope_ids[3:3], scope_names[3:3], repeat('c', 43), NULL, NULL, prompt, issuer, audience,
    sha256('browser'), now() - age, now() - age + INTERVAL '10 minutes'
FROM consented, (VALUES ('default', INTERVAL '0'), ('none', INTERVAL '5 days')) AS waiting (prompt, age);
INSERT INTO oauth_authorization_codes (code_hash, request_id, grant_id, client_id, application_id, user_id, redirect_uri, scope_ids, scope_names,
    code_challenge, nonce, issuer, audience, auth_time, expires_at, authorization_revision)
SELECT sha256(('code ' || number)::bytea), ('a7000000-0000-4000-8000-0000000000' || number)::uuid, grant_id, client_id, application_id, user_id, redirect_uri, scope_ids,
    scope_names, repeat('c', 43), repeat('n', 2048), issuer, audience, now(), now() + INTERVAL '5 minutes', authorization_revision
FROM consented;
UPDATE oauth_authorization_codes SET consumed_at = clock_timestamp();
-- The refresh token of each is forty times B, the number of the client and A. The one it replaced
-- starts with C instead.
INSERT INTO oauth_refresh_families (id, source_code_hash, client_id, application_id, user_id, grant_id, authorization_revision, scope_ids,
    scope_names, issuer, audience, auth_time, issued_at, expires_at, idle_ttl_seconds)
SELECT ('a8000000-0000-4000-8000-0000000000' || number)::uuid, sha256(('code ' || number)::bytea), client_id, application_id, user_id, grant_id,
    authorization_revision, scope_ids, scope_names, issuer, audience, now(), clock_timestamp(), now() + INTERVAL '30 days', 604800
FROM consented;
UPDATE oauth_authorization_requests SET completed_at = clock_timestamp() WHERE user_id IS NOT NULL;
INSERT INTO oauth_refresh_tokens (token_hash, family_id, issued_at, expires_at)
SELECT sha256((repeat('C', 40) || right(id::text, 2) || 'A')::bytea), id, issued_at, issued_at + INTERVAL '7 days' FROM oauth_refresh_families;
UPDATE oauth_refresh_tokens SET consumed_at = clock_timestamp();
INSERT INTO oauth_refresh_tokens (token_hash, family_id, previous_hash, issued_at, expires_at)
SELECT sha256((repeat('B', 40) || right(id::text, 2) || 'A')::bytea), id, sha256((repeat('C', 40) || right(id::text, 2) || 'A')::bytea), clock_timestamp(), now() + INTERVAL '7 days'
FROM oauth_refresh_families;
INSERT INTO oauth_token_issuances (access_jti, code_hash, refresh_hash, access_token_hash, id_token_hash, grant_id, client_id, application_id,
    user_id, issuer, audience, scope_names, authorization_revision, issued_at, access_expires_at, id_expires_at)
SELECT ('a9000000-0000-4000-8000-0000000000' || number)::uuid, sha256(('code ' || number)::bytea), NULL::bytea, sha256(('access ' || number)::bytea),
    sha256(('id ' || number)::bytea), grant_id, client_id, application_id, user_id, issuer, audience, scope_names, authorization_revision,
    now(), now() + INTERVAL '5 minutes', now() + INTERVAL '5 minutes' FROM consented
UNION ALL SELECT ('a9000000-0000-4000-8000-0000000001' || number)::uuid, NULL, sha256((repeat('C', 40) || number || 'A')::bytea), sha256(('access again ' || number)::bytea),
    NULL, grant_id, client_id, application_id, user_id, issuer, audience, scope_names[2:3], authorization_revision, now(), now() + INTERVAL '1 hour', NULL
FROM consented;
DROP VIEW consented;
INSERT INTO oauth_access_revocations (access_jti) VALUES ('a9000000-0000-4000-8000-000000000021');
-- A consent that was withdrawn, which also leaves a message for the application.
INSERT INTO oauth_grants (id, user_id, client_id, application_id, audience)
SELECT 'a6000000-0000-4000-8000-000000000099'::uuid, 'a1000000-0000-4000-8000-000000000004', 'a5000000-0000-4000-8000-000000000021', id, audience
FROM applications WHERE id = 'a5000000-0000-4000-8000-000000000001';
UPDATE oauth_grants SET revoked_at = now() WHERE id = 'a6000000-0000-4000-8000-000000000099';
INSERT INTO oauth_logout_messages (client_id, subject, attempts) VALUES ('a5000000-0000-4000-8000-000000000021', uuidv4(), 7);

-- Every kind of sign-in activity, with the counters of failed and unfinished ones.
INSERT INTO sign_in_activity (kind, outcome, method, user_id, application_id, ip_address, country)
SELECT kind, 'success', method, 'a1000000-0000-4000-8000-000000000001',
    CASE kind WHEN 'app_sign_in' THEN 'a5000000-0000-4000-8000-000000000001'::uuid END, '192.0.2.1', 'DE'
FROM unnest('{login,app_sign_in,password_reset,session_ended,app_access_revoked,provider_connected,provider_disconnected}'::text[]) AS kind,
    unnest('{password,passkey,totp,security_key,recovery_code,existing_session,new_session,email_link,user,operator,application,password_change,system,provider:google}'::text[]) AS method;
INSERT INTO sign_in_activity (kind, outcome, method, user_id, attempts, bucket_start, bucket_key) VALUES
    ('login', 'failed', 'password', NULL, 12, date_trunc('hour', now()), '192.0.2.0/24'),
    ('login', 'incomplete', 'passkey', 'a1000000-0000-4000-8000-000000000001', 0, date_trunc('hour', now()), ''),
    ('login', 'failed', 'provider:github', 'a1000000-0000-4000-8000-000000000001', 1, now() - INTERVAL '2 years', 'x');
INSERT INTO sign_out_events (actor_id, accounts, sessions) VALUES ('a1000000-0000-4000-8000-000000000001', 5, 7), (NULL, 0, 0);

-- Limits: every action of 0.7.0, a running block and one that ended.
INSERT INTO auth_rate_limits (dimension, subject_hash, action, attempts, expires_at, strikes, blocked_until)
SELECT dimension, sha256('somebody'), action, 9223372036854775807, now() + INTERVAL '1 minute', 3, now() + INTERVAL '1 hour'
FROM unnest('{ip,account}'::text[]) AS dimension, unnest('{password_reset_request,password_reset_start,password_reset_finish,signup,login,
    reauthenticate,passkey_login,provider_login,webauthn_enrollment,mfa_verification,verify_email,resend_verification,mfa_recovery,authorize,
    token_exchange,token_revocation,userinfo,jwks_refresh,client_credentials_management,client_credentials_revocation,avatar_upload}'::text[]) AS action;
INSERT INTO auth_rate_limits (dimension, subject_hash, action, attempts, expires_at)
VALUES ('ip', sha256('long ago'), 'login', 1, now() - INTERVAL '9 days');
INSERT INTO network_blocks (network, action, country, asn, times, blocked_at, blocked_until)
SELECT '192.0.2.0/24', action, 'DE', 4294967295, 1, now() - INTERVAL '60 days', now() - INTERVAL '59 days'
FROM unnest('{signup,login,passkey_login,provider_login,resend_verification,password_reset_request}'::text[]) AS action;
INSERT INTO network_limit_requests (network, note, created_at) VALUES ('2001:db8::/48', repeat('n', 200), now() - INTERVAL '60 days');
INSERT INTO network_limits (network, asn, factor, reason, created_by, created_at, expires_at) VALUES
    ('192.0.0.0/16', NULL, 10, 'office', 'a1000000-0000-4000-8000-000000000001', now(), now() + INTERVAL '366 days'),
    (NULL, 1, 2, repeat('r', 200), NULL, now() - INTERVAL '20 days', now() - INTERVAL '10 days');
INSERT INTO network_bans (network, asn, reason, created_by, expires_at) VALUES
    ('198.51.100.0/24', NULL, 'test', 'a1000000-0000-4000-8000-000000000001', now() + INTERVAL '1 day'),
    (NULL, 64496, 'test', NULL, now() + INTERVAL '1 day');
INSERT INTO network_limit_events (actor_id, change, network, asn, action, factor, reason, ends_at, created_at)
SELECT uuidv4(), change, '192.0.2.0/24', NULL, 'login', 2, 'office', now() - INTERVAL '60 days', now() - INTERVAL '90 days'
FROM unnest('{raise,remove,unblock,dismiss,ban,lift_ban}'::text[]) AS change;
INSERT INTO admin_attempts (user_id, ip_address, country_code, is_failure, created_at)
VALUES ('a1000000-0000-4000-8000-000000000001', '192.0.2.1', 'DE', TRUE, now() - INTERVAL '9 days');

-- Public profiles, names, keys and images.
INSERT INTO user_public_profiles (user_id, username, profile_public, headline, bio, location, website_url, links) VALUES
    ('a1000000-0000-4000-8000-000000000001', 'alice', TRUE, repeat('h', 120), repeat('b', 500), repeat('l', 100), 'https://example.com', '["a","b","c","d","e","f","g","h"]'),
    ('a1000000-0000-4000-8000-000000000004', repeat('d', 32), FALSE, NULL, NULL, NULL, NULL, '[]');
INSERT INTO username_reservations (username, previous_user_id, reserved_at, reserved_until) VALUES
    ('formerly-alice', 'a1000000-0000-4000-8000-000000000001', now(), now() + INTERVAL '90 days'),
    ('free-again', NULL, now() - INTERVAL '90 days', now() - INTERVAL '1 day');
INSERT INTO username_withdrawal_events (actor_id, target_id, username, reason, hold_days, previous_holder_may_reclaim)
SELECT uuidv4(), uuidv4(), 'name', reason, 365, FALSE FROM unnest('{impersonation,trademark,offensive,policy,other}'::text[]) AS reason;
INSERT INTO user_public_keys (user_id, kind, algorithm, fingerprint, body, identities) VALUES
    ('a1000000-0000-4000-8000-000000000001', 'ssh', 'ssh-ed25519', 'SHA256:a', 'key', '{}'),
    ('a1000000-0000-4000-8000-000000000001', 'gpg', 'ed25519', 'b', repeat('k', 65536), array_fill('alice@example.com'::text, ARRAY[20]));
INSERT INTO public_key_audit_log (user_id, action, kind, fingerprint)
SELECT 'a1000000-0000-4000-8000-000000000001', action, kind, NULL FROM unnest('{add,remove,publish,hide}'::text[]) AS action, unnest('{ssh,gpg}'::text[]) AS kind;
INSERT INTO user_avatars (user_id, storage_key_prefix, byte_size_64, byte_size_128, byte_size_256, byte_size_512, sha256_etag)
VALUES ('a1000000-0000-4000-8000-000000000001', 'avatars/a1000000-0000-4000-8000-000000000001/a1000000-0000-4000-8000-000000000011', 1, 1, 1, 1, repeat('a', 64));
INSERT INTO avatar_storage_deletions (object_key, storage_key_prefix, attempts)
SELECT prefix || '/' || size || '.webp', prefix, 3 FROM (VALUES ('avatars/a1000000-0000-4000-8000-000000000001/a1000000-0000-4000-8000-000000000012')) AS old (prefix),
    unnest('{64,128,256,512}'::integer[]) AS size;
INSERT INTO avatar_moderation_events (actor_id, target_id, action, reason, image_sha256, storage_key_prefix, block_image, created_at)
SELECT uuidv4(), 'a1000000-0000-4000-8000-000000000001', action, reason, image,
    CASE WHEN reason IS NOT NULL AND image IS NOT NULL THEN 'avatars/a1000000-0000-4000-8000-000000000001/a1000000-0000-4000-8000-000000000013' END,
    action = 'remove' AND image IS NOT NULL, now() - INTERVAL '2 years'
FROM (VALUES ('remove', 'illegal', repeat('b', 64)), ('remove', 'other', NULL), ('remove_copy', 'sexual', repeat('b', 64)),
    ('allow_uploads', NULL, NULL), ('unblock_image', NULL, repeat('b', 64))) AS event (action, reason, image);
INSERT INTO user_image_switch_events (actor_id, enabled) VALUES (uuidv4(), TRUE), (uuidv4(), FALSE);
INSERT INTO human_check_events (actor_id, mode) VALUES (uuidv4(), 'off'), (uuidv4(), 'automatic'), (uuidv4(), 'always');
