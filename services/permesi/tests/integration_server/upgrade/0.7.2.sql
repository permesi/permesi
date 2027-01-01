-- What only 0.7.2 and later can hold: people who came in through a provider and have no password.
UPDATE identity_providers SET new_people = 'listed', company_hours = 720 WHERE provider = 'google';
INSERT INTO users (id, email, status, email_verified_at) VALUES
    ('a1000000-0000-4000-8000-000000000011', 'grace@gmail.com', 'active', now()),
    ('a1000000-0000-4000-8000-000000000012', 'heidi@company.example', 'active', now()),
    ('a1000000-0000-4000-8000-000000000013', 'ivan@gmail.com', 'disabled', now());
-- The last one chose a password later.
INSERT INTO users (id, email, opaque_registration_record, status, email_verified_at)
VALUES ('a1000000-0000-4000-8000-000000000014', 'judy@gmail.com', '\x14', 'active', now());
INSERT INTO user_origins (user_id, provider, subject, address, organization, company, confirmed_at) VALUES
    ('a1000000-0000-4000-8000-000000000011', 'google', 'grace', 'grace@gmail.com', NULL, FALSE, now()),
    ('a1000000-0000-4000-8000-000000000012', 'google', 'heidi', 'heidi@company.example', 'company.example', TRUE, now()),
    -- The company would have to confirm this one again.
    ('a1000000-0000-4000-8000-000000000013', 'google', 'ivan', 'ivan@gmail.com', 'gmail.example', TRUE, now() - INTERVAL '60 days'),
    ('a1000000-0000-4000-8000-000000000014', 'google', 'judy', 'judy@gmail.com', 'company.example', FALSE, now());
INSERT INTO entry_rules (provider, application_id, kind, value, subject) VALUES
    ('google', NULL, 'address', 'grace@gmail.com', 'grace'),
    ('google', NULL, 'address', 'nobody-yet@gmail.com', NULL),
    ('google', NULL, 'domain', 'company.example', NULL),
    ('google', 'a5000000-0000-4000-8000-000000000002', 'domain', 'company.example', NULL);
INSERT INTO entry_rule_audit_log (provider, application_id, kind, value, action, actor_id, created_at) VALUES
    ('google', NULL, 'address', 'grace@gmail.com', 'add', uuidv4(), now() - INTERVAL '2 years'),
    ('google', uuidv4(), 'domain', 'former.example', 'remove', uuidv4(), now());
INSERT INTO identity_provider_audit_log (provider, client_id, enabled, secret_replaced, actor_id, new_people, company_hours)
VALUES ('google', 'google', TRUE, FALSE, uuidv4(), 'listed', 720);
INSERT INTO user_sessions (user_id, session_hash, expires_at, from_origin) VALUES
    ('a1000000-0000-4000-8000-000000000011', sha256('grace'), now() + INTERVAL '8 hours', TRUE),
    ('a1000000-0000-4000-8000-000000000012', sha256('heidi'), now() + INTERVAL '8 hours', TRUE);
INSERT INTO user_mfa_bootstrap_sessions (user_id, session_hash, local_auth, expires_at, from_origin)
VALUES ('a1000000-0000-4000-8000-000000000011', sha256('grace bootstrap'), FALSE, now() + INTERVAL '10 minutes', TRUE);
INSERT INTO user_mfa_challenge_sessions (user_id, session_hash, local_auth, expires_at, from_origin)
VALUES ('a1000000-0000-4000-8000-000000000011', sha256('grace challenge'), FALSE, now() + INTERVAL '10 minutes', TRUE);
INSERT INTO provider_exchanges (state_hash, browser_hash, provider, revision, purpose, subject_tag, expires_at, human)
VALUES (sha256('p3'), sha256('b'), 'google', uuidv4(), 'login', sha256('t'), clock_timestamp() + INTERVAL '10 minutes', TRUE);
INSERT INTO sign_out_events (actor_id, accounts, sessions, target_id) VALUES (uuidv4(), 1, 3, uuidv4());
INSERT INTO webauthn_exchanges (id_hash, purpose, origin, rp_id, user_id, session_hash, sealed_state, created_at, expires_at)
VALUES (sha256('passkey_reauth'), 'passkey_reauth', 'https://permesi.localhost', 'permesi.localhost', 'a1000000-0000-4000-8000-000000000001',
    sha256('session'), convert_to(repeat('s', 65576), 'UTF8'), now(), now() + INTERVAL '5 minutes');
