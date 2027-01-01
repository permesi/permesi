-- What only 0.7.6 and later can hold: sign-in servers that operators added. Two that differ only
-- in the last slash were allowed.
INSERT INTO identity_providers (provider, client_id, client_secret, enabled, address, new_people, name, domains, authorization_endpoint,
    token_endpoint, jwks_uri, userinfo_endpoint, client_auth, names_issuer, pairwise, discovered_at)
SELECT 'oidc_' || name, 'permesi', 'vault:v1:added', TRUE, 'https://login.example/realm' || slash, 'listed', repeat(letter, 40), domains,
    'https://login.example/' || repeat('a', 1002), 'https://login.example/token', 'https://login.example/keys', userinfo, client_auth, TRUE, FALSE, now()
FROM (VALUES ('keycloak', '', 'ü', ARRAY['company.example'], 'https://login.example/me', 'basic'),
    ('same_server', '/', 'x', '{}'::text[], NULL, 'post'),
    (repeat('z', 27), '/third', '漢', ARRAY(SELECT format('a%s.example', number) FROM generate_series(1, 50) AS number), NULL, 'post'))
    AS added (name, slash, letter, domains, userinfo, client_auth);
INSERT INTO identity_provider_audit_log (provider, client_id, enabled, secret_replaced, actor_id, address, new_people, company_hours, name,
    domains, endpoint_hosts, action)
SELECT 'oidc_keycloak', 'permesi', TRUE, FALSE, uuidv4(), 'https://login.example/realm', 'listed', 24, 'Company', '{company.example}',
    '{token=login.example}', action FROM unnest('{add,change,remove}'::text[]) AS action;
INSERT INTO users (id, email, status, email_verified_at)
VALUES ('a1000000-0000-4000-8000-000000000016', 'lee@company.example', 'active', now());
INSERT INTO user_origins (user_id, provider, subject, address, organization, company)
VALUES ('a1000000-0000-4000-8000-000000000016', 'oidc_keycloak', 'lee', 'lee@company.example', 'company.example', TRUE);
INSERT INTO entry_rules (provider, application_id, kind, value) VALUES ('oidc_keycloak', NULL, 'domain', 'company.example');
INSERT INTO user_identities (user_id, provider, subject) VALUES ('a1000000-0000-4000-8000-000000000001', 'oidc_keycloak', 'alice');
INSERT INTO auth_rate_limits (dimension, subject_hash, action, attempts, expires_at)
VALUES ('account', sha256('somebody'), 'provider_check', 1, now() + INTERVAL '1 minute');
