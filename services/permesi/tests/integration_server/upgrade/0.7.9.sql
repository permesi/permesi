-- What only 0.7.9 and later can hold: when somebody proved who they are, a sign-in that replaces an
-- older session of its browser, and a request that demanded a new proof and got it the second time.
INSERT INTO user_sessions (user_id, session_hash, expires_at, proved_at)
VALUES ('a1000000-0000-4000-8000-000000000001', sha256('proved'), now() + INTERVAL '8 hours', now());
INSERT INTO user_mfa_bootstrap_sessions (user_id, session_hash, local_auth, expires_at, proved_at, replaces_hash)
VALUES ('a1000000-0000-4000-8000-000000000004', sha256('proved bootstrap'), TRUE, now() + INTERVAL '10 minutes', now(), sha256('session'));
INSERT INTO user_mfa_challenge_sessions (user_id, session_hash, local_auth, expires_at, proved_at, replaces_hash)
VALUES ('a1000000-0000-4000-8000-000000000004', sha256('proved challenge'), TRUE, now() + INTERVAL '10 minutes', now(), sha256('session'));
INSERT INTO oauth_authorization_requests (id, client_id, application_id, redirect_uri, scope_ids, scope_names, code_challenge, nonce,
    prompt, issuer, audience, browser_hash, user_id, session_hash, expires_at, min_proved_at, unmet_session_hash, unmet_count)
SELECT 'a7000000-0000-4000-8000-000000000031', client_id, application_id, redirect_uri, scope_ids, scope_names, code_challenge, nonce, 'default',
    issuer, audience, browser_hash, user_id, sha256('proved'), now() + INTERVAL '10 minutes', now(), sha256('session'), 1
FROM oauth_authorization_requests WHERE id = 'a7000000-0000-4000-8000-000000000022';
INSERT INTO oauth_authorization_codes (code_hash, request_id, grant_id, client_id, application_id, user_id, redirect_uri, scope_ids,
    scope_names, code_challenge, nonce, issuer, audience, auth_time, expires_at, authorization_revision, proved_at)
SELECT sha256('code after a new proof'), 'a7000000-0000-4000-8000-000000000031', grant_id, client_id, application_id, user_id, redirect_uri,
    scope_ids, scope_names, code_challenge, nonce, issuer, audience, auth_time, now() + INTERVAL '5 minutes', authorization_revision,
    (SELECT proved_at FROM user_sessions WHERE session_hash = sha256('proved'))
FROM oauth_authorization_codes WHERE request_id = 'a7000000-0000-4000-8000-000000000022';
