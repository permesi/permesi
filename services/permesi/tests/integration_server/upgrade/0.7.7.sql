-- What only 0.7.7 and later can hold: an application with a secret that sends no nonce.
INSERT INTO oauth_authorization_requests (id, client_id, application_id, redirect_uri, scope_ids, scope_names, code_challenge,
    prompt, issuer, audience, browser_hash, user_id, session_hash, expires_at)
SELECT 'a7000000-0000-4000-8000-000000000030', client_id, application_id, redirect_uri, scope_ids, scope_names, code_challenge, 'default', issuer,
    audience, browser_hash, user_id, session_hash, now() + INTERVAL '10 minutes'
FROM oauth_authorization_requests WHERE id = 'a7000000-0000-4000-8000-000000000022';
INSERT INTO oauth_authorization_codes (code_hash, request_id, grant_id, client_id, application_id, user_id, redirect_uri, scope_ids,
    scope_names, code_challenge, issuer, audience, auth_time, expires_at, authorization_revision)
SELECT sha256('code without nonce'), 'a7000000-0000-4000-8000-000000000030', grant_id, client_id, application_id, user_id, redirect_uri, scope_ids,
    scope_names, code_challenge, issuer, audience, auth_time, now() + INTERVAL '5 minutes', authorization_revision
FROM oauth_authorization_codes WHERE request_id = 'a7000000-0000-4000-8000-000000000022';
