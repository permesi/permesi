-- What only 0.7.5 and later can hold.
INSERT INTO request_limit_events (actor_id, public_rate, protocol_rate) VALUES (uuidv4(), 64, 1024), (uuidv4(), NULL, NULL);
-- Requests that name a provider: new, waiting for a choice, and after it.
INSERT INTO oauth_authorization_requests (client_id, application_id, redirect_uri, scope_ids, scope_names, code_challenge, nonce,
    prompt, issuer, audience, browser_hash, expires_at, provider_hint, provider_hint_used, provider_choice_csrf_hash, provider_choice_session_hash)
SELECT client_id, application_id, redirect_uri, scope_ids, scope_names, code_challenge, nonce, 'default', issuer, audience, browser_hash,
    now() + INTERVAL '10 minutes', 'google', used, csrf, session
FROM oauth_authorization_requests, (VALUES (FALSE, NULL::bytea, NULL::bytea), (FALSE, sha256('csrf'), sha256('session')),
    (TRUE, NULL, sha256('session'))) AS hint (used, csrf, session)
WHERE id = 'a7000000-0000-4000-8000-000000000021';
