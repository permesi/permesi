-- What only 0.7.8 and later can hold: machines. One works, one was stopped and one deleted.
INSERT INTO application_machines (id, application_id, name, created_by, disabled_at, deleted_at) VALUES
    ('a8000000-0000-4000-8000-000000000001', 'a5000000-0000-4000-8000-000000000001', 'Collector', 'a1000000-0000-4000-8000-000000000001', NULL, NULL),
    ('a8000000-0000-4000-8000-000000000002', 'a5000000-0000-4000-8000-000000000001', repeat('漢', 255), NULL, now(), NULL),
    ('a8000000-0000-4000-8000-000000000003', 'a5000000-0000-4000-8000-000000000001', 'Collector', NULL, now(), now());
INSERT INTO application_machine_scopes (machine_id, application_id, scope_id)
VALUES ('a8000000-0000-4000-8000-000000000001', 'a5000000-0000-4000-8000-000000000001', 'a5000000-0000-4000-8000-000000000011');
-- The first secret ends soon, because a second one replaced it.
INSERT INTO application_machine_secrets (id, machine_id, secret_hash)
VALUES ('a8000000-0000-4000-8000-000000000011', 'a8000000-0000-4000-8000-000000000001', sha256('old machine secret'));
UPDATE application_machine_secrets SET expires_at = clock_timestamp() + INTERVAL '1 day';
INSERT INTO application_machine_secrets (id, machine_id, secret_hash)
VALUES ('a8000000-0000-4000-8000-000000000012', 'a8000000-0000-4000-8000-000000000001', sha256('machine secret'));
INSERT INTO application_machine_tokens (access_jti, token_hash, machine_id, application_id, secret_id, issuer, audience, scope_names, issued_at, expires_at)
SELECT uuidv4(), sha256('machine token'), 'a8000000-0000-4000-8000-000000000001', id, 'a8000000-0000-4000-8000-000000000012', issuer, audience,
    '{orders:read}', now(), now() + INTERVAL '5 minutes'
FROM applications WHERE id = 'a5000000-0000-4000-8000-000000000001';
INSERT INTO application_machine_use (machine_id, secret_id, network)
SELECT 'a8000000-0000-4000-8000-000000000001', 'a8000000-0000-4000-8000-000000000012', network
FROM unnest('{NULL,192.0.2.1/32,2001:db8::/64}'::cidr[]) AS network;
