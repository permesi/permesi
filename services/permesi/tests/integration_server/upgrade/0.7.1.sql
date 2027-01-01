-- What only 0.7.1 and later can hold.
INSERT INTO platform_operator_audit_log (actor_id, target_id, action, reason, method)
SELECT 'a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000001', action, 'administrative', method
FROM (VALUES ('trust_passkey', 'openbao_token'), ('trust_passkey', NULL), ('untrust_passkey', NULL)) AS done (action, method);
INSERT INTO auth_rate_limits (dimension, subject_hash, action, attempts, expires_at)
SELECT 'ip', sha256('somebody'), action, 1, now() + INTERVAL '1 minute' FROM unnest('{introspection,introspection_proof}'::text[]) AS action;
-- A notice that waits, and ended ones.
INSERT INTO email_outbox (id, to_email, purpose, user_id, user_revision, deliver_by, message_id, sealed_payload, key_id)
VALUES ('a4000000-0000-4000-8000-000000000013', 'erin@example.com', 'security_notice', 'a1000000-0000-4000-8000-000000000005', uuidv4(),
    now() + INTERVAL '1 day', '<notice@example.com>', convert_to(repeat('s', 42), 'UTF8'), 'old');
INSERT INTO email_outbox (id, to_email, purpose, user_id, user_revision, deliver_by, message_id, status, outcome, terminal_at)
SELECT uuidv4(), 'erin@example.com', 'security_notice', 'a1000000-0000-4000-8000-000000000005', uuidv4(), now() + INTERVAL '1 day',
    format('<notice-%s@example.com>', outcome), status::email_outbox_status, outcome, now()
FROM (VALUES ('sent','smtp_accepted'), ('failed','cancelled')) AS ended (status, outcome);
UPDATE email_outbox_slot SET holder = 'a4000000-0000-4000-8000-000000000013' WHERE slot_no = 20000;
