-- What only 0.7.4 and later can hold: registration was turned off, and other providers let people in.
INSERT INTO email_registration_events (actor_id, enabled) VALUES (uuidv4(), TRUE), (uuidv4(), FALSE);
UPDATE identity_providers SET new_people = 'anyone' WHERE provider IN ('gitlab', 'microsoft', 'discord', 'permesi');
INSERT INTO users (id, email, status, email_verified_at)
VALUES ('a1000000-0000-4000-8000-000000000015', 'kim@example.com', 'active', now());
INSERT INTO user_origins (user_id, provider, subject, address, company)
VALUES ('a1000000-0000-4000-8000-000000000015', 'discord', 'kim', 'kim@example.com', FALSE);
