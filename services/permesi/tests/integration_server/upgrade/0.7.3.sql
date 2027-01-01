-- What only 0.7.3 and later can hold.
INSERT INTO spent_admissions (id, expires_at) VALUES (uuidv4(), now() + INTERVAL '2 minutes'), (uuidv4(), now() - INTERVAL '1 day');
