-- Permesi schema bootstrap.
-- Canonical source: db/sql/02_permesi.sql

-- Without this psql would go on after a refusal, up to the grants at the end.
\set ON_ERROR_STOP on
DO $$
DECLARE
    prefix text := COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)permesi$'),'');
BEGIN
    -- An instance's owner in a renamed database would hand it to another instance's runtime.
    IF current_user ~ '^(openbao_([a-z][a-z0-9]{0,15}_)?permesi|([a-z][a-z0-9]{0,15}_)?permesi_schema_owner)$'
        AND current_user NOT IN ('openbao_'||prefix||'permesi', prefix||'permesi_schema_owner') THEN
        RAISE EXCEPTION 'The database % does not belong to the instance of %', pg_catalog.current_database(), current_user;
    END IF;
END $$;

-- 0.7.0 replaced organizations, projects and environments by applications and starts on an empty
-- database. Refuse an older one before anything is changed.
DO $$
DECLARE
    found integer;
BEGIN
    IF to_regclass('public.schema_revisions') IS NOT NULL THEN
        EXECUTE 'SELECT max(revision) FROM public.schema_revisions' INTO found;
    END IF;
    IF to_regclass('public.users') IS NOT NULL AND COALESCE(found,0) < 3 THEN
        RAISE EXCEPTION 'This database belongs to Permesi 0.6 or older: 0.7.0 starts with a new, empty database';
    END IF;
END $$;

-- Which schema a database has. The first schema change after a release raises the revision here,
-- in 00_init.sql, in upgrade_permesi.sql and in the service (SCHEMA_REVISION).
-- 0.7.0 is revision 3, 0.7.1 is 4, 0.7.2 is 5, 0.7.3 is 6, 0.7.4 is 7, 0.7.5 is 8, 0.7.6 is 9, 0.7.7 is 10, 0.7.8 is 11,
-- and the version after it is 12.
CREATE TABLE IF NOT EXISTS schema_revisions (
    revision INTEGER PRIMARY KEY CHECK (revision > 0),
    applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
DO $$
BEGIN
    IF EXISTS (SELECT FROM schema_revisions WHERE revision > 12) THEN
        RAISE EXCEPTION 'The database schema is newer than this file: use the SQL of the installed release';
    END IF;
END $$;

CREATE EXTENSION IF NOT EXISTS citext;

-- Idempotent type creation.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'user_status') THEN
        CREATE TYPE user_status AS ENUM ('pending_verification', 'active', 'disabled');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'email_outbox_status') THEN
        CREATE TYPE email_outbox_status AS ENUM ('pending', 'sent', 'failed');
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    email CITEXT NOT NULL UNIQUE
        CHECK (email::text = LOWER(TRIM(email::text)))
        CHECK (email <> '')
        CHECK (char_length(email) <= 255),
    -- Missing for somebody who came in through a sign-in provider and never set a password.
    opaque_registration_record BYTEA,
    display_name TEXT,
    locale TEXT,
    status user_status NOT NULL DEFAULT 'pending_verification',
    email_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Invalidates pending delegated authority after password and recovery changes.
    authorization_revision UUID NOT NULL DEFAULT uuidv4(),
    -- Database-clock cutoff that also invalidates consumed-but-not-yet-issued login proofs.
    authentication_not_before TIMESTAMPTZ NOT NULL DEFAULT '-infinity',
    -- Stays NULL until a completed interactive login. The tracking marker lets the admin API tell
    -- somebody who never signed in from somebody whose history is not complete.
    last_login_at TIMESTAMPTZ,
    last_login_tracking_since TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 0.7.1 and older required a password. Whoever signs up with one still has it from the start.
ALTER TABLE users ALTER COLUMN opaque_registration_record DROP NOT NULL,
    DROP CONSTRAINT IF EXISTS users_signup_password_check;
ALTER TABLE users ADD CONSTRAINT users_signup_password_check
    CHECK (status <> 'pending_verification' OR opaque_registration_record IS NOT NULL);

CREATE INDEX IF NOT EXISTS idx_users_status ON users (status);
-- Finds accounts nobody confirmed; cleanup_expired_tokens() removes them after 30 days.
CREATE INDEX IF NOT EXISTS idx_users_unconfirmed ON users (created_at) WHERE status = 'pending_verification';
-- Order of the paginated operator listing (GET /v1/users).
CREATE INDEX IF NOT EXISTS idx_users_created ON users (created_at DESC, id DESC);
-- Order by last login (POST /v1/users/search). Accounts without a recorded one come last.
CREATE INDEX IF NOT EXISTS idx_users_last_login ON users (COALESCE(last_login_at, '-infinity') DESC, id DESC);

CREATE OR REPLACE FUNCTION advance_user_authorization_revision() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        NEW.authorization_revision := uuidv4();
    END IF;
    IF NEW.opaque_registration_record IS DISTINCT FROM OLD.opaque_registration_record
        OR NEW.authorization_revision IS DISTINCT FROM OLD.authorization_revision THEN
        NEW.authorization_revision := uuidv4();
        -- A sign-in that proved itself before this moment must not finish afterwards.
        NEW.authentication_not_before := clock_timestamp();
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS advance_user_authorization_revision ON users;
CREATE TRIGGER advance_user_authorization_revision BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION advance_user_authorization_revision();

-- A password would let somebody in after they left the company.
CREATE OR REPLACE FUNCTION refuse_company_password() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM user_origins WHERE user_id = NEW.id AND company) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'An account of a company has no password';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS refuse_company_password ON users;
CREATE TRIGGER refuse_company_password BEFORE UPDATE OF opaque_registration_record ON users
    FOR EACH ROW WHEN (NEW.opaque_registration_record IS NOT NULL)
    EXECUTE FUNCTION refuse_company_password();



CREATE TABLE IF NOT EXISTS roles (
    name TEXT PRIMARY KEY CHECK (name = LOWER(name))
);

INSERT INTO roles (name) VALUES ('owner'), ('admin'), ('editor'), ('member') ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS user_roles (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL REFERENCES roles(name),
    assigned_by UUID REFERENCES users(id) ON DELETE SET NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- The record of a role outlives both accounts and keeps neither from being deleted.
CREATE TABLE IF NOT EXISTS role_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    actor_id UUID,
    target_id UUID NOT NULL,
    previous_role TEXT,
    new_role TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS platform_operators (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    token_revision UUID NOT NULL DEFAULT uuidv4(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    note TEXT NULL
);

-- A second enabled operator must approve designation/restoration. The bootstrap
-- operator may approve only the first new designation, never a disabled one.
CREATE TABLE IF NOT EXISTS platform_operator_enable_requests (
    target_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    requested_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    reason TEXT NOT NULL DEFAULT 'administrative' CHECK (reason IN ('administrative','incident_recovery','suspected_compromise')),
    CHECK (target_id <> requested_by)
);
CREATE INDEX IF NOT EXISTS platform_operator_requests_proposer_idx ON platform_operator_enable_requests(requested_by);

-- Accounts in this and every other history are plain IDs. A reference would either keep people
-- from deleting their account or take the history with it. Without the account, an ID is a random
-- number that leads to nobody.
CREATE TABLE IF NOT EXISTS platform_operator_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    actor_id UUID NOT NULL,
    target_id UUID NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('administrative','incident_recovery','suspected_compromise')),
    requested_by UUID,
    -- What somebody proved to become the first operator, to open the admin pages, or to make one
    -- of their passkeys open them.
    method TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
-- The rules are replaced each time, so that an existing database learns new actions too.
-- elevate: an operator opened the admin pages for one session. trust_passkey and untrust_passkey:
-- one of the operator's own passkeys opens them from then on, or no longer does.
ALTER TABLE platform_operator_audit_log
    DROP CONSTRAINT IF EXISTS platform_operator_audit_log_check,
    DROP CONSTRAINT IF EXISTS platform_operator_audit_log_check1,
    DROP CONSTRAINT IF EXISTS platform_operator_audit_log_check2,
    DROP CONSTRAINT IF EXISTS platform_operator_audit_log_action_check,
    DROP CONSTRAINT IF EXISTS platform_operator_audit_log_method_check,
    DROP CONSTRAINT IF EXISTS platform_operator_audit_log_proof_check,
    DROP CONSTRAINT IF EXISTS platform_operator_audit_log_own_check,
    DROP CONSTRAINT IF EXISTS platform_operator_audit_log_request_check;
ALTER TABLE platform_operator_audit_log
    ADD CONSTRAINT platform_operator_audit_log_action_check CHECK (action IN
        ('bootstrap','request_enable','enable','disable','elevate','trust_passkey','untrust_passkey')),
    ADD CONSTRAINT platform_operator_audit_log_method_check
        CHECK (method IN ('openbao_token','operator_link','passkey')),
    ADD CONSTRAINT platform_operator_audit_log_proof_check
        CHECK (method IS NULL OR action IN ('bootstrap','elevate','trust_passkey')),
    ADD CONSTRAINT platform_operator_audit_log_own_check
        CHECK ((action IN ('bootstrap','elevate','trust_passkey','untrust_passkey'))=(actor_id=target_id)),
    ADD CONSTRAINT platform_operator_audit_log_request_check
        CHECK ((action='enable')=(requested_by IS NOT NULL));
CREATE INDEX IF NOT EXISTS platform_operator_audit_target_idx ON platform_operator_audit_log(target_id,created_at);

-- Whether anybody ever ran this instance. The history counts as well: the first operator may have
-- deleted their account, and that must not let a stranger become the first one again.
CREATE OR REPLACE FUNCTION had_platform_operator() RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = public, pg_temp AS $$
    SELECT EXISTS (SELECT FROM platform_operators)
        OR EXISTS (SELECT FROM platform_operator_audit_log WHERE action IN ('bootstrap','enable'))
$$;

-- The one link that can make somebody the first operator. Only the hash of its code is known here.
CREATE TABLE IF NOT EXISTS operator_link (
    only_one BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_one),
    code_hash BYTEA NOT NULL CHECK (octet_length(code_hash)=32),
    email CITEXT NOT NULL CHECK (email::text=LOWER(TRIM(email::text)) AND char_length(email) BETWEEN 3 AND 255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at>created_at AND expires_at<=created_at+INTERVAL '7 days')
);

-- Called by `permesi operator-link`. It runs with the rights of the owner, so that a database login
-- can be allowed to do this and nothing else. A new link ends the one before. The lock is the one
-- of every other change of who runs this instance.
CREATE OR REPLACE FUNCTION create_operator_link(link_hash BYTEA, address TEXT, valid_seconds INTEGER)
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    ends TIMESTAMPTZ;
BEGIN
    IF link_hash IS NULL OR address IS NULL OR valid_seconds IS NULL OR valid_seconds NOT BETWEEN 60 AND 604800 THEN
        RAISE EXCEPTION 'An operator link needs a code, an address and 60 to 604800 seconds'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM pg_advisory_xact_lock(4201111);
    IF had_platform_operator() THEN
        RAISE EXCEPTION 'This instance already had an operator' USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    INSERT INTO operator_link AS link (code_hash, email, created_at, expires_at)
    SELECT link_hash, address::citext, now, now+valid_seconds*INTERVAL '1 second'
    FROM (SELECT clock_timestamp() AS now) AS clock
    ON CONFLICT (only_one) DO UPDATE SET code_hash=EXCLUDED.code_hash, email=EXCLUDED.email,
        created_at=EXCLUDED.created_at, expires_at=EXCLUDED.expires_at
    RETURNING link.expires_at INTO ends;
    RETURN ends;
END $$;
REVOKE ALL ON FUNCTION create_operator_link(BYTEA,TEXT,INTEGER) FROM PUBLIC;

-- Who deleted which account. The IDs are plain values: a reference would either block the
-- deletion or disappear with it. No address or name is kept.
CREATE TABLE IF NOT EXISTS user_deletion_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    actor_id UUID NOT NULL,
    target_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS user_deletion_audit_created_idx ON user_deletion_audit_log(created_at);

-- Who changed which profile field of which account through user management. No values are kept.
CREATE TABLE IF NOT EXISTS user_profile_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    actor_id UUID NOT NULL,
    target_id UUID NOT NULL,
    display_name_changed BOOLEAN NOT NULL,
    locale_changed BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS user_profile_audit_created_idx ON user_profile_audit_log(created_at);

-- Who changed which application, OAuth client, scope, secret or access rule. Plain IDs, so that
-- the record outlives accounts; `target_id` of a secret or redirect change is the client.
CREATE TABLE IF NOT EXISTS application_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    application_id UUID NOT NULL,
    actor_id UUID NOT NULL,
    action TEXT NOT NULL CHECK (action ~ '^[a-z_]{1,40}$'),
    target_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS application_audit_target_idx ON application_audit_log(target_id,created_at);
CREATE INDEX IF NOT EXISTS application_audit_created_idx ON application_audit_log(created_at);

-- Append-only operator lifecycle history; fixed reason codes exclude arbitrary secret-bearing text.
CREATE TABLE IF NOT EXISTS user_lifecycle_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    actor_id UUID NOT NULL,
    target_id UUID NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('suspend','reactivate')),
    reason TEXT NOT NULL CHECK (reason IN ('suspected_compromise','abuse','administrative','incident_resolved')),
    previous_status user_status NOT NULL,
    new_status user_status NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('changed','unchanged')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK (actor_id <> target_id),
    CHECK ((outcome='changed')=(previous_status<>new_status)),
    CHECK ((action='suspend' AND new_status='disabled') OR
           (action='reactivate' AND new_status IN ('active','pending_verification')))
);
CREATE INDEX IF NOT EXISTS user_lifecycle_audit_target_idx ON user_lifecycle_audit_log(target_id,created_at);

-- Applications belong to the instance and are managed by platform operators. The audience is
-- what access tokens for this application carry; ID, issuer and audience never change.
CREATE TABLE IF NOT EXISTS applications (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255)
        CHECK (name = btrim(name) AND name !~ '[[:cntrl:]]'),
    -- everyone: any active account. assigned: only people allowed in application_users.
    -- No default: whoever creates an application has to decide.
    access TEXT NOT NULL CHECK (access IN ('everyone', 'assigned')),
    issuer TEXT COLLATE "C" NOT NULL CHECK (issuer <> ''),
    audience TEXT COLLATE "C" GENERATED ALWAYS AS (issuer || '/apps/' || id::text) STORED,
    -- History only. Without a foreign key an operator's account stays deletable.
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    disabled_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    UNIQUE (audience),
    UNIQUE (id, audience),
    CHECK (octet_length(audience) <= 2048),
    CHECK (deleted_at IS NULL OR disabled_at IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS applications_name_active_idx
    ON applications (name) WHERE deleted_at IS NULL;
-- The list pages through these in creation order, newest first.
CREATE INDEX IF NOT EXISTS applications_created_idx
    ON applications (created_at DESC, id DESC) WHERE deleted_at IS NULL;

-- Exceptions to the access rule of an application, one per person. No row means that the rule
-- decides, so removing a block gives access back where everyone may sign in.
CREATE TABLE IF NOT EXISTS application_users (
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('allowed', 'blocked')),
    assigned_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (application_id, user_id)
);
CREATE INDEX IF NOT EXISTS application_users_user_idx ON application_users (user_id, application_id);
CREATE INDEX IF NOT EXISTS application_users_page_idx
    ON application_users (application_id, created_at DESC, user_id DESC);

-- The registration of this instance at each sign-in provider.
CREATE TABLE IF NOT EXISTS identity_providers (
    -- Which ones exist is the server's business: adding one changes no table.
    provider TEXT PRIMARY KEY CONSTRAINT identity_providers_provider_check
        CHECK (provider ~ '^[a-z][a-z0-9_]{1,31}$'),
    client_id TEXT NOT NULL CHECK (length(client_id) BETWEEN 1 AND 255),
    client_secret TEXT NOT NULL CHECK (client_secret LIKE 'vault:v%' AND length(client_secret) <= 2048),
    enabled BOOLEAN NOT NULL,
    revision UUID NOT NULL DEFAULT uuidv4(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    -- The provider's own server, when operators have to say which one it is.
    address TEXT CHECK (length(address) BETWEEN 1 AND 255)
);
-- Who may come in with the provider without an account here, and after how many hours people of a
-- company have to sign in with it again.
ALTER TABLE identity_providers
    ADD COLUMN IF NOT EXISTS new_people TEXT NOT NULL DEFAULT 'nobody',
    ADD COLUMN IF NOT EXISTS company_hours INTEGER NOT NULL DEFAULT 24,
    DROP CONSTRAINT IF EXISTS identity_providers_new_people_check,
    DROP CONSTRAINT IF EXISTS identity_providers_company_hours_check;
ALTER TABLE identity_providers
    ADD CONSTRAINT identity_providers_new_people_check CHECK (new_people IN ('nobody','listed','anyone')),
    ADD CONSTRAINT identity_providers_company_hours_check CHECK (company_hours BETWEEN 1 AND 720);
-- Servers that operators add themselves. Their identifier starts with oidc_, which no built-in
-- provider uses, and address is their exact issuer. The other addresses come from the server's
-- discovery document, as an operator confirmed it at discovered_at.
ALTER TABLE identity_providers
    ADD COLUMN IF NOT EXISTS name TEXT,
    -- Only addresses in these domains may be confirmed by the server.
    ADD COLUMN IF NOT EXISTS domains TEXT[],
    ADD COLUMN IF NOT EXISTS authorization_endpoint TEXT,
    ADD COLUMN IF NOT EXISTS token_endpoint TEXT,
    ADD COLUMN IF NOT EXISTS jwks_uri TEXT,
    ADD COLUMN IF NOT EXISTS userinfo_endpoint TEXT,
    ADD COLUMN IF NOT EXISTS client_auth TEXT,
    -- It promised to name itself in every answer (RFC 9207).
    ADD COLUMN IF NOT EXISTS names_issuer BOOLEAN,
    -- Another client ID would give everybody another identifier there.
    ADD COLUMN IF NOT EXISTS pairwise BOOLEAN,
    ADD COLUMN IF NOT EXISTS discovered_at TIMESTAMPTZ,
    DROP CONSTRAINT IF EXISTS identity_providers_added_check,
    DROP CONSTRAINT IF EXISTS identity_providers_name_check,
    DROP CONSTRAINT IF EXISTS identity_providers_domains_check,
    DROP CONSTRAINT IF EXISTS identity_providers_endpoints_check,
    DROP CONSTRAINT IF EXISTS identity_providers_client_auth_check;
ALTER TABLE identity_providers
    -- All of it or nothing: a built-in provider has none of these columns.
    ADD CONSTRAINT identity_providers_added_check CHECK (CASE WHEN starts_with(provider,'oidc_')
        THEN length(provider) >= 7 AND num_nulls(name,address,domains,authorization_endpoint,token_endpoint,
            jwks_uri,client_auth,names_issuer,pairwise,discovered_at) = 0
        ELSE num_nonnulls(name,domains,authorization_endpoint,token_endpoint,jwks_uri,userinfo_endpoint,
            client_auth,names_issuer,pairwise,discovered_at) = 0 END),
    -- The service allows 40 characters. A database that is not UTF-8 counts and compares bytes, so
    -- this limit is in bytes and the first pattern has no more than ASCII. The second one has the
    -- characters that change the direction of the text around them.
    ADD CONSTRAINT identity_providers_name_check CHECK (octet_length(name) BETWEEN 1 AND 160 AND name = btrim(name)
        AND name !~ '[\x01-\x1f\x7f]' AND name !~ '[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]'),
    -- One space between two domains and none in them, or the number would not fit.
    ADD CONSTRAINT identity_providers_domains_check CHECK (CASE WHEN array_ndims(domains) > 1 THEN FALSE
        ELSE cardinality(domains) <= 50 AND array_position(domains,NULL) IS NULL AND (cardinality(domains) = 0
            OR (regexp_count(array_to_string(domains,' '),' ') = cardinality(domains)-1
                AND array_to_string(domains,' ') ~ '^[a-z0-9-]{1,63}([.][a-z0-9-]{1,63})+( [a-z0-9-]{1,63}([.][a-z0-9-]{1,63})+)*$'))
        END),
    ADD CONSTRAINT identity_providers_endpoints_check CHECK (
        (NOT starts_with(provider,'oidc_') OR address ~ '^https://[!-~]+$')
        AND authorization_endpoint ~ '^https://[!-~]+$' AND length(authorization_endpoint) <= 1024
        AND token_endpoint ~ '^https://[!-~]+$' AND length(token_endpoint) <= 1024
        AND jwks_uri ~ '^https://[!-~]+$' AND length(jwks_uri) <= 1024
        AND userinfo_endpoint ~ '^https://[!-~]+$' AND length(userinfo_endpoint) <= 1024),
    ADD CONSTRAINT identity_providers_client_auth_check CHECK (client_auth IN ('basic','post'));
-- One entry for each issuer. With two, one person could have two accounts from the same server.
CREATE UNIQUE INDEX IF NOT EXISTS identity_providers_issuer_idx ON identity_providers (address)
    WHERE starts_with(provider,'oidc_');

-- Only an added server can be removed, and only when it is off and nobody depends on it. People
-- who are connected or came from there keep it through their foreign keys. Its rules would go with
-- it unseen, so they have to be removed first.
CREATE OR REPLACE FUNCTION protect_identity_provider() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF NOT starts_with(OLD.provider,'oidc_') OR OLD.enabled
        OR EXISTS (SELECT 1 FROM entry_rules WHERE provider = OLD.provider) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'This sign-in provider cannot be removed';
    END IF;
    RETURN OLD;
END $$;
DROP TRIGGER IF EXISTS protect_identity_provider ON identity_providers;
CREATE TRIGGER protect_identity_provider BEFORE DELETE ON identity_providers
    FOR EACH ROW EXECUTE FUNCTION protect_identity_provider();

-- Accounts that a first sign-in with a provider created. Everybody without a row here registered
-- themselves, and nothing below applies to them. What the provider last confirmed decides whether
-- they may enter. An account that a domain let in belongs to the company behind it: only the
-- provider signs it in, and only for company_hours.
CREATE TABLE IF NOT EXISTS user_origins (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL REFERENCES identity_providers(provider) ON DELETE RESTRICT,
    subject TEXT NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    address TEXT NOT NULL CHECK (address = lower(address) AND length(address) BETWEEN 3 AND 255),
    organization TEXT CHECK (organization = lower(organization) AND length(organization) BETWEEN 3 AND 255),
    company BOOLEAN NOT NULL CHECK (NOT company OR organization IS NOT NULL),
    confirmed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (provider, subject)
);

-- The other direction of refuse_company_password().
CREATE OR REPLACE FUNCTION refuse_company_with_password() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id AND opaque_registration_record IS NOT NULL) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'An account of a company has no password';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS refuse_company_with_password ON user_origins;
CREATE TRIGGER refuse_company_with_password BEFORE INSERT OR UPDATE OF company ON user_origins
    FOR EACH ROW WHEN (NEW.company) EXECUTE FUNCTION refuse_company_with_password();

-- Addresses and domains that may come in with a provider: into this instance, or only into one
-- application. An address belongs to the first person who uses it, because it can be given to
-- somebody else later. Until then subject is empty and the rule lets nobody in.
CREATE TABLE IF NOT EXISTS entry_rules (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    provider TEXT NOT NULL REFERENCES identity_providers(provider) ON DELETE CASCADE,
    application_id UUID REFERENCES applications(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('address','domain')),
    value TEXT NOT NULL CHECK (value = lower(value) AND length(value) BETWEEN 3 AND 255)
        CHECK ((kind = 'address') = (position('@' IN value) > 1)),
    subject TEXT CHECK (subject IS NULL OR (kind = 'address' AND length(subject) BETWEEN 1 AND 255)),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE NULLS NOT DISTINCT (provider, application_id, kind, value)
);
CREATE INDEX IF NOT EXISTS entry_rules_value_idx ON entry_rules (value, provider);
CREATE INDEX IF NOT EXISTS entry_rules_application_idx ON entry_rules (application_id, created_at DESC, id DESC);
-- No foreign keys: the record outlives the application and the operator.
CREATE TABLE IF NOT EXISTS entry_rule_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    provider TEXT NOT NULL,
    application_id UUID,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('add','remove')),
    actor_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS entry_rule_audit_log_created_idx ON entry_rule_audit_log (created_at);

-- Whether a rule of this application, or of the whole instance with NULL, lets this person in.
-- A domain counts only for accounts of a company. Others can have a passkey or password of their
-- own, and would keep what the domain gave them after they left it. An added server also has to
-- answer for the domain of the address still: whoever removes a domain ends this at once.
CREATE OR REPLACE FUNCTION entry_rule_matches(person UUID, application UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM user_origins o JOIN entry_rules r ON r.provider = o.provider
            AND r.application_id IS NOT DISTINCT FROM application
        WHERE o.user_id = person
            AND ((r.kind = 'address' AND r.value = o.address AND r.subject = o.subject)
                OR (r.kind = 'domain' AND r.value = o.organization AND o.company))
            AND (NOT starts_with(o.provider,'oidc_') OR EXISTS (SELECT 1 FROM identity_providers p
                WHERE p.provider = o.provider AND split_part(o.address,'@',-1) = ANY (p.domains)))
    );
$$;

-- Whether this person belongs to the instance as a whole: they registered here, or their provider
-- may bring them in. Somebody whom only one application lets in does not. An added server brings in
-- only people with an address in one of its domains, which a built-in provider doesn't have.
CREATE OR REPLACE FUNCTION instance_admits(person UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT NOT EXISTS (
        SELECT 1 FROM user_origins o JOIN identity_providers p ON p.provider = o.provider
        WHERE o.user_id = person
            AND ((p.domains IS NOT NULL AND split_part(o.address,'@',-1) <> ALL (p.domains))
                OR (p.new_people <> 'anyone'
                    AND NOT (p.new_people = 'listed' AND entry_rule_matches(person, NULL))))
    );
$$;

-- Whether this person may use the application by its rules. How long ago the company confirmed
-- somebody is not a rule: application_access_allowed() adds that.
CREATE OR REPLACE FUNCTION application_permits(application UUID, person UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM applications a
        JOIN users u ON u.id = person AND u.status = 'active'
        LEFT JOIN application_users x ON x.application_id = a.id AND x.user_id = u.id
        WHERE a.id = application AND a.disabled_at IS NULL AND a.deleted_at IS NULL
            AND (x.status = 'allowed' OR (x.status IS NULL
                AND ((a.access = 'everyone' AND instance_admits(u.id)) OR entry_rule_matches(u.id, a.id))))
    );
$$;

-- Whether anything lets this person in at all. Every way to sign in asks this again.
CREATE OR REPLACE FUNCTION entry_allowed(person UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    -- Starts from the person: the same as asking application_permits() for every application, which
    -- would be too slow for every session. An application for everyone adds nothing here, because it
    -- takes only people whom the instance admits.
    SELECT instance_admits(person) OR EXISTS (
        SELECT 1 FROM users u
        JOIN application_users x ON x.user_id = u.id AND x.status = 'allowed'
        JOIN applications a ON a.id = x.application_id
        WHERE u.id = person AND u.status = 'active' AND a.disabled_at IS NULL AND a.deleted_at IS NULL
    ) OR EXISTS (
        SELECT 1 FROM users u
        JOIN user_origins o ON o.user_id = u.id
        JOIN entry_rules r ON r.provider = o.provider
            AND ((r.kind = 'address' AND r.value = o.address AND r.subject = o.subject)
                OR (r.kind = 'domain' AND r.value = o.organization AND o.company))
        JOIN applications a ON a.id = r.application_id
        WHERE u.id = person AND u.status = 'active' AND a.disabled_at IS NULL AND a.deleted_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM application_users x
                WHERE x.application_id = a.id AND x.user_id = u.id AND x.status = 'blocked')
            AND (NOT starts_with(o.provider,'oidc_') OR EXISTS (SELECT 1 FROM identity_providers p
                WHERE p.provider = o.provider AND split_part(o.address,'@',-1) = ANY (p.domains)))
    );
$$;

-- Whether this person may sign in without the provider their account came from: with a password, a
-- passkey or another provider they connected.
CREATE OR REPLACE FUNCTION own_sign_in_allowed(person UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT NOT EXISTS (SELECT 1 FROM user_origins WHERE user_id = person AND company)
        AND entry_allowed(person);
$$;

-- When the company has to confirm this person again. Empty for everybody who is not of a company.
CREATE OR REPLACE FUNCTION company_deadline(person UUID)
RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT o.confirmed_at + p.company_hours * INTERVAL '1 hour'
    FROM user_origins o JOIN identity_providers p ON p.provider = o.provider
    WHERE o.user_id = person AND o.company;
$$;

-- Whether a session of this person counts now. Every request asks it, so what a changed rule or time
-- took away is over at once, also while end_lost_entry() still has to delete the session.
CREATE OR REPLACE FUNCTION session_allowed(person UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT entry_allowed(person)
        AND COALESCE(company_deadline(person) > statement_timestamp(), TRUE);
$$;

-- Whether this person may sign in to this application now. It decides access and nothing else:
-- neither scopes nor permissions. A missing row cannot be locked, so whoever acts on the answer
-- must hold the application row (FOR SHARE) from an earlier statement until the transaction
-- ends; every change of access takes that row FOR NO KEY UPDATE first.
CREATE OR REPLACE FUNCTION application_access_allowed(application UUID, person UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT application_permits(application, person)
        AND COALESCE(company_deadline(person) > statement_timestamp(), TRUE);
$$;

-- OAuth registration foundation.
-- Public client identifiers are independent UUIDs, unique forever (including deleted rows).
CREATE TABLE IF NOT EXISTS oauth_clients (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    client_id UUID NOT NULL UNIQUE DEFAULT uuidv4(),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255)
        CHECK (name = TRIM(name) AND name !~ '[[:cntrl:]]'),
    client_type TEXT NOT NULL CHECK (client_type IN ('public', 'confidential')),
    -- The only way this client may authenticate.
    auth_method TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    -- Where the application learns that somebody's access ended.
    backchannel_logout_uri TEXT COLLATE "C"
        CHECK (char_length(backchannel_logout_uri) <= 2048)
        CHECK (backchannel_logout_uri ~ '^https://[^/?#[:space:][:cntrl:]]+[^#[:space:][:cntrl:]]*$'),
    UNIQUE (id, application_id),
    UNIQUE (id, client_type),
    CHECK (deleted_at IS NULL OR disabled_at IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS oauth_clients_application_name_active_idx
    ON oauth_clients (application_id, name) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS oauth_clients_application_idx ON oauth_clients (application_id);
CREATE INDEX IF NOT EXISTS oauth_clients_application_created_idx
    ON oauth_clients (application_id, created_at DESC, id DESC) WHERE deleted_at IS NULL;

-- Clients from before this column keep what they use. Changing the type to itself fills the column
-- without an UPDATE, whose trigger would give every client a new updated_at.
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS auth_method TEXT;
DO $$
BEGIN
    IF EXISTS (SELECT FROM oauth_clients WHERE auth_method IS NULL) THEN
        ALTER TABLE oauth_clients ALTER COLUMN auth_method TYPE TEXT USING COALESCE(auth_method,
            CASE client_type WHEN 'public' THEN 'none' ELSE 'client_secret_basic' END);
    END IF;
END $$;
ALTER TABLE oauth_clients ALTER COLUMN auth_method SET NOT NULL;
ALTER TABLE oauth_clients DROP CONSTRAINT IF EXISTS oauth_clients_auth_method_check;
ALTER TABLE oauth_clients ADD CONSTRAINT oauth_clients_auth_method_check CHECK (
    auth_method IN ('none', 'client_secret_basic') AND (auth_method = 'none') = (client_type = 'public'));

-- Permesi up to 0.7.7 does not know the column and still has to be able to add clients after a rollback.
CREATE OR REPLACE FUNCTION fill_oauth_client_auth_method() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF NEW.auth_method IS NULL THEN
        NEW.auth_method := CASE NEW.client_type WHEN 'public' THEN 'none' ELSE 'client_secret_basic' END;
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS fill_oauth_client_auth_method ON oauth_clients;
CREATE TRIGGER fill_oauth_client_auth_method BEFORE INSERT ON oauth_clients
    FOR EACH ROW EXECUTE FUNCTION fill_oauth_client_auth_method();

-- Confidential credentials contain high-entropy material; only salted Argon2id PHC
-- hashes persist. Client row locks serialize creation, overlap rotation and revocation.
CREATE TABLE IF NOT EXISTS oauth_client_secrets (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    client_id UUID NOT NULL,
    client_type TEXT NOT NULL DEFAULT 'confidential' CHECK (client_type = 'confidential'),
    secret_hash TEXT NOT NULL CHECK (secret_hash LIKE '$argon2id$%'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    FOREIGN KEY (client_id, client_type) REFERENCES oauth_clients(id, client_type) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS oauth_client_secrets_current_idx
    ON oauth_client_secrets(client_id) WHERE revoked_at IS NULL AND expires_at IS NULL;

-- Identity/hash creation is immutable; revocation is irreversible and retirement can only shorten.
CREATE OR REPLACE FUNCTION protect_oauth_client_secret() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.client_id IS DISTINCT FROM OLD.client_id
       OR NEW.client_type IS DISTINCT FROM OLD.client_type OR NEW.secret_hash IS DISTINCT FROM OLD.secret_hash
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
       OR (OLD.expires_at IS NOT NULL AND (NEW.expires_at IS NULL OR NEW.expires_at > OLD.expires_at))
       OR (OLD.expires_at IS NULL AND NEW.expires_at > clock_timestamp() + INTERVAL '3600 seconds') THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Invalid credential transition';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS protect_oauth_client_secret ON oauth_client_secrets;
CREATE TRIGGER protect_oauth_client_secret BEFORE UPDATE ON oauth_client_secrets
    FOR EACH ROW EXECUTE FUNCTION protect_oauth_client_secret();

-- Credentials start live; callers cannot pre-retire them or forge creation times.
CREATE OR REPLACE FUNCTION initialize_oauth_client_secret() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF NEW.revoked_at IS NOT NULL OR NEW.expires_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Invalid initial credential state';
    END IF;
    NEW.created_at := clock_timestamp();
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS initialize_oauth_client_secret ON oauth_client_secrets;
CREATE TRIGGER initialize_oauth_client_secret BEFORE INSERT ON oauth_client_secrets
    FOR EACH ROW EXECUTE FUNCTION initialize_oauth_client_secret();

-- Only a client that authenticates with a secret may have one. The lock waits for a change of the
-- method that is not committed yet. An older version adds secrets without looking at the method.
CREATE OR REPLACE FUNCTION require_secret_method_of_oauth_client() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
    registered TEXT;
BEGIN
    SELECT auth_method INTO registered FROM oauth_clients WHERE id=NEW.client_id FOR SHARE;
    IF registered IS DISTINCT FROM 'client_secret_basic' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'The client does not authenticate with a secret';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS require_secret_method_of_oauth_client ON oauth_client_secrets;
CREATE TRIGGER require_secret_method_of_oauth_client BEFORE INSERT ON oauth_client_secrets
    FOR EACH ROW EXECUTE FUNCTION require_secret_method_of_oauth_client();

CREATE INDEX IF NOT EXISTS oauth_client_secrets_active_idx
    ON oauth_client_secrets (client_id) WHERE revoked_at IS NULL;

-- A client may have only one live retiring credential. Serialize direct writes too;
-- the partial unique index separately enforces one non-revoked current credential.
CREATE OR REPLACE FUNCTION limit_oauth_client_secret_overlap() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    PERFORM 1 FROM oauth_clients WHERE id=NEW.client_id FOR UPDATE;
    IF (SELECT count(*) FROM oauth_client_secrets WHERE client_id=NEW.client_id
        AND revoked_at IS NULL AND expires_at>clock_timestamp()) > 1 THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Credential overlap already active';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS limit_oauth_client_secret_overlap ON oauth_client_secrets;
CREATE TRIGGER limit_oauth_client_secret_overlap AFTER INSERT OR UPDATE ON oauth_client_secrets
    FOR EACH ROW EXECUTE FUNCTION limit_oauth_client_secret_overlap();

CREATE TABLE IF NOT EXISTS oauth_client_redirect_uris (
    client_id UUID NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    redirect_uri TEXT COLLATE "C" NOT NULL
        CHECK (char_length(redirect_uri) BETWEEN 1 AND 2048)
        CHECK (redirect_uri ~ '^https?://[^/]+')
        CHECK (redirect_uri !~ '[[:space:][:cntrl:]*#]')
        CHECK (position(chr(92) in redirect_uri) = 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (client_id, redirect_uri)
);

CREATE TABLE IF NOT EXISTS oauth_scopes (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    name TEXT COLLATE "C" NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128)
        CHECK (name ~ '^[!-~]+$' AND position('"' in name) = 0 AND position(chr(92) in name) = 0),
    description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 2048),
    kind TEXT NOT NULL CHECK (kind IN ('application', 'protocol')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (application_id, name),
    UNIQUE (id, application_id),
    CHECK (
        (kind = 'protocol' AND name IN ('openid', 'profile', 'email', 'address', 'phone', 'offline_access'))
        OR
        (kind = 'application'
            AND LOWER(name) NOT IN ('openid', 'profile', 'email', 'address', 'phone', 'offline_access')
            AND LOWER(name) !~ '^(platform|users):')
    )
);

CREATE TABLE IF NOT EXISTS oauth_client_scopes (
    client_id UUID NOT NULL,
    application_id UUID NOT NULL,
    scope_id UUID NOT NULL,
    PRIMARY KEY (client_id, scope_id),
    UNIQUE (client_id, application_id, scope_id),
    FOREIGN KEY (client_id, application_id) REFERENCES oauth_clients(id, application_id) ON DELETE CASCADE,
    FOREIGN KEY (scope_id, application_id) REFERENCES oauth_scopes(id, application_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS oauth_client_scopes_scope_idx ON oauth_client_scopes (scope_id);

-- Fixed protocol entries are per-application so the same composite FKs protect
-- every allow-list and grant, while kind keeps protocol semantics distinct.
CREATE OR REPLACE FUNCTION seed_oauth_protocol_scopes()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO oauth_scopes (application_id, name, kind)
    SELECT NEW.id, name, 'protocol'
    FROM pg_catalog.unnest(ARRAY['openid', 'profile', 'email', 'address', 'phone', 'offline_access']) AS name
    ON CONFLICT (application_id, name) DO NOTHING;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;
DROP TRIGGER IF EXISTS seed_application_oauth_scopes ON applications;
CREATE TRIGGER seed_application_oauth_scopes AFTER INSERT ON applications
    FOR EACH ROW EXECUTE FUNCTION seed_oauth_protocol_scopes();

-- Authorization consent writes grants: one live consent per person, client and audience.
CREATE TABLE IF NOT EXISTS oauth_grants (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id UUID NOT NULL,
    application_id UUID NOT NULL,
    audience TEXT COLLATE "C" NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    UNIQUE (id, client_id, application_id),
    -- Codes, receipts and refresh families refer to their complete consent through this key.
    UNIQUE (id, client_id, application_id, user_id, audience),
    FOREIGN KEY (client_id, application_id) REFERENCES oauth_clients(id, application_id) ON DELETE CASCADE,
    FOREIGN KEY (application_id, audience) REFERENCES applications(id, audience) ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS oauth_grants_active_idx
    ON oauth_grants (user_id, client_id, audience) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS oauth_grants_client_idx ON oauth_grants (client_id);
-- Revoked consents too: without it, deleting an account reads the whole table.
CREATE INDEX IF NOT EXISTS oauth_grants_user_idx ON oauth_grants (user_id);
CREATE INDEX IF NOT EXISTS oauth_grants_user_active_page_idx
    ON oauth_grants (user_id, created_at DESC, id DESC) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS oauth_grants_application_active_idx
    ON oauth_grants (application_id, user_id, id) WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION validate_oauth_grant_context()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    -- Each lock is a statement of its own, in the order the service uses. Access is read
    -- afterwards, so it includes a change this transaction had to wait for.
    PERFORM 1 FROM applications a
        WHERE a.id = NEW.application_id AND a.audience = NEW.audience FOR SHARE;
    IF FOUND THEN
        PERFORM 1 FROM oauth_clients c
            WHERE c.id = NEW.client_id AND c.application_id = NEW.application_id
                AND c.disabled_at IS NULL AND c.deleted_at IS NULL FOR SHARE;
    END IF;
    IF FOUND THEN
        PERFORM 1 FROM users u WHERE u.id = NEW.user_id FOR SHARE;
    END IF;
    IF NOT FOUND OR application_access_allowed(NEW.application_id, NEW.user_id) IS NOT TRUE THEN
        RAISE EXCEPTION 'Invalid OAuth grant context' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS validate_oauth_grant_context ON oauth_grants;
CREATE TRIGGER validate_oauth_grant_context
    BEFORE INSERT OR UPDATE OF user_id, client_id, application_id, audience ON oauth_grants
    FOR EACH ROW EXECUTE FUNCTION validate_oauth_grant_context();

-- Reauthorization creates a new grant; revoked records cannot be reactivated.
-- Keep this separate from context validation so revocation always works even
-- after access was lost or the application or client was deleted.
CREATE OR REPLACE FUNCTION forbid_oauth_grant_reactivation()
RETURNS TRIGGER AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'Revoked OAuth grants are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;
DROP TRIGGER IF EXISTS forbid_oauth_grant_reactivation ON oauth_grants;
CREATE TRIGGER forbid_oauth_grant_reactivation BEFORE UPDATE OF revoked_at ON oauth_grants
    FOR EACH ROW EXECUTE FUNCTION forbid_oauth_grant_reactivation();

CREATE TABLE IF NOT EXISTS oauth_grant_scopes (
    grant_id UUID NOT NULL,
    client_id UUID NOT NULL,
    application_id UUID NOT NULL,
    scope_id UUID NOT NULL,
    PRIMARY KEY (grant_id, scope_id),
    FOREIGN KEY (grant_id, client_id, application_id)
        REFERENCES oauth_grants(id, client_id, application_id) ON DELETE CASCADE,
    FOREIGN KEY (client_id, application_id, scope_id)
        REFERENCES oauth_client_scopes(client_id, application_id, scope_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS oauth_grant_scopes_client_scope_idx ON oauth_grant_scopes (client_id, scope_id);

-- PostgreSQL row-share locks require UPDATE on at least one column. Grant that
-- capability narrowly below, while keeping existing consent bindings immutable.
CREATE OR REPLACE FUNCTION forbid_oauth_grant_scope_rewrite()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'OAuth grant scope bindings are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;
DROP TRIGGER IF EXISTS forbid_oauth_grant_scope_rewrite ON oauth_grant_scopes;
CREATE TRIGGER forbid_oauth_grant_scope_rewrite BEFORE UPDATE ON oauth_grant_scopes
    FOR EACH ROW EXECUTE FUNCTION forbid_oauth_grant_scope_rewrite();

-- Snapshot arrays reject NULLs and duplicates even for direct SQL writes.
CREATE OR REPLACE FUNCTION oauth_scope_ids_valid(ids UUID[]) RETURNS BOOLEAN
    LANGUAGE SQL IMMUTABLE AS $$
    SELECT cardinality(ids) BETWEEN 1 AND 64
        AND cardinality(ids) = (SELECT count(DISTINCT id) FROM unnest(ids) id);
$$;
CREATE OR REPLACE FUNCTION oauth_scope_names_valid(names TEXT[]) RETURNS BOOLEAN
    LANGUAGE SQL IMMUTABLE AS $$
    SELECT cardinality(names) BETWEEN 1 AND 64
        AND cardinality(names) = (SELECT count(DISTINCT name) FROM unnest(names) name)
        AND NOT EXISTS (SELECT 1 FROM unnest(names) name WHERE name IS NULL
            OR char_length(name) NOT BETWEEN 1 AND 128
            OR name !~ '^[!-~]+$' OR position('"' in name) > 0 OR position(chr(92) in name) > 0);
$$;

-- Authorization requests survive login/MFA and replica changes. Browser and CSRF
-- capabilities are hashes, while all authority-bearing values are server snapshots.
CREATE TABLE IF NOT EXISTS oauth_authorization_requests (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    client_id UUID NOT NULL,
    application_id UUID NOT NULL,
    redirect_uri TEXT COLLATE "C" NOT NULL,
    scope_ids UUID[] NOT NULL CHECK (oauth_scope_ids_valid(scope_ids)),
    scope_names TEXT[] NOT NULL CHECK (oauth_scope_names_valid(scope_names) AND cardinality(scope_names) = cardinality(scope_ids)),
    code_challenge TEXT COLLATE "C" NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    code_challenge_method TEXT NOT NULL DEFAULT 'S256' CHECK (code_challenge_method = 'S256'),
    state TEXT CHECK (octet_length(state) <= 2048),
    nonce TEXT CHECK (octet_length(nonce) BETWEEN 1 AND 2048),
    prompt TEXT NOT NULL CHECK (prompt IN ('default', 'consent', 'none')),
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    browser_hash BYTEA NOT NULL CHECK (octet_length(browser_hash) = 32),
    csrf_hash BYTEA CHECK (octet_length(csrf_hash) = 32),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    session_hash BYTEA CHECK (octet_length(session_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '30 minutes'),
    completed_at TIMESTAMPTZ CHECK (completed_at >= created_at),
    CHECK ((user_id IS NULL) = (session_hash IS NULL)),
    CHECK (csrf_hash IS NULL OR user_id IS NOT NULL),
    CONSTRAINT oauth_authorization_requests_check5 CHECK (nonce IS NULL OR 'openid' = ANY(scope_names)),
    FOREIGN KEY (client_id, application_id) REFERENCES oauth_clients(id, application_id) ON DELETE CASCADE,
    FOREIGN KEY (application_id, audience) REFERENCES applications(id, audience) ON DELETE CASCADE,
    FOREIGN KEY (client_id, redirect_uri) REFERENCES oauth_client_redirect_uris(client_id, redirect_uri) ON DELETE CASCADE
);
-- An optional provider hint is separate from the consent binding. Older requests
-- have no hint. A used hint may retain the replaced session's hash to require sign-in.
ALTER TABLE oauth_authorization_requests
    ADD COLUMN IF NOT EXISTS provider_hint TEXT
        CHECK (provider_hint IS NULL OR (provider_hint ~ '^[a-z][a-z0-9_]{1,31}$' AND prompt <> 'none')),
    ADD COLUMN IF NOT EXISTS provider_hint_used BOOLEAN NOT NULL DEFAULT FALSE
        CHECK (NOT provider_hint_used OR provider_hint IS NOT NULL),
    ADD COLUMN IF NOT EXISTS provider_choice_csrf_hash BYTEA
        CHECK (provider_choice_csrf_hash IS NULL OR (octet_length(provider_choice_csrf_hash) = 32
            AND provider_hint IS NOT NULL AND NOT provider_hint_used)),
    ADD COLUMN IF NOT EXISTS provider_choice_session_hash BYTEA
        CHECK (provider_choice_session_hash IS NULL OR (octet_length(provider_choice_session_hash) = 32
            AND provider_hint IS NOT NULL
            AND (provider_hint_used OR provider_choice_csrf_hash IS NOT NULL)));
-- What prompt=login and max_age demand, as one point in time by this database's clock: only a session
-- with a proof at that time or later gets a code. NULL demands nothing. The other two count how often
-- the same session came back without meeting it, which ends a circle of redirects.
ALTER TABLE oauth_authorization_requests
    ADD COLUMN IF NOT EXISTS min_proved_at TIMESTAMPTZ
        CONSTRAINT oauth_authorization_requests_min_proved_at_check CHECK (min_proved_at <= created_at),
    ADD COLUMN IF NOT EXISTS unmet_session_hash BYTEA
        CONSTRAINT oauth_authorization_requests_unmet_session_hash_check
            CHECK (unmet_session_hash IS NULL OR (octet_length(unmet_session_hash) = 32 AND min_proved_at IS NOT NULL)),
    ADD COLUMN IF NOT EXISTS unmet_count SMALLINT NOT NULL DEFAULT 0
        CONSTRAINT oauth_authorization_requests_unmet_count_check
            CHECK (unmet_count BETWEEN 0 AND 3 AND (unmet_count = 0) = (unmet_session_hash IS NULL));

CREATE INDEX IF NOT EXISTS oauth_authorization_requests_expiry_idx ON oauth_authorization_requests(expires_at);
CREATE INDEX IF NOT EXISTS oauth_authorization_requests_user_idx
    ON oauth_authorization_requests(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS oauth_authorization_requests_open_idx
    ON oauth_authorization_requests(application_id, user_id, id) WHERE completed_at IS NULL;
-- Changing a client's redirect URIs deletes them, and each one looks for its requests and codes.
CREATE INDEX IF NOT EXISTS oauth_authorization_requests_redirect_idx
    ON oauth_authorization_requests(client_id, redirect_uri);

CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
    code_hash BYTEA PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    request_id UUID NOT NULL UNIQUE REFERENCES oauth_authorization_requests(id) ON DELETE CASCADE,
    grant_id UUID NOT NULL,
    client_id UUID NOT NULL,
    application_id UUID NOT NULL,
    user_id UUID NOT NULL,
    redirect_uri TEXT COLLATE "C" NOT NULL,
    scope_ids UUID[] NOT NULL CHECK (oauth_scope_ids_valid(scope_ids)),
    scope_names TEXT[] NOT NULL CHECK (oauth_scope_names_valid(scope_names) AND cardinality(scope_names) = cardinality(scope_ids)),
    code_challenge TEXT COLLATE "C" NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    code_challenge_method TEXT NOT NULL DEFAULT 'S256' CHECK (code_challenge_method = 'S256'),
    nonce TEXT CHECK (octet_length(nonce) BETWEEN 1 AND 2048),
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    auth_time TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '5 minutes'),
    consumed_at TIMESTAMPTZ CHECK (consumed_at >= created_at AND consumed_at < expires_at),
    -- The account's credentials at issuance, written by the trigger below.
    authorization_revision UUID NOT NULL,
    CONSTRAINT oauth_authorization_codes_check3 CHECK (nonce IS NULL OR 'openid' = ANY(scope_names)),
    FOREIGN KEY (grant_id, client_id, application_id, user_id, audience)
        REFERENCES oauth_grants(id, client_id, application_id, user_id, audience) ON DELETE CASCADE,
    FOREIGN KEY (client_id, redirect_uri) REFERENCES oauth_client_redirect_uris(client_id, redirect_uri) ON DELETE CASCADE
);
-- Up to 0.7.6 every request for openid needed a nonce.
ALTER TABLE oauth_authorization_requests
    DROP CONSTRAINT IF EXISTS oauth_authorization_requests_check5,
    ADD CONSTRAINT oauth_authorization_requests_check5 CHECK (nonce IS NULL OR 'openid' = ANY(scope_names));
ALTER TABLE oauth_authorization_codes
    DROP CONSTRAINT IF EXISTS oauth_authorization_codes_check3,
    ADD CONSTRAINT oauth_authorization_codes_check3 CHECK (nonce IS NULL OR 'openid' = ANY(scope_names));

-- Only a client with a secret may ask for openid without a nonce. The registration decides which
-- kind a client is, and anything unknown counts as public. Neither row can change its nonce, scopes
-- or client later.
CREATE OR REPLACE FUNCTION require_oauth_nonce() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF NEW.nonce IS NULL AND 'openid' = ANY(NEW.scope_names)
        AND NOT EXISTS (SELECT 1 FROM oauth_clients WHERE id = NEW.client_id AND client_type = 'confidential') THEN
        RAISE EXCEPTION 'A public client needs a nonce' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION require_oauth_nonce() FROM PUBLIC;
DROP TRIGGER IF EXISTS require_oauth_nonce ON oauth_authorization_requests;
CREATE TRIGGER require_oauth_nonce BEFORE INSERT ON oauth_authorization_requests
    FOR EACH ROW EXECUTE FUNCTION require_oauth_nonce();
DROP TRIGGER IF EXISTS require_oauth_nonce ON oauth_authorization_codes;
CREATE TRIGGER require_oauth_nonce BEFORE INSERT ON oauth_authorization_codes
    FOR EACH ROW EXECUTE FUNCTION require_oauth_nonce();
-- When the person proved who they are in the session that gets the code; the trigger below compares it.
ALTER TABLE oauth_authorization_codes ADD COLUMN IF NOT EXISTS proved_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS oauth_authorization_codes_expiry_idx ON oauth_authorization_codes(expires_at);
CREATE INDEX IF NOT EXISTS oauth_authorization_codes_grant_idx ON oauth_authorization_codes(grant_id);
CREATE INDEX IF NOT EXISTS oauth_authorization_codes_redirect_idx
    ON oauth_authorization_codes(client_id, redirect_uri);

-- Browser handles cannot rewrite validated authority or switch the bound full session.
CREATE OR REPLACE FUNCTION protect_oauth_authorization_request()
RETURNS TRIGGER AS $$
BEGIN
    IF (to_jsonb(NEW) - ARRAY['csrf_hash','user_id','session_hash','completed_at',
            'provider_hint_used','provider_choice_csrf_hash','provider_choice_session_hash',
            'unmet_session_hash','unmet_count'])
        IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['csrf_hash','user_id','session_hash','completed_at',
            'provider_hint_used','provider_choice_csrf_hash','provider_choice_session_hash',
            'unmet_session_hash','unmet_count'])
        OR (OLD.user_id IS NOT NULL AND (NEW.user_id, NEW.session_hash) IS DISTINCT FROM (OLD.user_id, OLD.session_hash))
        OR (OLD.provider_hint_used AND
            (NEW.provider_hint_used, NEW.provider_choice_session_hash)
                IS DISTINCT FROM (OLD.provider_hint_used, OLD.provider_choice_session_hash))
        OR (OLD.completed_at IS NOT NULL AND NEW IS DISTINCT FROM OLD) THEN
        RAISE EXCEPTION 'Authorization request binding is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;
DROP TRIGGER IF EXISTS protect_oauth_authorization_request ON oauth_authorization_requests;
CREATE TRIGGER protect_oauth_authorization_request BEFORE UPDATE ON oauth_authorization_requests
    FOR EACH ROW EXECUTE FUNCTION protect_oauth_authorization_request();

-- Codes must preserve the exact validated request and its bound user. The time of the proof comes from
-- the bound session and never from the program: whatever it claims has to be what that row says, and a
-- demand is met only by a proof at its time or later. A version that doesn't know the column may leave
-- it out, but not where the request demands one.
CREATE OR REPLACE FUNCTION validate_oauth_authorization_code()
RETURNS TRIGGER AS $$
DECLARE
    demanded TIMESTAMPTZ;
    proved TIMESTAMPTZ;
BEGIN
    SELECT r.min_proved_at, (SELECT s.proved_at FROM user_sessions s
            WHERE s.session_hash = r.session_hash AND s.user_id = r.user_id)
        INTO demanded, proved
        FROM oauth_authorization_requests r
        WHERE r.id = NEW.request_id AND r.completed_at IS NULL AND r.expires_at > clock_timestamp()
        AND (r.client_id,r.application_id,r.user_id,r.redirect_uri,
             r.scope_ids,r.scope_names,r.code_challenge,r.code_challenge_method,r.nonce,r.issuer,r.audience)
        IS NOT DISTINCT FROM (NEW.client_id,NEW.application_id,NEW.user_id,NEW.redirect_uri,
             NEW.scope_ids,NEW.scope_names,NEW.code_challenge,NEW.code_challenge_method,NEW.nonce,NEW.issuer,NEW.audience)
        FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid authorization code binding' USING ERRCODE = '23514';
    END IF;
    IF (NEW.proved_at IS NOT NULL AND NEW.proved_at IS DISTINCT FROM proved)
        OR (demanded IS NOT NULL AND (NEW.proved_at >= demanded) IS NOT TRUE) THEN
        RAISE EXCEPTION 'The session of this code does not prove a recent sign-in'
            USING ERRCODE = '23514', CONSTRAINT = 'oauth_code_proved_at';
    END IF;
    SELECT authorization_revision INTO NEW.authorization_revision FROM users WHERE id=NEW.user_id FOR SHARE;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;
DROP TRIGGER IF EXISTS validate_oauth_authorization_code ON oauth_authorization_codes;
CREATE TRIGGER validate_oauth_authorization_code BEFORE INSERT ON oauth_authorization_codes
    FOR EACH ROW EXECUTE FUNCTION validate_oauth_authorization_code();

-- Codes are immutable snapshots; consumption is an irreversible one-way transition.
CREATE OR REPLACE FUNCTION protect_oauth_authorization_code()
RETURNS TRIGGER AS $$
BEGIN
    IF (to_jsonb(NEW) - 'consumed_at') IS DISTINCT FROM (to_jsonb(OLD) - 'consumed_at')
        OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at) THEN
        RAISE EXCEPTION 'Authorization code is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;
DROP TRIGGER IF EXISTS protect_oauth_authorization_code ON oauth_authorization_codes;
CREATE TRIGGER protect_oauth_authorization_code BEFORE UPDATE ON oauth_authorization_codes
    FOR EACH ROW EXECUTE FUNCTION protect_oauth_authorization_code();

-- Hash-only issuance receipts commit atomically with code consumption. Redirect retirement
-- may remove a code, but must not silently erase its issuance history. Only deleting the account
-- does: a token, code or refresh token of an account that is gone is refused without a record too.
CREATE TABLE IF NOT EXISTS oauth_token_issuances (
    access_jti UUID PRIMARY KEY,
    -- Exactly one source: a consumed code or a consumed refresh token.
    code_hash BYTEA UNIQUE CHECK (octet_length(code_hash)=32),
    refresh_hash BYTEA CHECK (octet_length(refresh_hash)=32),
    access_token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(access_token_hash)=32),
    id_token_hash BYTEA UNIQUE CHECK (octet_length(id_token_hash)=32),
    grant_id UUID NOT NULL,
    client_id UUID NOT NULL,
    application_id UUID NOT NULL,
    user_id UUID NOT NULL,
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    scope_names TEXT[] NOT NULL CHECK (oauth_scope_names_valid(scope_names)),
    authorization_revision UUID NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    access_expires_at TIMESTAMPTZ NOT NULL CHECK
        (access_expires_at>issued_at AND access_expires_at<=issued_at+INTERVAL '1 hour'),
    id_expires_at TIMESTAMPTZ CHECK
        (id_expires_at>issued_at AND id_expires_at<=issued_at+INTERVAL '1 hour'),
    CHECK ((id_token_hash IS NULL)=(id_expires_at IS NULL)),
    CONSTRAINT oauth_token_issuances_source_check CHECK ((code_hash IS NULL)<>(refresh_hash IS NULL)),
    FOREIGN KEY (grant_id,client_id,application_id,user_id,audience)
        REFERENCES oauth_grants(id,client_id,application_id,user_id,audience) ON DELETE CASCADE
);
-- What the access token says about the sign-in. Still empty: nothing writes these claims yet, and a
-- token that has them without a value here is refused.
ALTER TABLE oauth_token_issuances
    ADD COLUMN IF NOT EXISTS proved_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS acr TEXT
        CONSTRAINT oauth_token_issuances_acr_check CHECK (octet_length(acr) BETWEEN 1 AND 255);
CREATE INDEX IF NOT EXISTS oauth_token_issuances_expiry_idx ON oauth_token_issuances(access_expires_at);

-- Refresh families outlive their original short-lived authorization code. All bearer material is hashed.
CREATE TABLE IF NOT EXISTS oauth_refresh_families (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    source_code_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(source_code_hash)=32),
    client_id UUID NOT NULL,
    application_id UUID NOT NULL,
    user_id UUID NOT NULL,
    grant_id UUID NOT NULL,
    authorization_revision UUID NOT NULL,
    scope_ids UUID[] NOT NULL CHECK (oauth_scope_ids_valid(scope_ids)),
    scope_names TEXT[] NOT NULL CHECK (oauth_scope_names_valid(scope_names) AND cardinality(scope_names)=cardinality(scope_ids)),
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    auth_time TIMESTAMPTZ NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at>issued_at AND expires_at<=issued_at+INTERVAL '90 days'),
    idle_ttl_seconds BIGINT NOT NULL CHECK (idle_ttl_seconds BETWEEN 1 AND 7776000),
    revoked_at TIMESTAMPTZ CHECK (revoked_at>=issued_at),
    revocation_reason TEXT CHECK (revocation_reason IN ('reuse','authority','password','recovery','client','suspension','sign_out')),
    CHECK ((revoked_at IS NULL)=(revocation_reason IS NULL)),
    CHECK ('openid'=ANY(scope_names) AND 'offline_access'=ANY(scope_names)),
    FOREIGN KEY (grant_id,client_id,application_id,user_id,audience)
        REFERENCES oauth_grants(id,client_id,application_id,user_id,audience) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS oauth_refresh_families_user_idx ON oauth_refresh_families(user_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS oauth_refresh_families_expiry_idx ON oauth_refresh_families(expires_at);
CREATE INDEX IF NOT EXISTS oauth_refresh_families_grant_idx ON oauth_refresh_families(grant_id);
CREATE INDEX IF NOT EXISTS oauth_refresh_families_application_idx
    ON oauth_refresh_families(application_id,user_id,id) WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION validate_oauth_refresh_family() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    PERFORM 1 FROM oauth_authorization_codes c JOIN oauth_authorization_requests r ON r.id=c.request_id
        JOIN users u ON u.id=c.user_id
        WHERE c.code_hash=NEW.source_code_hash AND c.consumed_at IS NOT NULL AND c.expires_at>clock_timestamp() AND r.prompt='consent'
        AND NEW.issued_at>=c.consumed_at AND NEW.issued_at<=clock_timestamp() AND NEW.auth_time<=NEW.issued_at
        AND (c.client_id,c.application_id,c.user_id,c.grant_id,c.authorization_revision,
             c.scope_ids,c.scope_names,c.issuer,c.audience,c.auth_time)
        IS NOT DISTINCT FROM (NEW.client_id,NEW.application_id,NEW.user_id,NEW.grant_id,NEW.authorization_revision,
             NEW.scope_ids,NEW.scope_names,NEW.issuer,NEW.audience,NEW.auth_time)
        AND c.authorization_revision=u.authorization_revision AND NEW.revoked_at IS NULL
        AND NEW.expires_at>clock_timestamp() FOR SHARE OF c,r,u;
    IF NOT FOUND THEN RAISE EXCEPTION 'Invalid refresh family binding' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS validate_oauth_refresh_family ON oauth_refresh_families;
CREATE TRIGGER validate_oauth_refresh_family BEFORE INSERT ON oauth_refresh_families
    FOR EACH ROW EXECUTE FUNCTION validate_oauth_refresh_family();

CREATE OR REPLACE FUNCTION protect_oauth_refresh_family() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF (to_jsonb(NEW)-ARRAY['revoked_at','revocation_reason']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['revoked_at','revocation_reason'])
        OR (OLD.revoked_at IS NOT NULL AND NEW IS DISTINCT FROM OLD) THEN
        RAISE EXCEPTION 'Refresh family is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS protect_oauth_refresh_family ON oauth_refresh_families;
CREATE TRIGGER protect_oauth_refresh_family BEFORE UPDATE ON oauth_refresh_families
    FOR EACH ROW EXECUTE FUNCTION protect_oauth_refresh_family();

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token_hash BYTEA PRIMARY KEY CHECK (octet_length(token_hash)=32),
    family_id UUID NOT NULL REFERENCES oauth_refresh_families(id) ON DELETE CASCADE,
    previous_hash BYTEA UNIQUE CHECK (octet_length(previous_hash)=32 AND previous_hash<>token_hash),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at>issued_at AND expires_at<=issued_at+INTERVAL '90 days'),
    consumed_at TIMESTAMPTZ CHECK (consumed_at>=issued_at AND consumed_at<expires_at),
    UNIQUE (token_hash,family_id),
    FOREIGN KEY (previous_hash,family_id) REFERENCES oauth_refresh_tokens(token_hash,family_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS oauth_refresh_tokens_active_idx ON oauth_refresh_tokens(family_id) WHERE consumed_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS oauth_refresh_tokens_root_idx ON oauth_refresh_tokens(family_id) WHERE previous_hash IS NULL;
-- The two partial indexes above cannot serve the ON DELETE CASCADE from families,
-- which would otherwise scan this table once per expired family during cleanup.
CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_family_idx ON oauth_refresh_tokens(family_id);

CREATE OR REPLACE FUNCTION validate_oauth_refresh_token() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    PERFORM 1 FROM oauth_refresh_families f WHERE f.id=NEW.family_id AND f.revoked_at IS NULL
        AND NEW.expires_at<=f.expires_at AND NEW.expires_at<=NEW.issued_at+f.idle_ttl_seconds*INTERVAL '1 second'
        AND NEW.expires_at>clock_timestamp() AND NEW.consumed_at IS NULL FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Invalid refresh token lifetime' USING ERRCODE='23514'; END IF;
    IF NEW.previous_hash IS NOT NULL THEN
        PERFORM 1 FROM oauth_refresh_tokens t WHERE t.token_hash=NEW.previous_hash AND t.family_id=NEW.family_id
            AND t.consumed_at IS NOT NULL AND t.expires_at>NEW.issued_at FOR SHARE;
        IF NOT FOUND THEN RAISE EXCEPTION 'Invalid refresh token lineage' USING ERRCODE='23514'; END IF;
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS validate_oauth_refresh_token ON oauth_refresh_tokens;
CREATE TRIGGER validate_oauth_refresh_token BEFORE INSERT ON oauth_refresh_tokens
    FOR EACH ROW EXECUTE FUNCTION validate_oauth_refresh_token();
CREATE OR REPLACE FUNCTION protect_oauth_refresh_token() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF (to_jsonb(NEW)-'consumed_at') IS DISTINCT FROM (to_jsonb(OLD)-'consumed_at')
        OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at) THEN
        RAISE EXCEPTION 'Refresh token is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS protect_oauth_refresh_token ON oauth_refresh_tokens;
CREATE TRIGGER protect_oauth_refresh_token BEFORE UPDATE ON oauth_refresh_tokens
    FOR EACH ROW EXECUTE FUNCTION protect_oauth_refresh_token();

-- Finds access a password change or recovery ends while it holds the account's lock.
CREATE INDEX IF NOT EXISTS oauth_token_issuances_user_revision_idx
    ON oauth_token_issuances(user_id,authorization_revision,access_expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS oauth_token_issuances_refresh_idx ON oauth_token_issuances(refresh_hash) WHERE refresh_hash IS NOT NULL;
-- One immutable receipt per consumed code or refresh token; neither source is bearer plaintext.
CREATE OR REPLACE FUNCTION validate_oauth_token_issuance()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.code_hash IS NOT NULL THEN
        PERFORM 1 FROM oauth_authorization_codes c
            WHERE c.code_hash=NEW.code_hash AND c.consumed_at IS NOT NULL
            AND (c.grant_id,c.client_id,c.application_id,c.user_id,c.issuer,c.audience)
            IS NOT DISTINCT FROM (NEW.grant_id,NEW.client_id,NEW.application_id,NEW.user_id,NEW.issuer,NEW.audience)
            AND c.scope_names=NEW.scope_names
            AND c.authorization_revision=NEW.authorization_revision
            -- openid decides whether there is an ID token. A nonce may be missing.
            AND ('openid'=ANY(c.scope_names))=(NEW.id_token_hash IS NOT NULL) FOR SHARE;
    ELSE
        PERFORM 1 FROM oauth_refresh_tokens t JOIN oauth_refresh_families f ON f.id=t.family_id
            WHERE t.token_hash=NEW.refresh_hash AND t.consumed_at IS NOT NULL AND f.revoked_at IS NULL
            AND f.expires_at>clock_timestamp() AND NEW.id_token_hash IS NULL
            AND (f.grant_id,f.client_id,f.application_id,f.user_id,f.issuer,f.audience)
            IS NOT DISTINCT FROM (NEW.grant_id,NEW.client_id,NEW.application_id,NEW.user_id,NEW.issuer,NEW.audience)
            AND NEW.scope_names <@ f.scope_names AND oauth_scope_names_valid(NEW.scope_names)
            AND f.authorization_revision=NEW.authorization_revision
            AND cardinality(NEW.scope_names)>0
            FOR SHARE OF t,f;
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invalid token issuance binding' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;
DROP TRIGGER IF EXISTS validate_oauth_token_issuance ON oauth_token_issuances;
CREATE TRIGGER validate_oauth_token_issuance BEFORE INSERT ON oauth_token_issuances
    FOR EACH ROW EXECUTE FUNCTION validate_oauth_token_issuance();

-- An access token that was ended by itself. Everything else that ends one is a change elsewhere,
-- which oauth_access_token_live() finds.
CREATE TABLE IF NOT EXISTS oauth_access_revocations (
    access_jti UUID PRIMARY KEY REFERENCES oauth_token_issuances(access_jti) ON DELETE CASCADE,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Whether an issued access token still stands for its person at its application. UserInfo and
-- introspection both ask this, so they cannot disagree. The signature is checked separately.
CREATE OR REPLACE FUNCTION oauth_access_token_live(jti UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM oauth_token_issuances i
        JOIN users u ON u.id = i.user_id AND u.status = 'active'
            AND u.authorization_revision = i.authorization_revision
        JOIN oauth_grants g ON g.id = i.grant_id AND g.user_id = i.user_id AND g.revoked_at IS NULL
        JOIN oauth_clients c ON c.id = i.client_id AND c.application_id = i.application_id
            AND c.deleted_at IS NULL AND c.disabled_at IS NULL
        JOIN applications a ON a.id = i.application_id AND a.audience = i.audience
        WHERE i.access_jti = jti
            AND i.issued_at <= clock_timestamp() AND i.access_expires_at > clock_timestamp()
            AND application_access_allowed(i.application_id, i.user_id)
            AND NOT EXISTS (SELECT 1 FROM oauth_access_revocations r WHERE r.access_jti = i.access_jti)
            -- The refresh family it belongs to: ended by the application, or because a token was reused.
            AND NOT EXISTS (SELECT 1 FROM oauth_refresh_families f
                WHERE f.source_code_hash = i.code_hash AND f.revoked_at IS NOT NULL)
            AND (i.refresh_hash IS NULL OR EXISTS (SELECT 1 FROM oauth_refresh_tokens t
                JOIN oauth_refresh_families f ON f.id = t.family_id
                WHERE t.token_hash = i.refresh_hash AND f.revoked_at IS NULL))
            -- Every scope must still exist, belong to the client and be covered by the consent.
            AND NOT EXISTS (SELECT 1 FROM unnest(i.scope_names) AS held(name)
                WHERE NOT EXISTS (SELECT 1 FROM oauth_grant_scopes gs
                    JOIN oauth_scopes s ON s.id = gs.scope_id
                    WHERE gs.grant_id = i.grant_id AND s.name = held.name))
    );
$$;

-- Machines are programs of an application that get tokens for themselves and never for a person. They
-- have tables of their own: whatever looks for people, clients or consents can't find one.
-- oauth_scopes needs this key so that a machine can only get permissions of the application.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid = 'oauth_scopes'::regclass
        AND conname = 'oauth_scopes_kind_key') THEN
        ALTER TABLE oauth_scopes ADD CONSTRAINT oauth_scopes_kind_key UNIQUE (id, application_id, kind);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS application_machines (
    -- Also the client_id. The row of a deleted machine stays, so nobody gets its ID again.
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    -- The service allows 255 characters. This counts bytes and has only ASCII in the pattern, so
    -- that it also works in a database that is not UTF-8.
    name TEXT NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 1020 AND name = btrim(name)
        AND name !~ '[\x01-\x1f\x7f]'),
    auth_method TEXT NOT NULL DEFAULT 'client_secret_basic' CHECK (auth_method = 'client_secret_basic'),
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    UNIQUE (id, application_id),
    CHECK (deleted_at IS NULL OR disabled_at IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS application_machines_name_idx
    ON application_machines (application_id, name) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS application_machines_page_idx
    ON application_machines (application_id, created_at DESC, id DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS application_machines_created_by_idx ON application_machines (created_by);

CREATE OR REPLACE FUNCTION protect_application_machine() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    -- Deleting the account of whoever created it only forgets who that was.
    IF (NEW.id, NEW.application_id, NEW.auth_method, NEW.created_at)
            IS DISTINCT FROM (OLD.id, OLD.application_id, OLD.auth_method, OLD.created_at)
        OR (NEW.created_by IS NOT NULL AND NEW.created_by IS DISTINCT FROM OLD.created_by)
        OR (OLD.deleted_at IS NOT NULL
            AND (NEW.deleted_at, NEW.disabled_at) IS DISTINCT FROM (OLD.deleted_at, OLD.disabled_at)) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Invalid change of a machine';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS protect_application_machine ON application_machines;
CREATE TRIGGER protect_application_machine BEFORE UPDATE ON application_machines
    FOR EACH ROW EXECUTE FUNCTION protect_application_machine();

-- What a machine may ask for. The fixed kind keeps out openid, offline_access and everything else
-- that is about a person.
CREATE TABLE IF NOT EXISTS application_machine_scopes (
    machine_id UUID NOT NULL,
    application_id UUID NOT NULL,
    scope_id UUID NOT NULL,
    scope_kind TEXT NOT NULL DEFAULT 'application' CHECK (scope_kind = 'application'),
    PRIMARY KEY (machine_id, scope_id),
    FOREIGN KEY (machine_id, application_id) REFERENCES application_machines(id, application_id) ON DELETE CASCADE,
    FOREIGN KEY (scope_id, application_id, scope_kind)
        REFERENCES oauth_scopes(id, application_id, kind) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS application_machine_scopes_scope_idx ON application_machine_scopes (scope_id);

-- Issuing a token locks these rows, which needs the privilege to update one column.
CREATE OR REPLACE FUNCTION forbid_application_machine_scope_rewrite() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'A permission of a machine is added or removed, not changed';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS forbid_application_machine_scope_rewrite ON application_machine_scopes;
CREATE TRIGGER forbid_application_machine_scope_rewrite BEFORE UPDATE ON application_machine_scopes
    FOR EACH ROW EXECUTE FUNCTION forbid_application_machine_scope_rewrite();

-- The service makes every secret itself from 256 random bits, so nobody can guess one from its
-- SHA-256. A slow hash as in oauth_client_secrets would only cost time.
CREATE TABLE IF NOT EXISTS application_machine_secrets (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    machine_id UUID NOT NULL REFERENCES application_machines(id) ON DELETE CASCADE,
    secret_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(secret_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- When an old secret stops working after a new one was made. The current one has no end.
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    UNIQUE (id, machine_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS application_machine_secrets_current_idx
    ON application_machine_secrets (machine_id) WHERE revoked_at IS NULL AND expires_at IS NULL;
CREATE INDEX IF NOT EXISTS application_machine_secrets_machine_idx ON application_machine_secrets (machine_id);

CREATE OR REPLACE FUNCTION initialize_application_machine_secret() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
    method TEXT;
BEGIN
    IF NEW.revoked_at IS NOT NULL OR NEW.expires_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'A new secret has no end';
    END IF;
    -- Two at the same time have to see each other. It also waits for a change of the method.
    SELECT auth_method INTO method FROM application_machines
        WHERE id = NEW.machine_id AND disabled_at IS NULL FOR UPDATE;
    IF method IS DISTINCT FROM 'client_secret_basic' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'The machine is stopped or does not authenticate with a secret';
    END IF;
    IF (SELECT count(*) FROM application_machine_secrets WHERE machine_id = NEW.machine_id
        AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > clock_timestamp())) > 1 THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'The machine already has two valid secrets';
    END IF;
    NEW.created_at := clock_timestamp();
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS initialize_application_machine_secret ON application_machine_secrets;
CREATE TRIGGER initialize_application_machine_secret BEFORE INSERT ON application_machine_secrets
    FOR EACH ROW EXECUTE FUNCTION initialize_application_machine_secret();

-- An end can come earlier but not later, and never goes away.
CREATE OR REPLACE FUNCTION protect_application_machine_secret() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.machine_id, NEW.secret_hash, NEW.created_at)
            IS DISTINCT FROM (OLD.id, OLD.machine_id, OLD.secret_hash, OLD.created_at)
        OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
        OR (OLD.expires_at IS NOT NULL AND (NEW.expires_at IS NULL OR NEW.expires_at > OLD.expires_at))
        OR (OLD.expires_at IS NULL AND NEW.expires_at > clock_timestamp() + INTERVAL '7 days') THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Invalid change of a machine secret';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS protect_application_machine_secret ON application_machine_secrets;
CREATE TRIGGER protect_application_machine_secret BEFORE UPDATE ON application_machine_secrets
    FOR EACH ROW EXECUTE FUNCTION protect_application_machine_secret();

-- Issued tokens, only as hashes. oauth_token_issuances needs a person and a consent.
CREATE TABLE IF NOT EXISTS application_machine_tokens (
    access_jti UUID PRIMARY KEY,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    machine_id UUID NOT NULL,
    application_id UUID NOT NULL,
    secret_id UUID NOT NULL,
    issuer TEXT NOT NULL,
    audience TEXT COLLATE "C" NOT NULL,
    scope_names TEXT[] NOT NULL CHECK (oauth_scope_names_valid(scope_names)),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > issued_at AND expires_at <= issued_at + INTERVAL '1 hour'),
    FOREIGN KEY (machine_id, application_id) REFERENCES application_machines(id, application_id) ON DELETE CASCADE,
    FOREIGN KEY (secret_id, machine_id) REFERENCES application_machine_secrets(id, machine_id) ON DELETE CASCADE,
    FOREIGN KEY (application_id, audience) REFERENCES applications(id, audience) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS application_machine_tokens_expires_idx ON application_machine_tokens (expires_at);
CREATE INDEX IF NOT EXISTS application_machine_tokens_secret_idx ON application_machine_tokens (secret_id);

-- From where each secret was used. Written after a token was issued and never in its way.
CREATE TABLE IF NOT EXISTS application_machine_use (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    machine_id UUID NOT NULL,
    secret_id UUID NOT NULL,
    -- An IPv4 address or an IPv6 /64, empty when the address is not known.
    network CIDR CHECK (masklen(network) = CASE family(network) WHEN 4 THEN 32 ELSE 64 END),
    first_seen TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    times BIGINT NOT NULL DEFAULT 1 CHECK (times > 0),
    UNIQUE NULLS NOT DISTINCT (secret_id, network),
    FOREIGN KEY (secret_id, machine_id) REFERENCES application_machine_secrets(id, machine_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS application_machine_use_machine_idx ON application_machine_use (machine_id, last_seen DESC);

-- Keeps the 50 networks of a machine that were seen last.
CREATE OR REPLACE FUNCTION record_application_machine_use(machine UUID, secret UUID, seen CIDR) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    INSERT INTO application_machine_use (machine_id, secret_id, network) VALUES (machine, secret, seen)
        ON CONFLICT (secret_id, network) DO UPDATE
            SET last_seen = clock_timestamp(), times = application_machine_use.times + 1;
    -- A row that another request holds was used just now.
    DELETE FROM application_machine_use WHERE id IN (
        SELECT id FROM application_machine_use WHERE id = ANY (ARRAY(
            SELECT id FROM application_machine_use WHERE machine_id = machine
                ORDER BY last_seen DESC OFFSET 50)) FOR UPDATE SKIP LOCKED);
END;
$$;

-- Whether a token of a machine still counts. A secret that was ended takes its tokens along; one whose
-- time ran out does not, because the program has the next secret by then.
CREATE OR REPLACE FUNCTION application_machine_token_live(jti UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM application_machine_tokens t
        JOIN application_machines m ON m.id = t.machine_id AND m.application_id = t.application_id
            AND m.disabled_at IS NULL AND m.deleted_at IS NULL
        JOIN applications a ON a.id = t.application_id AND a.audience = t.audience
            AND a.disabled_at IS NULL AND a.deleted_at IS NULL
        JOIN application_machine_secrets s ON s.id = t.secret_id AND s.revoked_at IS NULL
        WHERE t.access_jti = jti
            AND t.issued_at <= clock_timestamp() AND t.expires_at > clock_timestamp()
            AND NOT EXISTS (SELECT 1 FROM unnest(t.scope_names) AS held(name)
                WHERE NOT EXISTS (SELECT 1 FROM application_machine_scopes ms
                    JOIN oauth_scopes o ON o.id = ms.scope_id
                    WHERE ms.machine_id = t.machine_id AND o.name = held.name))
    );
$$;

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    IF (
        NEW.email,
        NEW.opaque_registration_record,
        NEW.display_name,
        NEW.locale,
        NEW.status,
        NEW.email_verified_at
    )
        IS DISTINCT FROM
       (
        OLD.email,
        OLD.opaque_registration_record,
        OLD.display_name,
        OLD.locale,
        OLD.status,
        OLD.email_verified_at
       ) THEN
        NEW.updated_at := clock_timestamp();
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;

DROP TRIGGER IF EXISTS update_users_updated_at ON users;
CREATE TRIGGER update_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- Messages that tell an application to end its own sessions of a person (OpenID Connect
-- Back-Channel Logout). They are written in the transaction that ends the access and signed when
-- delivered, so neither an application nor OpenBao can hold up a suspension or a deletion.
-- No foreign keys: a message outlives a deleted account, and locking the client here would wait
-- for an operator who is changing it.
CREATE TABLE IF NOT EXISTS oauth_logout_messages (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    client_id UUID NOT NULL,
    subject UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    -- Also the end of a claim: a server that dies while delivering leaves the message due again.
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS oauth_logout_messages_due_idx
    ON oauth_logout_messages (client_id, next_attempt_at, id);
CREATE INDEX IF NOT EXISTS oauth_logout_messages_created_idx ON oauth_logout_messages (created_at);

-- A new password, a recovery, a suspension, signing out everywhere and a deletion end every access
-- token of the person while the saved consent may stay.
CREATE OR REPLACE FUNCTION queue_logout_of_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    INSERT INTO oauth_logout_messages (client_id, subject)
    SELECT c.id, OLD.id FROM oauth_clients c
    WHERE c.backchannel_logout_uri IS NOT NULL AND EXISTS (SELECT 1 FROM oauth_grants g
        WHERE g.client_id = c.id AND g.user_id = OLD.id AND g.revoked_at IS NULL);
    RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION queue_logout_of_user() FROM PUBLIC;
DROP TRIGGER IF EXISTS queue_logout_of_user ON users;
CREATE TRIGGER queue_logout_of_user AFTER UPDATE ON users
    FOR EACH ROW WHEN (OLD.authorization_revision IS DISTINCT FROM NEW.authorization_revision)
    EXECUTE FUNCTION queue_logout_of_user();
DROP TRIGGER IF EXISTS queue_logout_of_deleted_user ON users;
CREATE TRIGGER queue_logout_of_deleted_user BEFORE DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION queue_logout_of_user();

-- Every other end of access revokes the saved consent: disconnecting an application, losing the
-- right to sign in to it, and pausing, deleting or reconfiguring it.
CREATE OR REPLACE FUNCTION queue_logout_of_grants()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    INSERT INTO oauth_logout_messages (client_id, subject)
    SELECT DISTINCT c.id, ended.user_id
    FROM ended JOIN held ON held.id = ended.id JOIN oauth_clients c ON c.id = ended.client_id
    WHERE held.revoked_at IS NULL AND ended.revoked_at IS NOT NULL
        AND c.backchannel_logout_uri IS NOT NULL;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION queue_logout_of_grants() FROM PUBLIC;
DROP TRIGGER IF EXISTS queue_logout_of_grants ON oauth_grants;
CREATE TRIGGER queue_logout_of_grants AFTER UPDATE ON oauth_grants
    REFERENCING OLD TABLE AS held NEW TABLE AS ended
    FOR EACH STATEMENT EXECUTE FUNCTION queue_logout_of_grants();

-- Mail to an account that is gone, and the address on it, go too. A message that is being sent this
-- moment is skipped, so nobody waits: maintenance removes its row a day after the attempt.
CREATE OR REPLACE FUNCTION delete_mail_of_deleted_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    DELETE FROM email_outbox WHERE id IN (
        SELECT id FROM email_outbox WHERE user_id = OLD.id FOR UPDATE SKIP LOCKED);
    RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION delete_mail_of_deleted_user() FROM PUBLIC;
DROP TRIGGER IF EXISTS delete_mail_of_deleted_user ON users;
CREATE TRIGGER delete_mail_of_deleted_user AFTER DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION delete_mail_of_deleted_user();

CREATE OR REPLACE FUNCTION touch_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = public, pg_temp;

DROP TRIGGER IF EXISTS update_applications_updated_at ON applications;
CREATE TRIGGER update_applications_updated_at
    BEFORE UPDATE ON applications
    FOR EACH ROW
    EXECUTE FUNCTION touch_updated_at();

DROP TRIGGER IF EXISTS update_application_users_updated_at ON application_users;
CREATE TRIGGER update_application_users_updated_at
    BEFORE UPDATE ON application_users
    FOR EACH ROW
    EXECUTE FUNCTION touch_updated_at();

DROP TRIGGER IF EXISTS update_oauth_clients_updated_at ON oauth_clients;
CREATE TRIGGER update_oauth_clients_updated_at BEFORE UPDATE ON oauth_clients
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();
DROP TRIGGER IF EXISTS update_oauth_scopes_updated_at ON oauth_scopes;
CREATE TRIGGER update_oauth_scopes_updated_at BEFORE UPDATE ON oauth_scopes
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(session_hash) = 32),
    auth_time TIMESTAMPTZ NOT NULL DEFAULT NOW()
        CHECK (auth_time >= created_at),
    -- When this person last proved a password or passkey of this account; sensitive changes need a
    -- recent one. auth_time says when they signed in, whoever confirmed it. NULL is never recent.
    -- proved_at below is what applications are told.
    local_auth_at TIMESTAMPTZ DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
        CHECK (expires_at > created_at),
    last_seen_at TIMESTAMPTZ
        CHECK (last_seen_at IS NULL OR last_seen_at >= created_at),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Whether the provider that the account came from confirmed this sign-in. Another provider that its
-- owner connected later doesn't count. Limited sessions carry it to the full one.
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS from_origin BOOLEAN NOT NULL DEFAULT FALSE;
-- The first password, passkey, code, security key or recovery code that was accepted in the sign-in
-- that made this session, and that the account had before. NULL: there was none, as after a provider
-- alone, or nobody knows. It has no default, so that a version that doesn't know it claims nothing.
-- Confirming a password later doesn't move it, and it is never later than the sign-in.
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS proved_at TIMESTAMPTZ
    CONSTRAINT user_sessions_proved_at_check CHECK (proved_at <= auth_time);

-- A session of somebody from a company ends when the company has to confirm them again, whoever
-- issues it. One that would have ended already is refused.
CREATE OR REPLACE FUNCTION limit_company_session() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    NEW.expires_at := LEAST(NEW.expires_at, company_deadline(NEW.user_id));
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS limit_company_session ON user_sessions;
CREATE TRIGGER limit_company_session BEFORE INSERT OR UPDATE OF expires_at ON user_sessions
    FOR EACH ROW EXECUTE FUNCTION limit_company_session();

-- 0.7.0 had an index on user_id alone, which this one contains.
DROP INDEX IF EXISTS user_sessions_user_id_idx;
CREATE INDEX IF NOT EXISTS user_sessions_user_created_idx
    ON user_sessions (user_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS user_sessions_expires_at_idx ON user_sessions (expires_at);

-- Operator step-up for the infrastructure status route: at most one grant per full
-- session, visible to every replica. The owner is the session's user, so a grant cannot
-- name another account, and it is deleted with its session on logout, session
-- replacement, password rotation, containment and expiry cleanup. The designation
-- revision is the one current at issuance; a later disable or suspension rotates the
-- live revision and leaves the grant unusable.
CREATE TABLE IF NOT EXISTS platform_operator_elevations (
    session_id UUID PRIMARY KEY REFERENCES user_sessions(id) ON DELETE CASCADE,
    operator_revision UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
        CHECK (expires_at > created_at),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- WebAuthn protocol state is transient, sealed, and consumed before proof checking.
CREATE TABLE IF NOT EXISTS webauthn_exchanges (
    id_hash BYTEA PRIMARY KEY CHECK (octet_length(id_hash)=32),
    purpose TEXT NOT NULL CHECK (purpose IN ('passkey_registration','passkey_login','passkey_operator','passkey_reauth','security_key_registration','security_key_authentication')),
    origin TEXT NOT NULL CHECK (length(origin) BETWEEN 1 AND 2048),
    rp_id TEXT NOT NULL CHECK (length(rp_id) BETWEEN 1 AND 253),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    session_hash BYTEA CHECK (session_hash IS NULL OR octet_length(session_hash)=32),
    sealed_state BYTEA NOT NULL CHECK (octet_length(sealed_state) BETWEEN 40 AND 65576),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at>created_at AND expires_at<=created_at+INTERVAL '1 hour'),
    subject_tag BYTEA CHECK (octet_length(subject_tag)=32),
    CHECK ((purpose='passkey_login' AND user_id IS NULL AND session_hash IS NULL)
        OR (purpose<>'passkey_login' AND user_id IS NOT NULL AND session_hash IS NOT NULL))
);
ALTER TABLE webauthn_exchanges DROP CONSTRAINT IF EXISTS webauthn_exchanges_purpose_check;
ALTER TABLE webauthn_exchanges ADD CONSTRAINT webauthn_exchanges_purpose_check
    CHECK (purpose IN ('passkey_registration','passkey_login','passkey_operator','passkey_reauth','security_key_registration','security_key_authentication'));
CREATE INDEX IF NOT EXISTS webauthn_exchanges_expiry_idx ON webauthn_exchanges (expires_at);
CREATE INDEX IF NOT EXISTS webauthn_exchanges_user_idx ON webauthn_exchanges (user_id);
-- 0.7.0 had an index on purpose alone, which webauthn_exchanges_subject_idx contains.
DROP INDEX IF EXISTS webauthn_exchanges_capacity_idx;

-- Admission tokens that were used for a mail, until they expire. Each pays for one: the primary key
-- lets only one request have it. Solved puzzles of the human check are kept here in the same way.
-- It holds no token, address or account.
CREATE TABLE IF NOT EXISTS spent_admissions (
    id UUID PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS spent_admissions_expiry_idx ON spent_admissions (expires_at);

-- Temporary OPAQUE transcripts are AEAD sealed under an OpenBao-derived key. External
-- login UUIDs are hashed, and DELETE ... RETURNING consumes one attempt across replicas.
CREATE TABLE IF NOT EXISTS opaque_exchanges (
    id_hash BYTEA PRIMARY KEY CHECK (octet_length(id_hash) = 32),
    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'reauth')),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    credential_hash BYTEA,
    session_hash BYTEA REFERENCES user_sessions(session_hash) ON DELETE CASCADE
        CHECK (session_hash IS NULL OR octet_length(session_hash) = 32),
    sealed_state BYTEA NOT NULL CHECK (octet_length(sealed_state) BETWEEN 41 AND 4096),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (
        expires_at > created_at AND expires_at <= created_at + INTERVAL '1 hour'
    ),
    subject_tag BYTEA CHECK (octet_length(subject_tag)=32),
    -- The sign-in attempt this exchange must clear once the password is proven.
    activity_id UUID,
    CHECK ((user_id IS NULL AND credential_hash IS NULL) OR
        (user_id IS NOT NULL AND credential_hash IS NOT NULL AND octet_length(credential_hash) = 32)),
    CHECK ((purpose = 'login' AND session_hash IS NULL) OR
        (purpose = 'reauth' AND user_id IS NOT NULL AND session_hash IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS opaque_exchanges_expires_idx ON opaque_exchanges (expires_at);
CREATE INDEX IF NOT EXISTS opaque_exchanges_subject_idx ON opaque_exchanges (purpose,subject_tag);
CREATE INDEX IF NOT EXISTS webauthn_exchanges_subject_idx ON webauthn_exchanges (purpose,subject_tag);
CREATE INDEX IF NOT EXISTS opaque_exchanges_user_idx ON opaque_exchanges (user_id);
CREATE INDEX IF NOT EXISTS opaque_exchanges_session_idx ON opaque_exchanges (session_hash)
    WHERE session_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) >= 32),
    expires_at TIMESTAMPTZ NOT NULL
        CHECK (expires_at > created_at),
    consumed_at TIMESTAMPTZ
        CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS email_verification_tokens_token_hash_key
    ON email_verification_tokens (token_hash);
CREATE INDEX IF NOT EXISTS email_verification_tokens_user_id_idx
    ON email_verification_tokens (user_id);
CREATE INDEX IF NOT EXISTS email_verification_tokens_expires_at_idx
    ON email_verification_tokens (expires_at);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
    user_revision UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at>created_at),
    consumed_at TIMESTAMPTZ CHECK (consumed_at>=created_at)
);
CREATE INDEX IF NOT EXISTS password_reset_tokens_user_idx ON password_reset_tokens(user_id,created_at DESC);
CREATE INDEX IF NOT EXISTS password_reset_tokens_expiry_idx ON password_reset_tokens(expires_at);

CREATE TABLE IF NOT EXISTS email_outbox (
    id UUID PRIMARY KEY,
    to_email CITEXT NOT NULL
        CHECK (to_email::text = LOWER(TRIM(to_email::text)))
        CHECK (to_email <> '')
        CHECK (char_length(to_email) <= 255),
    purpose TEXT NOT NULL,
    user_id UUID NOT NULL,
    user_revision UUID NOT NULL,
    verification_id UUID,
    reset_id UUID,
    deliver_by TIMESTAMPTZ NOT NULL,
    message_id TEXT NOT NULL UNIQUE CHECK (octet_length(message_id) BETWEEN 5 AND 320),
    sealed_payload BYTEA CHECK (octet_length(sealed_payload) BETWEEN 42 AND 8192),
    key_id TEXT CHECK (key_id ~ '^[a-zA-Z0-9_-]{1,64}$'),
    status email_outbox_status NOT NULL DEFAULT 'pending',
    attempts BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    outcome TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    terminal_at TIMESTAMPTZ CHECK (terminal_at >= created_at),
    claim_id UUID,
    claim_expires_at TIMESTAMPTZ,
    CHECK ((claim_id IS NULL) = (claim_expires_at IS NULL)),
    CHECK (claim_id IS NULL OR status='pending')
);
-- Replaced each time, so that an existing database learns new kinds of mail too. A security notice
-- tells the owner of an account what changed; it carries no token. The worker looks for the second
-- name before it starts.
ALTER TABLE email_outbox DROP CONSTRAINT IF EXISTS email_outbox_purpose_check,
    DROP CONSTRAINT IF EXISTS email_outbox_disposition_check;
ALTER TABLE email_outbox
    ADD CONSTRAINT email_outbox_purpose_check
    CHECK (purpose IN ('verify_email','password_reset','security_notice')),
    ADD CONSTRAINT email_outbox_disposition_check
    CHECK (
        (status='pending' AND ((purpose='verify_email' AND verification_id IS NOT NULL AND reset_id IS NULL)
                               OR (purpose='password_reset' AND reset_id IS NOT NULL AND verification_id IS NULL)
                               OR (purpose='security_notice' AND reset_id IS NULL AND verification_id IS NULL))
         AND sealed_payload IS NOT NULL
         AND key_id IS NOT NULL AND outcome IS NULL AND terminal_at IS NULL)
        OR (status<>'pending' AND verification_id IS NULL AND reset_id IS NULL AND sealed_payload IS NULL
            AND key_id IS NULL AND terminal_at IS NOT NULL AND outcome IS NOT NULL
            AND ((status='sent' AND outcome='smtp_accepted')
                 OR (status='failed' AND outcome IN ('smtp_rejected','expired','cancelled'))))
    );

-- Pending rows become eligible only after both retry backoff and any live lease. Each purpose has
-- its own sender, which must not walk over the other one's backlog.
CREATE INDEX IF NOT EXISTS email_outbox_claim_idx
    ON email_outbox (purpose,greatest(next_attempt_at,claim_expires_at),id) WHERE status='pending';
CREATE INDEX IF NOT EXISTS email_outbox_expiry_idx ON email_outbox (deliver_by,id) WHERE status='pending';
CREATE INDEX IF NOT EXISTS email_outbox_terminal_idx ON email_outbox (terminal_at,id) WHERE terminal_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS email_outbox_history_idx ON email_outbox (user_id,terminal_at DESC) WHERE terminal_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS email_outbox_user_idx ON email_outbox (user_id) WHERE status='pending';

-- A cap of one would leave no place beside the reserve for password resets.
CREATE TABLE IF NOT EXISTS email_outbox_policy (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    pending_cap INTEGER NOT NULL CHECK (pending_cap >= 2),
    retained_cap INTEGER NOT NULL CHECK (retained_cap BETWEEN pending_cap AND 20000)
);

-- The job can be inserted after slot reservation but must exist at commit.
CREATE TABLE IF NOT EXISTS email_outbox_slot (
    kind TEXT NOT NULL CHECK (kind IN ('pending','retained')),
    slot_no INTEGER NOT NULL CHECK (slot_no BETWEEN 1 AND 20000),
    holder UUID REFERENCES email_outbox(id) ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED,
    PRIMARY KEY(kind,slot_no),
    UNIQUE(kind,holder)
);
CREATE INDEX IF NOT EXISTS email_outbox_free_idx ON email_outbox_slot(kind,slot_no) WHERE holder IS NULL;
INSERT INTO email_outbox_slot(kind,slot_no)
SELECT kind,slot_no FROM (VALUES ('retained'),('pending')) AS kinds(kind)
CROSS JOIN generate_series(1,20000) AS slots(slot_no) ON CONFLICT DO NOTHING;

-- Lock, but don't assign, both slots before resolving the account. No-op
-- transactions can commit without inserting a job or leaking a reservation.
-- Anyone can cause signup mail, so it may fill four fifths of each cap at most. Only password
-- resets and security notices use the rest, and they start there; they go to verified accounts only.
CREATE OR REPLACE FUNCTION reserve_email_slots(for_reset boolean DEFAULT false)
RETURNS TABLE(retained integer,pending integer)
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE policy email_outbox_policy%ROWTYPE;
BEGIN
    SELECT * INTO STRICT policy FROM email_outbox_policy WHERE singleton;
    IF for_reset THEN
        SELECT slot_no INTO retained FROM email_outbox_slot
            WHERE kind='retained' AND holder IS NULL AND slot_no<=policy.retained_cap
            ORDER BY slot_no DESC LIMIT 1 FOR UPDATE SKIP LOCKED;
        IF retained IS NOT NULL THEN
            SELECT slot_no INTO pending FROM email_outbox_slot
                WHERE kind='pending' AND holder IS NULL AND slot_no<=policy.pending_cap
                ORDER BY slot_no DESC LIMIT 1 FOR UPDATE SKIP LOCKED;
        END IF;
    ELSE
        SELECT slot_no INTO retained FROM email_outbox_slot
            WHERE kind='retained' AND holder IS NULL AND slot_no<=policy.retained_cap-GREATEST(1,policy.retained_cap/5)
            ORDER BY slot_no LIMIT 1 FOR UPDATE SKIP LOCKED;
        IF retained IS NOT NULL THEN
            SELECT slot_no INTO pending FROM email_outbox_slot
                WHERE kind='pending' AND holder IS NULL AND slot_no<=policy.pending_cap-GREATEST(1,policy.pending_cap/5)
                ORDER BY slot_no LIMIT 1 FOR UPDATE SKIP LOCKED;
        END IF;
    END IF;
    IF pending IS NULL THEN RAISE EXCEPTION 'Email admission unavailable'; END IF;
    RETURN NEXT;
END $$;

-- Identity/token rows can legitimately disappear. The outbox does not cascade
-- away with them: a missing match is revoked authority, never permission to send.
-- Append-only history of the switch for registration with an email address. The newest event is
-- the current state, so state and audit are one write; no event means on.
CREATE TABLE IF NOT EXISTS email_registration_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID NOT NULL,
    enabled BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE OR REPLACE FUNCTION email_registration_enabled()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SET search_path = public, pg_temp
AS $$
    SELECT COALESCE((SELECT enabled FROM email_registration_events ORDER BY id DESC LIMIT 1), TRUE);
$$;

-- A confirmation that waits while registration with an email address is turned off is cancelled.
CREATE OR REPLACE VIEW email_live_capability AS
SELECT e.id FROM email_outbox e
JOIN users u ON u.id=e.user_id AND u.email=e.to_email AND u.authorization_revision=e.user_revision
JOIN email_verification_tokens t ON t.id=e.verification_id AND t.user_id=u.id
WHERE e.purpose='verify_email' AND e.status='pending' AND u.status='pending_verification'
AND t.consumed_at IS NULL AND LEAST(t.expires_at,e.deliver_by)>clock_timestamp()
AND email_registration_enabled()
UNION ALL
SELECT e.id FROM email_outbox e
JOIN users u ON u.id=e.user_id AND u.email=e.to_email AND u.authorization_revision=e.user_revision
JOIN password_reset_tokens t ON t.id=e.reset_id AND t.user_id=u.id AND t.user_revision=e.user_revision
WHERE e.purpose='password_reset' AND e.status='pending' AND u.status='active' AND u.email_verified_at IS NOT NULL
AND t.consumed_at IS NULL AND t.expires_at=e.deliver_by AND t.expires_at>clock_timestamp()
UNION ALL
-- Whoever took over a session could end all sessions or suspend the account's access right after a
-- change, so a notice depends on neither. Only the address must still be the one of the account.
SELECT e.id FROM email_outbox e
JOIN users u ON u.id=e.user_id AND u.email=e.to_email
WHERE e.purpose='security_notice' AND e.status='pending' AND u.email_verified_at IS NOT NULL
AND e.deliver_by>clock_timestamp();

CREATE OR REPLACE FUNCTION retire_email_job()
RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    NEW.claim_id=NULL;
    NEW.claim_expires_at=NULL;
    NEW.sealed_payload=NULL;
    NEW.key_id=NULL;
    NEW.verification_id=NULL;
    NEW.reset_id=NULL;
    NEW.terminal_at=clock_timestamp();
    UPDATE email_outbox_slot SET holder=NULL WHERE kind='pending' AND holder=NEW.id;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER email_terminal BEFORE UPDATE OF status ON email_outbox
FOR EACH ROW WHEN (OLD.status='pending' AND NEW.status<>'pending')
EXECUTE FUNCTION retire_email_job();

-- A finished message keeps its retained slot until it is purged. Without a limit per
-- account, asking for mail to one address again and again would fill the queue for everyone.
-- Runs when a message finishes, so it also works while no slot is free. Rows that maintenance
-- or another worker holds are skipped, so it never waits; maintain_email_outbox() removes what
-- messages finishing at the same moment left behind.
CREATE OR REPLACE FUNCTION trim_email_history()
RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    DELETE FROM email_outbox WHERE id IN (
        SELECT id FROM email_outbox WHERE user_id=NEW.user_id AND terminal_at IS NOT NULL
        ORDER BY terminal_at DESC,id OFFSET 4 FOR UPDATE SKIP LOCKED);
    RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER email_history AFTER UPDATE OF status ON email_outbox
FOR EACH ROW WHEN (OLD.status='pending' AND NEW.status<>'pending')
EXECUTE FUNCTION trim_email_history();

-- Dropped first, because what it returns cannot be changed in place.
DROP FUNCTION IF EXISTS maintain_email_outbox();
CREATE FUNCTION maintain_email_outbox()
RETURNS TABLE(verification bigint,password_reset bigint,security_notice bigint)
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    WITH expired AS (
        SELECT id FROM email_outbox WHERE status='pending' AND deliver_by<=clock_timestamp()
        ORDER BY deliver_by,id LIMIT 100 FOR UPDATE SKIP LOCKED
    ), transitioned AS (
        UPDATE email_outbox e SET status='failed',outcome='expired'
        FROM expired WHERE expired.id=e.id
        RETURNING e.purpose
    )
    SELECT count(*) FILTER (WHERE purpose='verify_email'),
           count(*) FILTER (WHERE purpose='password_reset'),
           count(*) FILTER (WHERE purpose='security_notice')
    INTO verification,password_reset,security_notice FROM transitioned;
    WITH purge AS (
        -- Anyone can cause verification mail, so it gives its place back after a day. At the
        -- default limits one address then cannot use up the places signups may take.
        SELECT id FROM email_outbox WHERE terminal_at<clock_timestamp()-INTERVAL '1 day'
        AND (purpose='verify_email' OR terminal_at<clock_timestamp()-INTERVAL '7 days'
            OR NOT EXISTS (SELECT FROM users WHERE users.id=email_outbox.user_id))
        ORDER BY terminal_at,id LIMIT 100 FOR UPDATE SKIP LOCKED
    )
    DELETE FROM email_outbox e USING purge WHERE purge.id=e.id;
    DELETE FROM email_outbox WHERE id IN (
        SELECT id FROM email_outbox WHERE id IN (
            SELECT id FROM (
                SELECT id,row_number() OVER (PARTITION BY user_id ORDER BY terminal_at DESC,id) AS place
                FROM email_outbox WHERE terminal_at IS NOT NULL
            ) history WHERE place>4)
        LIMIT 100 FOR UPDATE SKIP LOCKED);
    RETURN NEXT;
END $$;

-- Authentication rate limits are shared by every Permesi replica. Subjects are
-- HMAC-SHA256 tags of normalized IP/account/request identifiers, never raw identifiers.
CREATE TABLE IF NOT EXISTS auth_rate_limits (
    dimension TEXT NOT NULL CHECK (dimension IN ('ip', 'account')),
    subject_hash BYTEA NOT NULL CHECK (octet_length(subject_hash) = 32),
    action TEXT NOT NULL,
    attempts BIGINT NOT NULL CHECK (attempts > 0),
    expires_at TIMESTAMPTZ NOT NULL,
    -- How often a network went over its limit in a row, and when its last block ends. Each further
    -- block is longer; a day after the last one ended the count starts again.
    strikes SMALLINT NOT NULL DEFAULT 0,
    blocked_until TIMESTAMPTZ,
    PRIMARY KEY (dimension, subject_hash, action)
);
-- Every action of the service's RateLimitAction. One that is missing here is refused with 503. The
-- constraint is replaced each time, so that an existing database learns new actions too.
ALTER TABLE auth_rate_limits DROP CONSTRAINT IF EXISTS auth_rate_limits_action_check;
ALTER TABLE auth_rate_limits ADD CONSTRAINT auth_rate_limits_action_check CHECK (action IN (
    'password_reset_request','password_reset_start','password_reset_finish',
    'signup','login','reauthenticate','passkey_login','provider_login','webauthn_enrollment','mfa_verification',
    'verify_email','resend_verification','mfa_recovery','authorize','token_exchange','token_revocation',
    'introspection','introspection_proof','userinfo','jwks_refresh','client_credentials_management',
    'client_credentials_revocation','avatar_upload','provider_check','machine_token','machine_token_client'
));

CREATE INDEX IF NOT EXISTS auth_rate_limits_expires_at_idx ON auth_rate_limits (expires_at);

-- Networks that went over a limit, readable so that an operator can help the people behind them.
-- An IPv4 address, or the IPv6 /64 or /48 that was counted. Cleanup removes a row 30 days after
-- its last block, and the oldest ones beyond 100,000.
CREATE TABLE IF NOT EXISTS network_blocks (
    network INET NOT NULL CHECK (network = network(network)),
    action TEXT NOT NULL CHECK (action IN ('signup','login','passkey_login','provider_login','resend_verification','password_reset_request')),
    country TEXT CHECK (country ~ '^[A-Z0-9]{2}$'),
    asn BIGINT CHECK (asn BETWEEN 1 AND 4294967295),
    times SMALLINT NOT NULL CHECK (times > 0),
    blocked_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    blocked_until TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (network, action)
);
CREATE INDEX IF NOT EXISTS network_blocks_blocked_at_idx ON network_blocks (blocked_at);

-- What people behind a blocked network asked for. One per network until cleanup removes it after
-- 30 days, closed or not, so asking again and again changes nothing.
CREATE TABLE IF NOT EXISTS network_limit_requests (
    network INET PRIMARY KEY CHECK (network = network(network)),
    country TEXT CHECK (country ~ '^[A-Z0-9]{2}$'),
    asn BIGINT CHECK (asn BETWEEN 1 AND 4294967295),
    note TEXT CHECK (char_length(note) BETWEEN 1 AND 200),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    closed_at TIMESTAMPTZ
);

-- Limits an operator raised, for a network or for a whole provider by its AS number. Always a
-- multiple of the normal limit and always with an end: raised never means unlimited.
CREATE TABLE IF NOT EXISTS network_limits (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    network INET UNIQUE CHECK (network = network(network)
        AND masklen(network) >= CASE family(network) WHEN 4 THEN 16 ELSE 32 END),
    asn BIGINT UNIQUE CHECK (asn BETWEEN 1 AND 4294967295),
    factor SMALLINT NOT NULL CHECK (factor BETWEEN 2 AND 10),
    reason TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 200),
    -- Empty once that operator deleted their account; the limit stays until its end.
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at <= created_at + INTERVAL '366 days'),
    CHECK (num_nonnulls(network, asn) = 1)
);

-- Every sign-up and sign-in looks here for the caller's network.
CREATE INDEX IF NOT EXISTS network_limits_network_idx ON network_limits USING gist (network inet_ops);

-- Networks and providers an operator banned: every replica refuses all their requests. Always
-- with an end. If a ban ever locks the operators out, delete its row here.
CREATE TABLE IF NOT EXISTS network_bans (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    network INET UNIQUE CHECK (network = network(network)
        AND masklen(network) >= CASE family(network) WHEN 4 THEN 16 ELSE 32 END),
    asn BIGINT UNIQUE CHECK (asn BETWEEN 1 AND 4294967295),
    reason TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 200),
    -- Empty once that operator deleted their account; the ban stays until its end.
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at <= created_at + INTERVAL '366 days'),
    CHECK (num_nonnulls(network, asn) = 1)
);

-- Append-only history of what operators did here. Cleanup clears the network 30 days after the
-- event, or after the raised limit or ban ended; the rest stays.
CREATE TABLE IF NOT EXISTS network_limit_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID NOT NULL,
    change TEXT NOT NULL CHECK (change IN ('raise','remove','unblock','dismiss','ban','lift_ban')),
    network INET,
    asn BIGINT,
    action TEXT,
    factor SMALLINT,
    reason TEXT,
    ends_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS admin_attempts (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_address INET,
    country_code CHAR(2),
    is_failure BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_attempts_user_time ON admin_attempts (user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_admin_attempts_ip_time ON admin_attempts (ip_address, created_at);

CREATE OR REPLACE FUNCTION cleanup_expired_tokens()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
-- Runtime sessions may create temporary objects; never resolve them before trusted tables.
SET search_path = public, pg_temp
AS $$
DECLARE abandoned UUID;
BEGIN
    PERFORM end_lost_entry();
    DELETE FROM spent_admissions WHERE expires_at <= NOW();
    DELETE FROM email_verification_tokens WHERE expires_at < NOW() - INTERVAL '7 days';
    DELETE FROM password_reset_tokens WHERE expires_at < NOW() - INTERVAL '7 days';
    PERFORM maintain_email_outbox();
    DELETE FROM admin_attempts WHERE created_at < NOW() - INTERVAL '24 hours';
    DELETE FROM auth_rate_limits WHERE expires_at < NOW()
        AND (blocked_until IS NULL OR blocked_until < NOW() - INTERVAL '1 day');
    -- Readable addresses are kept for 30 days, except a raised limit, which has its own end.
    DELETE FROM network_blocks WHERE GREATEST(blocked_at, blocked_until) < NOW() - INTERVAL '30 days'
        -- A block that is still running stays, so that it can be lifted.
        OR (blocked_until < NOW() AND blocked_at < (SELECT blocked_at FROM network_blocks
            ORDER BY blocked_at DESC OFFSET 100000 LIMIT 1));
    -- An operator's change may hold these rows; the next run gets them without waiting now.
    DELETE FROM network_limit_requests WHERE network IN (
        SELECT network FROM network_limit_requests
        WHERE created_at < NOW() - INTERVAL '30 days' FOR UPDATE SKIP LOCKED);
    DELETE FROM network_limits WHERE id IN (
        SELECT id FROM network_limits WHERE expires_at < NOW() FOR UPDATE SKIP LOCKED);
    DELETE FROM network_bans WHERE id IN (
        SELECT id FROM network_bans WHERE expires_at < NOW() FOR UPDATE SKIP LOCKED);
    -- A raised limit or ban may have been ended or replaced before the end it was given.
    UPDATE network_limit_events e SET network = NULL
        WHERE network IS NOT NULL AND created_at < NOW() - INTERVAL '30 days'
        AND (COALESCE(ends_at < NOW() - INTERVAL '30 days', TRUE) OR EXISTS (
            SELECT FROM network_limit_events later
            WHERE later.network = e.network AND later.id > e.id
                AND later.change = ANY (CASE WHEN e.change IN ('ban','lift_ban')
                    THEN ARRAY['ban','lift_ban'] ELSE ARRAY['raise','remove'] END)
                AND later.created_at < NOW() - INTERVAL '30 days'));
    DELETE FROM oauth_refresh_families WHERE expires_at < NOW() - INTERVAL '7 days';
    DELETE FROM oauth_token_issuances WHERE access_expires_at < NOW() - INTERVAL '7 days'
        AND (id_expires_at IS NULL OR id_expires_at < NOW() - INTERVAL '7 days');
    DELETE FROM oauth_authorization_codes WHERE expires_at < NOW() - INTERVAL '7 days';
    -- A completed request stays as long as its code; an abandoned one proves nothing.
    DELETE FROM oauth_authorization_requests WHERE expires_at < NOW() - INTERVAL '7 days'
        OR (completed_at IS NULL AND expires_at < NOW() - INTERVAL '1 day');
    DELETE FROM oauth_client_secrets WHERE LEAST(revoked_at,expires_at) < NOW() - INTERVAL '90 days';
    -- A machine gets a new token every few minutes, so its receipts go much sooner than those of people.
    DELETE FROM application_machine_tokens WHERE expires_at < NOW() - INTERVAL '1 day';
    DELETE FROM application_machine_use WHERE last_seen < NOW() - INTERVAL '30 days';
    DELETE FROM application_machine_secrets WHERE LEAST(revoked_at,expires_at) < NOW() - INTERVAL '90 days';
    DELETE FROM username_reservations WHERE reserved_until < NOW();
    DELETE FROM user_deletion_audit_log WHERE created_at < NOW() - INTERVAL '1 year';
    DELETE FROM user_profile_audit_log WHERE created_at < NOW() - INTERVAL '1 year';
    DELETE FROM public_key_audit_log WHERE created_at < NOW() - INTERVAL '1 year';
    DELETE FROM role_audit_log r WHERE created_at < NOW() - INTERVAL '1 year'
        AND NOT EXISTS (SELECT FROM users WHERE id=r.target_id);
    -- History that stays with an account goes a year after the event once the account is gone.
    -- The history of operators stays: who may approve the next one depends on it.
    DELETE FROM user_lifecycle_audit_log h WHERE created_at < NOW() - INTERVAL '1 year'
        AND NOT EXISTS (SELECT FROM users WHERE id=h.target_id);
    DELETE FROM username_withdrawal_events h WHERE created_at < NOW() - INTERVAL '1 year'
        AND NOT EXISTS (SELECT FROM users WHERE id=h.target_id);
    -- A blocked image stays blocked, whoever uploaded it first.
    DELETE FROM avatar_moderation_events h WHERE created_at < NOW() - INTERVAL '1 year'
        AND NOT block_image AND action <> 'unblock_image'
        AND NOT EXISTS (SELECT FROM users WHERE id=h.target_id);
    DELETE FROM application_audit_log WHERE created_at < NOW() - INTERVAL '1 year';
    DELETE FROM identity_provider_audit_log WHERE created_at < NOW() - INTERVAL '1 year';
    DELETE FROM entry_rule_audit_log WHERE created_at < NOW() - INTERVAL '1 year';
    -- Anyone can start a signup for any address, so accounts nobody confirmed must not stay
    -- for ever. They never had a session; the address can sign up again afterwards.
    FOR abandoned IN
        SELECT id FROM users
        WHERE status = 'pending_verification' AND email_verified_at IS NULL
            AND created_at < NOW() - INTERVAL '30 days'
            AND NOT EXISTS (SELECT 1 FROM email_verification_tokens t WHERE t.user_id = users.id)
            AND NOT EXISTS (SELECT 1 FROM platform_operators o WHERE o.user_id = users.id)
        ORDER BY created_at LIMIT 10000 FOR UPDATE SKIP LOCKED
    LOOP
        -- A new statement sees what changed while the row was being locked, such as a link that was sent.
        DELETE FROM users WHERE id = abandoned
            AND status = 'pending_verification' AND email_verified_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM email_verification_tokens t WHERE t.user_id = abandoned)
            AND NOT EXISTS (SELECT 1 FROM platform_operators o WHERE o.user_id = abandoned);
    END LOOP;
    -- Whoever changes an account locks it before its sessions, and this does not. So it skips what
    -- somebody holds, which the next run gets, and comes last, so that it holds these rows only for a
    -- moment. Sessions first: ending one also deletes its exchanges.
    DELETE FROM user_sessions WHERE id IN (
        SELECT id FROM user_sessions WHERE expires_at < NOW() - INTERVAL '7 days' FOR UPDATE SKIP LOCKED);
    DELETE FROM user_mfa_bootstrap_sessions WHERE id IN (
        SELECT id FROM user_mfa_bootstrap_sessions WHERE expires_at < NOW() FOR UPDATE SKIP LOCKED);
    DELETE FROM user_mfa_challenge_sessions WHERE id IN (
        SELECT id FROM user_mfa_challenge_sessions WHERE expires_at < NOW() FOR UPDATE SKIP LOCKED);
    DELETE FROM webauthn_exchanges WHERE id_hash IN (
        SELECT id_hash FROM webauthn_exchanges WHERE expires_at <= NOW() FOR UPDATE SKIP LOCKED);
    DELETE FROM opaque_exchanges WHERE id_hash IN (
        SELECT id_hash FROM opaque_exchanges WHERE expires_at <= NOW() FOR UPDATE SKIP LOCKED);
    DELETE FROM provider_exchanges WHERE state_hash IN (
        SELECT state_hash FROM provider_exchanges WHERE expires_at <= NOW() FOR UPDATE SKIP LOCKED);
END;
$$;

-- -----------------------------------------------------------------------------
-- MFA (Multi-Factor Authentication)
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS user_mfa_state (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('disabled', 'required_unenrolled', 'enabled')),
    totp_secret BYTEA,
    recovery_batch_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_mfa_recovery_codes (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    batch_id UUID NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS user_mfa_recovery_codes_user_batch_idx ON user_mfa_recovery_codes (user_id, batch_id);

CREATE TABLE IF NOT EXISTS user_mfa_bootstrap_sessions (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(session_hash) = 32),
    -- Whether the first factor was a password or passkey of this account. The full session that
    -- follows gets a local_auth_at only then.
    local_auth BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > created_at),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS user_mfa_bootstrap_sessions_expires_at_idx ON user_mfa_bootstrap_sessions (expires_at);
-- Session issuance and lifecycle changes delete a user's rows by user_id.
CREATE INDEX IF NOT EXISTS user_mfa_bootstrap_sessions_user_id_idx ON user_mfa_bootstrap_sessions (user_id);

CREATE TABLE IF NOT EXISTS user_mfa_challenge_sessions (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(session_hash) = 32),
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
    local_auth BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > created_at),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS user_mfa_challenge_sessions_expires_at_idx ON user_mfa_challenge_sessions (expires_at);
CREATE INDEX IF NOT EXISTS user_mfa_challenge_sessions_user_id_idx ON user_mfa_challenge_sessions (user_id);
ALTER TABLE user_mfa_bootstrap_sessions ADD COLUMN IF NOT EXISTS from_origin BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE user_mfa_challenge_sessions ADD COLUMN IF NOT EXISTS from_origin BOOLEAN NOT NULL DEFAULT FALSE;
-- proved_at as in user_sessions, which gets it from here. replaces_hash is the full session that this
-- browser had when the sign-in began: it ends when the new full one exists.
ALTER TABLE user_mfa_bootstrap_sessions
    ADD COLUMN IF NOT EXISTS proved_at TIMESTAMPTZ
        CONSTRAINT user_mfa_bootstrap_sessions_proved_at_check CHECK (proved_at <= created_at),
    ADD COLUMN IF NOT EXISTS replaces_hash BYTEA
        CONSTRAINT user_mfa_bootstrap_sessions_replaces_hash_check CHECK (octet_length(replaces_hash) = 32);
ALTER TABLE user_mfa_challenge_sessions
    ADD COLUMN IF NOT EXISTS proved_at TIMESTAMPTZ
        CONSTRAINT user_mfa_challenge_sessions_proved_at_check CHECK (proved_at <= created_at),
    ADD COLUMN IF NOT EXISTS replaces_hash BYTEA
        CONSTRAINT user_mfa_challenge_sessions_replaces_hash_check CHECK (octet_length(replaces_hash) = 32);
-- A sign-in that is not finished ends with the company's time as well.
DROP TRIGGER IF EXISTS limit_company_session ON user_mfa_bootstrap_sessions;
CREATE TRIGGER limit_company_session BEFORE INSERT OR UPDATE OF expires_at ON user_mfa_bootstrap_sessions
    FOR EACH ROW EXECUTE FUNCTION limit_company_session();
DROP TRIGGER IF EXISTS limit_company_session ON user_mfa_challenge_sessions;
CREATE TRIGGER limit_company_session BEFORE INSERT OR UPDATE OF expires_at ON user_mfa_challenge_sessions
    FOR EACH ROW EXECUTE FUNCTION limit_company_session();

-- -----------------------------------------------------------------------------
-- TOTP MFA
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS totp_deks (
    dek_id UUID PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('active', 'decrypt_only', 'retired')),
    wrapped_dek TEXT NOT NULL, -- OpenBao transit ciphertext
    kek_mount TEXT NOT NULL DEFAULT 'transit/permesi',
    kek_key TEXT NOT NULL DEFAULT 'totp',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rotated_at TIMESTAMPTZ
);

-- Ensure only one active DEK
CREATE UNIQUE INDEX IF NOT EXISTS totp_deks_active_idx ON totp_deks (status) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS totp_credentials (
    credential_id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT,
    digits SMALLINT NOT NULL DEFAULT 6,
    period SMALLINT NOT NULL DEFAULT 30,
    algo TEXT NOT NULL DEFAULT 'SHA1',
    dek_id UUID NOT NULL REFERENCES totp_deks(dek_id),
    seed_ciphertext BYTEA NOT NULL, -- nonce (12 bytes) + ciphertext
    confirmed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    -- Highest RFC 6238 time step already accepted; a code is valid only for a
    -- later step, so an observed code cannot be replayed within its window.
    last_step BIGINT CHECK (last_step >= 0),
    -- Wrong codes since the last right one, over all sign-ins, and until when no code is accepted.
    failures INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
    locked_until TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_totp_credentials_user ON totp_credentials (user_id);

-- One active confirmed credential per user
CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_credentials_active_confirmed
ON totp_credentials (user_id)
WHERE confirmed_at IS NOT NULL;

-- One active pending enrollment per user (prevents flooding)
CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_credentials_active_pending
ON totp_credentials (user_id)
WHERE confirmed_at IS NULL;

CREATE TABLE IF NOT EXISTS totp_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id UUID REFERENCES totp_credentials(credential_id) ON DELETE SET NULL,
    action TEXT NOT NULL, -- enroll, confirm, verify_success, verify_failure, lockout
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_totp_audit_user_time ON totp_audit_log (user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_totp_audit_credential ON totp_audit_log (credential_id) WHERE credential_id IS NOT NULL;

-- -----------------------------------------------------------------------------
-- Security Keys (WebAuthn)
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS security_keys (
    credential_id BYTEA PRIMARY KEY, -- WebAuthn Credential ID
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_security_keys_user ON security_keys (user_id);

CREATE TABLE IF NOT EXISTS security_key_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BYTEA REFERENCES security_keys(credential_id) ON DELETE SET NULL,
    action TEXT NOT NULL, -- register, verify_success, verify_failure, delete
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_key_audit_user_time ON security_key_audit_log (user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_security_key_audit_credential ON security_key_audit_log (credential_id) WHERE credential_id IS NOT NULL;

-- -----------------------------------------------------------------------------
-- Passkeys (WebAuthn)
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS passkeys (
    credential_id BYTEA PRIMARY KEY, -- WebAuthn Credential ID
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT,
    passkey_data BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    -- Since when it opens the admin pages. Adding a passkey takes only a password, so having one
    -- is not enough: it takes the link that names the first operator, or an OpenBao token.
    trusted_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys (user_id);

-- The passkey that opened the admin pages, if it was one. Removing it closes them.
ALTER TABLE platform_operator_elevations ADD COLUMN IF NOT EXISTS
    credential_id BYTEA REFERENCES passkeys(credential_id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS platform_operator_elevations_credential_idx
    ON platform_operator_elevations (credential_id) WHERE credential_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS passkey_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BYTEA REFERENCES passkeys(credential_id) ON DELETE SET NULL,
    action TEXT NOT NULL, -- register, verify_success, verify_failure, delete
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_passkey_audit_user_time ON passkey_audit_log (user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_passkey_audit_credential ON passkey_audit_log (credential_id) WHERE credential_id IS NOT NULL;

-- -----------------------------------------------------------------------------
-- Sign-in providers
-- -----------------------------------------------------------------------------

-- Operators enter the registration that the provider gave them. The secret is encrypted with a
-- key that stays in OpenBao. Every change makes a new revision, which ends pending round trips.
CREATE TABLE IF NOT EXISTS identity_provider_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    provider TEXT NOT NULL,
    client_id TEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    secret_replaced BOOLEAN NOT NULL,
    actor_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    address TEXT
);
-- 0.7.0 had a reference here, which emptied the ID when the operator deleted their account.
ALTER TABLE identity_provider_audit_log DROP CONSTRAINT IF EXISTS identity_provider_audit_log_actor_id_fkey,
    ADD COLUMN IF NOT EXISTS new_people TEXT,
    ADD COLUMN IF NOT EXISTS company_hours INTEGER,
    -- Of added servers only. The hosts are `token=login.example` and so on, and nothing else of the addresses.
    ADD COLUMN IF NOT EXISTS name TEXT,
    ADD COLUMN IF NOT EXISTS domains TEXT[],
    ADD COLUMN IF NOT EXISTS endpoint_hosts TEXT[],
    ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT 'change',
    DROP CONSTRAINT IF EXISTS identity_provider_audit_log_action_check;
ALTER TABLE identity_provider_audit_log
    ADD CONSTRAINT identity_provider_audit_log_action_check CHECK (action IN ('add','change','remove'));

-- The account of a person at a provider. Only the provider's permanent identifier counts, never
-- an email address: an address can belong to somebody else later.
CREATE TABLE IF NOT EXISTS user_identities (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL REFERENCES identity_providers(provider) ON DELETE RESTRICT,
    subject TEXT NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_used_at TIMESTAMPTZ,
    UNIQUE (provider, subject),
    UNIQUE (user_id, provider)
);

-- One pending round trip to a provider, consumed when the browser returns. It holds only hashes:
-- the browser's cookie is the source of the PKCE verifier and of the nonce. A pending connection
-- ends with the session that started it.
CREATE TABLE IF NOT EXISTS provider_exchanges (
    state_hash BYTEA PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_hash BYTEA NOT NULL CHECK (octet_length(browser_hash) = 32),
    provider TEXT NOT NULL REFERENCES identity_providers(provider) ON DELETE CASCADE,
    revision UUID NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('login', 'connect')),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    session_hash BYTEA REFERENCES user_sessions(session_hash) ON DELETE CASCADE,
    subject_tag BYTEA NOT NULL CHECK (octet_length(subject_tag) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL
        CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '1 hour'),
    CHECK ((purpose = 'connect') = (user_id IS NOT NULL)),
    CHECK ((purpose = 'connect') = (session_hash IS NOT NULL))
);
-- Whether the browser passed the human check right before it left, which a new account may need.
ALTER TABLE provider_exchanges ADD COLUMN IF NOT EXISTS human BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS provider_exchanges_expires_idx ON provider_exchanges (expires_at);
CREATE INDEX IF NOT EXISTS provider_exchanges_subject_idx ON provider_exchanges (subject_tag);
CREATE INDEX IF NOT EXISTS provider_exchanges_user_idx ON provider_exchanges (user_id);
CREATE INDEX IF NOT EXISTS provider_exchanges_session_idx ON provider_exchanges (session_hash);

-- Optional public identity profiles and universal avatar storage metadata.
-- Privacy is the default: profile_public and avatar_public are independent opt-ins
-- and public_id is strictly separate from users.id (and OIDC sub).
CREATE TABLE IF NOT EXISTS user_public_profiles (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    public_id UUID NOT NULL UNIQUE DEFAULT uuidv4(),
    username TEXT UNIQUE
        CHECK (
            username IS NULL OR (
                username = LOWER(username)
                AND username ~ '^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$'
                AND position('--' in username) = 0
            )
        ),
    profile_public BOOLEAN NOT NULL DEFAULT FALSE,
    avatar_public BOOLEAN NOT NULL DEFAULT FALSE,
    headline TEXT CHECK (headline IS NULL OR char_length(headline) <= 120),
    bio TEXT CHECK (bio IS NULL OR char_length(bio) <= 500),
    location TEXT CHECK (location IS NULL OR char_length(location) <= 100),
    website_url TEXT CHECK (
        website_url IS NULL OR (
            char_length(website_url) <= 255
            AND website_url ~* '^https?://'
        )
    ),
    links JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(links) = 'array' AND jsonb_array_length(links) <= 8),
    show_display_name BOOLEAN NOT NULL DEFAULT TRUE,
    show_avatar BOOLEAN NOT NULL DEFAULT TRUE,
    show_headline BOOLEAN NOT NULL DEFAULT FALSE,
    show_bio BOOLEAN NOT NULL DEFAULT FALSE,
    show_location BOOLEAN NOT NULL DEFAULT FALSE,
    show_website BOOLEAN NOT NULL DEFAULT FALSE,
    show_links BOOLEAN NOT NULL DEFAULT FALSE,
    -- Publishing keys is a choice of its own, apart from the profile page and per kind: a PGP key
    -- usually names an e-mail address.
    ssh_keys_public BOOLEAN NOT NULL DEFAULT FALSE,
    gpg_keys_public BOOLEAN NOT NULL DEFAULT FALSE,
    username_changed_at TIMESTAMPTZ,
    profile_version BIGINT NOT NULL DEFAULT 1 CHECK (profile_version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (public_id <> user_id)
);

DROP TRIGGER IF EXISTS update_user_public_profiles_updated_at ON user_public_profiles;
CREATE TRIGGER update_user_public_profiles_updated_at
    BEFORE UPDATE ON user_public_profiles
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- Public keys people show on their profile. They sign nobody in to Permesi. `body` is written
-- by the server from the decoded key; `identities` are the names inside a PGP key.
CREATE TABLE IF NOT EXISTS user_public_keys (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('ssh','gpg')),
    algorithm TEXT NOT NULL CHECK (char_length(algorithm) BETWEEN 1 AND 64),
    fingerprint TEXT NOT NULL CHECK (char_length(fingerprint) BETWEEN 1 AND 128),
    body TEXT NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 65536),
    identities TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(identities) <= 20),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (user_id, kind, fingerprint)
);

-- What an account did with its published keys. Servers may import them, so an added key matters
-- like an added passkey.
CREATE TABLE IF NOT EXISTS public_key_audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('add','remove','publish','hide')),
    kind TEXT NOT NULL CHECK (kind IN ('ssh','gpg')),
    fingerprint TEXT,
    ip_address INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS public_key_audit_user_idx ON public_key_audit_log(user_id,created_at);
CREATE INDEX IF NOT EXISTS public_key_audit_created_idx ON public_key_audit_log(created_at);

-- Bump public profile revision whenever users.display_name changes so public ETags invalidate cleanly.
CREATE OR REPLACE FUNCTION bump_public_profile_on_display_name()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.display_name IS DISTINCT FROM OLD.display_name THEN
        UPDATE user_public_profiles
        SET profile_version = profile_version + 1
        WHERE user_id = NEW.id;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_bump_public_profile_on_display_name ON users;
CREATE TRIGGER trg_bump_public_profile_on_display_name
    AFTER UPDATE OF display_name ON users
    FOR EACH ROW EXECUTE FUNCTION bump_public_profile_on_display_name();

-- Quarantine table preventing immediate username reuse and impersonation after handle changes or deletion.
CREATE TABLE IF NOT EXISTS username_reservations (
    username TEXT PRIMARY KEY
        CHECK (
            username = LOWER(username)
            AND username ~ '^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$'
            AND position('--' in username) = 0
        ),
    previous_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    reserved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reserved_until TIMESTAMPTZ NOT NULL CHECK (reserved_until > reserved_at)
);

CREATE INDEX IF NOT EXISTS idx_username_reservations_until
    ON username_reservations (reserved_until);
-- Counting one account's held names, and clearing the reference when it is deleted.
CREATE INDEX IF NOT EXISTS username_reservations_previous_user_idx
    ON username_reservations (previous_user_id, reserved_until);

CREATE OR REPLACE FUNCTION quarantine_deleted_public_username()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF OLD.username IS NOT NULL THEN
        INSERT INTO username_reservations (username, previous_user_id, reserved_at, reserved_until)
        VALUES (OLD.username, NULL, NOW(), NOW() + INTERVAL '90 days')
        ON CONFLICT (username) DO UPDATE
        SET previous_user_id = NULL,
            reserved_at = NOW(),
            reserved_until = GREATEST(username_reservations.reserved_until, NOW() + INTERVAL '90 days');
    END IF;
    RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS trg_quarantine_deleted_public_username ON user_public_profiles;
CREATE TRIGGER trg_quarantine_deleted_public_username
    BEFORE DELETE ON user_public_profiles
    FOR EACH ROW EXECUTE FUNCTION quarantine_deleted_public_username();

-- Metadata and versioned S3 object key prefix for a user's uploaded avatar.
-- All image binaries reside in S3-compatible object storage (never in PostgreSQL).
CREATE TABLE IF NOT EXISTS user_avatars (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    avatar_version UUID NOT NULL DEFAULT uuidv4(),
    storage_key_prefix TEXT NOT NULL UNIQUE CHECK (
        storage_key_prefix ~ '^avatars/[0-9a-f-]{36}/[0-9a-f-]{36}$'
    ),
    content_type TEXT NOT NULL DEFAULT 'image/webp' CHECK (content_type = 'image/webp'),
    width SMALLINT NOT NULL DEFAULT 512 CHECK (width = 512),
    height SMALLINT NOT NULL DEFAULT 512 CHECK (height = 512),
    byte_size_64 INTEGER NOT NULL CHECK (byte_size_64 > 0),
    byte_size_128 INTEGER NOT NULL CHECK (byte_size_128 > 0),
    byte_size_256 INTEGER NOT NULL CHECK (byte_size_256 > 0),
    byte_size_512 INTEGER NOT NULL CHECK (byte_size_512 > 0),
    sha256_etag TEXT NOT NULL CHECK (sha256_etag ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Finds the copies of an image an operator blocks for everyone.
CREATE INDEX IF NOT EXISTS idx_user_avatars_sha256 ON user_avatars (sha256_etag);

DROP TRIGGER IF EXISTS update_user_avatars_updated_at ON user_avatars;
CREATE TRIGGER update_user_avatars_updated_at
    BEFORE UPDATE ON user_avatars
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- Durable, claim-fenced deletion queue for S3 avatar object cleanup on staged/failed uploads,
-- replacement, explicit deletion, or account cascade.
CREATE TABLE IF NOT EXISTS avatar_storage_deletions (
    object_key TEXT PRIMARY KEY CHECK (
        object_key ~ '^avatars/[0-9a-f-]{36}/[0-9a-f-]{36}/(64|128|256|512)\.webp$'
    ),
    storage_key_prefix TEXT NOT NULL CHECK (
        storage_key_prefix ~ '^avatars/[0-9a-f-]{36}/[0-9a-f-]{36}$'
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claim_id UUID,
    claim_expires_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0)
);

CREATE INDEX IF NOT EXISTS idx_avatar_storage_deletions_due
    ON avatar_storage_deletions (next_attempt_at);

CREATE OR REPLACE FUNCTION enqueue_s3_avatar_deletions()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    INSERT INTO avatar_storage_deletions (
        object_key, storage_key_prefix, next_attempt_at, claim_id, claim_expires_at
    )
    SELECT OLD.storage_key_prefix || '/' || size || '.webp',
        OLD.storage_key_prefix, NOW(), NULL, NULL
    FROM unnest(ARRAY[64, 128, 256, 512]) AS size
    ON CONFLICT (object_key) DO UPDATE SET
        next_attempt_at = LEAST(avatar_storage_deletions.next_attempt_at, NOW()),
        claim_id = NULL,
        claim_expires_at = NULL;
    RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS trg_enqueue_s3_avatar_deletions ON user_avatars;
CREATE TRIGGER trg_enqueue_s3_avatar_deletions
    BEFORE DELETE ON user_avatars
    FOR EACH ROW EXECUTE FUNCTION enqueue_s3_avatar_deletions();

-- Append-only history of the platform-wide switch for user-uploaded images. The newest
-- event is the current state, so state and audit are one write; no event means on.
CREATE TABLE IF NOT EXISTS user_image_switch_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID NOT NULL,
    enabled BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE OR REPLACE FUNCTION user_images_enabled()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SET search_path = public, pg_temp
AS $$
    SELECT COALESCE((SELECT enabled FROM user_image_switch_events ORDER BY id DESC LIMIT 1), TRUE);
$$;

-- Append-only history of when the human check on signup, resend and password reset is needed.
-- The newest event is the current mode; no event means automatic. It has no effect without a
-- configured key pair.
CREATE TABLE IF NOT EXISTS human_check_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('off','automatic','always')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Append-only request limit changes. The newest event applies; NULL uses deployment settings.
-- The actor is retained in the audit record even if the account is later deleted.
CREATE TABLE IF NOT EXISTS request_limit_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID NOT NULL,
    public_rate INTEGER CONSTRAINT request_limit_public_bounds CHECK (public_rate BETWEEN 64 AND 1024),
    protocol_rate INTEGER CONSTRAINT request_limit_protocol_bounds CHECK (protocol_rate BETWEEN 64 AND 1024),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Append-only history of operator decisions about single images. The newest relevant event
-- is the current state. `target_id` has no foreign key: the history outlives the account
-- and never prevents its deletion, and a removal needs no lock on other accounts.
CREATE TABLE IF NOT EXISTS avatar_moderation_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID NOT NULL,
    target_id UUID NOT NULL,
    -- remove_copy records the same image taken from another account by a blocked image;
    -- it does not stop that account from uploading.
    action TEXT NOT NULL CHECK (action IN ('remove','remove_copy','allow_uploads','unblock_image')),
    reason TEXT CHECK (reason IN ('illegal','sexual','violent_or_hateful','impersonation','copyright','other')),
    image_sha256 TEXT CHECK (image_sha256 ~ '^[0-9a-f]{64}$'),
    storage_key_prefix TEXT CHECK (storage_key_prefix ~ '^avatars/[0-9a-f-]{36}/[0-9a-f-]{36}$'),
    block_image BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK ((action IN ('remove','remove_copy')) = (reason IS NOT NULL)),
    CHECK (NOT block_image OR (action = 'remove' AND image_sha256 IS NOT NULL)),
    CHECK (action NOT IN ('remove_copy','unblock_image') OR image_sha256 IS NOT NULL),
    CHECK (action <> 'allow_uploads' OR image_sha256 IS NULL),
    -- Removing an image names its files; nothing else does.
    CHECK ((storage_key_prefix IS NOT NULL)
        = (action IN ('remove','remove_copy') AND image_sha256 IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS avatar_moderation_events_target_idx
    ON avatar_moderation_events (target_id, id DESC);
CREATE INDEX IF NOT EXISTS avatar_moderation_events_image_idx
    ON avatar_moderation_events (image_sha256, id DESC)
    WHERE block_image OR action = 'unblock_image';

CREATE OR REPLACE FUNCTION avatar_uploads_allowed(account UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SET search_path = public, pg_temp
AS $$
    SELECT COALESCE((
        SELECT action = 'allow_uploads' FROM avatar_moderation_events
        WHERE target_id = account AND action IN ('remove','allow_uploads')
        ORDER BY id DESC LIMIT 1
    ), TRUE);
$$;

CREATE OR REPLACE FUNCTION avatar_image_blocked(sha256 TEXT)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SET search_path = public, pg_temp
AS $$
    SELECT COALESCE((
        SELECT block_image FROM avatar_moderation_events
        WHERE image_sha256 = sha256 AND (block_image OR action = 'unblock_image')
        ORDER BY id DESC LIMIT 1
    ), FALSE);
$$;

-- Append-only history of usernames an operator withdrew. The hold itself is a row in
-- username_reservations. `target_id` has no foreign key, as above.
CREATE TABLE IF NOT EXISTS username_withdrawal_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID NOT NULL,
    target_id UUID NOT NULL,
    username TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('impersonation','trademark','offensive','policy','other')),
    hold_days INTEGER NOT NULL CHECK (hold_days BETWEEN 0 AND 365),
    previous_holder_may_reclaim BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS username_withdrawal_events_target_idx
    ON username_withdrawal_events (target_id, id DESC);

-- -----------------------------------------------------------------------------
-- Sign-in activity
-- -----------------------------------------------------------------------------

-- One row per completed event. Attempts that did not succeed are counted per hour instead,
-- so guessing cannot grow the table without limit. An unknown account has no user_id and
-- shares one of 256 hourly slots; the submitted email address is never stored.
-- Records disappear with their account and never prevent its deletion.
CREATE TABLE IF NOT EXISTS sign_in_activity (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    kind TEXT NOT NULL CHECK (kind IN
        ('login','app_sign_in','password_reset','session_ended','app_access_revoked',
         'provider_connected','provider_disconnected')),
    -- incomplete: a password attempt that was started and never proven. A browser learns by
    -- itself that a password is wrong, so the server usually sees nothing more than this.
    outcome TEXT NOT NULL CHECK (outcome IN
        ('success','failed','incomplete','second_factor_required')),
    method TEXT NOT NULL CHECK (method IN
        ('password','passkey','totp','security_key','recovery_code',
         -- An app sign-in either reused an earlier session or followed a login made for it.
         'existing_session','new_session','email_link',
         -- Who or what ended a session or an application's access.
         'user','operator','application','password_change','system')
        OR method ~ '^provider:[a-z][a-z0-9_]{1,31}$'),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    application_id UUID REFERENCES applications(id) ON DELETE CASCADE,
    -- NULL when unknown, or when one unknown-account slot counted several addresses.
    ip_address INET,
    -- As reported by the trusted proxy, and NULL like the address. Shown, never decided on.
    country CHAR(2),
    attempts INTEGER NOT NULL DEFAULT 1 CHECK (attempts >= 0),
    bucket_start TIMESTAMPTZ,
    bucket_key TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK (kind <> 'app_sign_in' OR application_id IS NOT NULL),
    CHECK ((bucket_start IS NULL) = (bucket_key IS NULL)),
    CHECK ((bucket_start IS NOT NULL) = (outcome IN ('failed','incomplete'))),
    CHECK (user_id IS NOT NULL OR outcome IN ('failed','incomplete'))
);
CREATE UNIQUE INDEX IF NOT EXISTS sign_in_activity_bucket_idx
    ON sign_in_activity (bucket_start,kind,outcome,method,user_id,bucket_key)
    NULLS NOT DISTINCT WHERE bucket_start IS NOT NULL;
-- Lists are ordered by created_at, which never changes, so paging cannot repeat or skip a row.
CREATE INDEX IF NOT EXISTS sign_in_activity_user_idx
    ON sign_in_activity (user_id,created_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS sign_in_activity_application_idx
    ON sign_in_activity (application_id,created_at DESC,id DESC) WHERE application_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS sign_in_activity_created_idx ON sign_in_activity (created_at DESC,id DESC);

-- Completed records never change. A counted record moves by one attempt at a time, never back
-- in time, and can only lose its address. Only a started password attempt can be cleared.
CREATE OR REPLACE FUNCTION protect_sign_in_activity()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF OLD.bucket_start IS NULL
        OR abs(NEW.attempts - OLD.attempts) > 1
        OR (NEW.attempts < OLD.attempts AND OLD.outcome <> 'incomplete')
        OR NEW.last_at < OLD.last_at OR NEW.last_at > GREATEST(OLD.last_at, clock_timestamp())
        OR (NEW.ip_address IS NOT NULL AND NEW.ip_address IS DISTINCT FROM OLD.ip_address)
        OR (NEW.country IS NOT NULL AND NEW.country IS DISTINCT FROM OLD.country) THEN
        RAISE EXCEPTION 'sign-in activity cannot be rewritten' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER protect_sign_in_activity
    BEFORE UPDATE ON sign_in_activity
    FOR EACH ROW EXECUTE FUNCTION protect_sign_in_activity();

-- Records an event that must not hold up the action it describes: it waits for a lock at most
-- a tenth of the caller's statement timeout, and never longer than 150 ms. The caller's own
-- timeouts apply again when it returns.
CREATE OR REPLACE FUNCTION record_sign_in_event(
    event_kind TEXT, event_method TEXT, accounts UUID[],
    application UUID, address INET, client_country TEXT
)
RETURNS void
LANGUAGE plpgsql
SET search_path = public, pg_temp
SET lock_timeout = '150ms'
AS $$
DECLARE
    deadline_ms NUMERIC := EXTRACT(EPOCH FROM current_setting('statement_timeout')::interval) * 1000;
BEGIN
    IF deadline_ms > 0 THEN
        PERFORM set_config('lock_timeout',
            GREATEST(1, LEAST(150, floor(deadline_ms / 10)))::text || 'ms', TRUE);
    END IF;
    INSERT INTO sign_in_activity
        (kind,outcome,method,user_id,application_id,ip_address,country)
    SELECT event_kind,'success',event_method,account,application,address,client_country
    FROM unnest(accounts) AS account;
END;
$$;

-- The only way the runtime role can delete activity: expired rows, in bounded batches, and
-- never anything younger than 30 days.
CREATE OR REPLACE FUNCTION purge_sign_in_activity(retention_days INTEGER, batch INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    removed BIGINT;
    cutoff TIMESTAMPTZ;
BEGIN
    IF retention_days IS NULL OR retention_days NOT BETWEEN 30 AND 365
        OR batch IS NULL OR batch NOT BETWEEN 1 AND 10000 THEN
        RAISE EXCEPTION 'invalid sign-in activity retention';
    END IF;
    -- One fixed time, so that the index finds the few expired rows among all recent ones.
    cutoff := clock_timestamp() - make_interval(days => retention_days);
    DELETE FROM sign_in_activity WHERE id IN (
        SELECT id FROM sign_in_activity
        WHERE last_at < cutoff
            -- The runtime role can update last_at but never created_at.
            AND created_at < cutoff
        ORDER BY created_at LIMIT batch FOR UPDATE SKIP LOCKED
    );
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$$;

-- Append-only history of signing everybody out. No actor means that it was done in the database.
CREATE TABLE IF NOT EXISTS sign_out_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID,
    accounts BIGINT NOT NULL,
    sessions BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Set when an operator signed out one person instead of everybody.
ALTER TABLE sign_out_events ADD COLUMN IF NOT EXISTS target_id UUID;

-- For an emergency: ends every session, every sign-in that has begun and everything applications
-- may do for anybody. Accounts, passwords, factors and connected applications stay.
-- A new authorization revision ends the tokens of an account, moves the time before which a
-- sign-in must not have proved itself, and queues the messages to applications. Accounts are
-- locked in the order of their IDs, like everywhere else. An account that is not active has no
-- authority, and becoming active gives it a new revision.
CREATE OR REPLACE FUNCTION sign_everybody_out(
    actor UUID, OUT accounts BIGINT, OUT sessions BIGINT, OUT cancelled_mails BIGINT)
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    PERFORM 1 FROM users WHERE status = 'active' ORDER BY id FOR NO KEY UPDATE;
    UPDATE users SET authorization_revision = uuidv4() WHERE status = 'active';
    GET DIAGNOSTICS accounts = ROW_COUNT;

    -- cleanup_expired_tokens() skips the sessions that are held here, and takes resets and mails in the
    -- same order, so that the two cannot block each other.
    WITH ended AS (
        DELETE FROM user_sessions RETURNING user_id, expires_at > clock_timestamp() AS live
    ), noted AS (
        INSERT INTO sign_in_activity (kind, outcome, method, user_id)
        SELECT DISTINCT 'session_ended', 'success', 'operator', user_id FROM ended WHERE live
    )
    SELECT count(*) FILTER (WHERE live) INTO sessions FROM ended;
    DELETE FROM user_mfa_bootstrap_sessions;
    DELETE FROM user_mfa_challenge_sessions;
    UPDATE password_reset_tokens SET consumed_at = clock_timestamp() WHERE consumed_at IS NULL;
    UPDATE email_outbox SET status = 'failed', outcome = 'cancelled'
    WHERE purpose = 'password_reset' AND status = 'pending';
    GET DIAGNOSTICS cancelled_mails = ROW_COUNT;
    DELETE FROM totp_credentials WHERE confirmed_at IS NULL;

    INSERT INTO sign_out_events (actor_id, accounts, sessions)
    VALUES (actor, sign_everybody_out.accounts, sign_everybody_out.sessions);
END;
$$;

-- Ends what people still hold whom nothing lets in any more, and shortens the sessions of company
-- accounts to the current limit. It runs after every change of the rules and with each cleanup.
-- Nothing depends on it for safety: every session, sign-in and application asks the rules again.
--
-- It looks at the next accounts after the ID in start, as many as portion says, or at all of them if
-- that is NULL. The service commits after each portion and goes on after last, which is NULL once no
-- account is left. It locks accounts first and by ID, so several of these wait for each other but
-- never in a circle.
CREATE OR REPLACE FUNCTION end_lost_entry(start UUID, portion BIGINT, OUT last UUID, OUT people BIGINT)
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
DECLARE
    accounts UUID[];
    candidates UUID[];
    lost UUID[];
BEGIN
    people := 0;
    SELECT array_agg(user_id ORDER BY user_id) INTO accounts FROM (
        SELECT user_id FROM user_origins WHERE user_id > start ORDER BY user_id LIMIT portion) AS next;
    IF accounts IS NULL THEN
        RETURN;
    END IF;
    last := accounts[cardinality(accounts)];
    SELECT array_agg(id) INTO candidates FROM (
        SELECT u.id FROM users u WHERE u.id IN (
            SELECT o.user_id FROM user_origins o
            WHERE o.user_id = ANY (accounts) AND (
                EXISTS (SELECT 1 FROM user_sessions s WHERE s.user_id = o.user_id
                    AND s.expires_at > company_deadline(o.user_id))
                OR EXISTS (SELECT 1 FROM user_mfa_bootstrap_sessions s WHERE s.user_id = o.user_id
                    AND s.expires_at > company_deadline(o.user_id))
                OR EXISTS (SELECT 1 FROM user_mfa_challenge_sessions s WHERE s.user_id = o.user_id
                    AND s.expires_at > company_deadline(o.user_id))
                OR ((EXISTS (SELECT 1 FROM user_sessions s WHERE s.user_id = o.user_id)
                    OR EXISTS (SELECT 1 FROM user_mfa_bootstrap_sessions s WHERE s.user_id = o.user_id)
                    OR EXISTS (SELECT 1 FROM user_mfa_challenge_sessions s WHERE s.user_id = o.user_id))
                    AND NOT entry_allowed(o.user_id))))
        ORDER BY u.id FOR NO KEY UPDATE) held;
    -- What applications may still do for people who lost only that application. The rules are asked for
    -- every row that the other conditions leave, so these have to limit the table itself to the accounts:
    -- a condition on a joined table may be applied only afterwards.
    UPDATE oauth_refresh_families SET revoked_at = clock_timestamp(), revocation_reason = 'authority'
    WHERE id IN (SELECT f.id FROM oauth_refresh_families f
        WHERE f.user_id = ANY (accounts) AND f.revoked_at IS NULL
            AND NOT application_permits(f.application_id, f.user_id)
        ORDER BY f.id FOR UPDATE);
    UPDATE oauth_grants SET revoked_at = clock_timestamp()
    WHERE id IN (SELECT g.id FROM oauth_grants g
        WHERE g.user_id = ANY (accounts) AND g.revoked_at IS NULL
            AND NOT application_permits(g.application_id, g.user_id)
        ORDER BY g.id FOR UPDATE);
    IF candidates IS NULL THEN
        RETURN;
    END IF;
    -- Somebody may have been let in again while the rows were being locked.
    SELECT COALESCE(array_agg(person), '{}') INTO lost FROM unnest(candidates) AS held (person)
    WHERE NOT entry_allowed(person);
    UPDATE users SET authorization_revision = uuidv4() WHERE id = ANY (lost);
    GET DIAGNOSTICS people = ROW_COUNT;
    WITH ended AS (
        DELETE FROM user_sessions s WHERE user_id = ANY (lost)
            OR (user_id = ANY (candidates) AND company_deadline(user_id) <= clock_timestamp())
        RETURNING user_id, expires_at > clock_timestamp() AS live
    )
    INSERT INTO sign_in_activity (kind, outcome, method, user_id)
    SELECT DISTINCT 'session_ended', 'success', 'operator', user_id FROM ended WHERE live;
    -- The trigger limit_company_session does it.
    UPDATE user_sessions SET expires_at = expires_at
    WHERE user_id = ANY (candidates) AND expires_at > company_deadline(user_id);
    -- An unfinished sign-in that would outlast the company's time starts again.
    DELETE FROM user_mfa_bootstrap_sessions WHERE user_id = ANY (lost)
        OR (user_id = ANY (candidates) AND expires_at > company_deadline(user_id));
    DELETE FROM user_mfa_challenge_sessions WHERE user_id = ANY (lost)
        OR (user_id = ANY (candidates) AND expires_at > company_deadline(user_id));
END;
$$;

-- All accounts in one transaction, for the cleanup.
CREATE OR REPLACE FUNCTION end_lost_entry(OUT people BIGINT)
LANGUAGE sql
SET search_path = public, pg_temp
AS $$
    SELECT people FROM end_lost_entry('00000000-0000-0000-0000-000000000000', NULL);
$$;

-- Runtime privilege policy. Reapplication removes every other table and column grant.
-- Only actual service operations are granted; new tables/sequences require an explicit migration.
-- Deleting an account takes its OAuth records along. Applications are soft-delete only.
DO $$
DECLARE
    -- The database names the instance: shop_permesi belongs to shop_permesi_runtime, any other
    -- database to permesi_runtime.
    prefix text := COALESCE(pg_catalog.substring(pg_catalog.current_database(),'^([a-z][a-z0-9]{0,15}_)permesi$'),'');
BEGIN
    EXECUTE pg_catalog.replace($policy$
DO $body$
DECLARE
    own record;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'permesi_runtime') THEN
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='permesi_runtime'
            AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolcanlogin))
            OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member='permesi_runtime'::regrole) THEN
            RAISE EXCEPTION 'Runtime role has unexpected attributes or role memberships';
        END IF;
        -- Not what other roles own, such as the views of an extension: this role can't change the
        -- rights there, and PostgreSQL would warn about every column.
        FOR own IN SELECT relname, relkind='S' AS is_sequence FROM pg_class
            WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p','v','m','f','S')
                AND pg_has_role(relowner,'USAGE')
        LOOP
            EXECUTE pg_catalog.format('REVOKE ALL ON %s public.%I FROM permesi_runtime, PUBLIC',
                CASE WHEN own.is_sequence THEN 'SEQUENCE' ELSE 'TABLE' END,own.relname);
            IF NOT own.is_sequence THEN
                EXECUTE pg_catalog.format('GRANT SELECT ON TABLE public.%I TO permesi_runtime',own.relname);
            END IF;
        END LOOP;
        REVOKE CREATE ON SCHEMA public FROM permesi_runtime, PUBLIC;
        GRANT USAGE ON SCHEMA public TO permesi_runtime;
        -- The role of an upgrade owns the tables, but not the database, which has these already.
        IF EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database() AND pg_has_role(datdba,'USAGE')) THEN
            EXECUTE pg_catalog.format('REVOKE ALL ON DATABASE %I FROM permesi_runtime',current_database());
            EXECUTE pg_catalog.format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO permesi_runtime',current_database());
        END IF;
        GRANT USAGE ON TYPE user_status,email_outbox_status TO permesi_runtime;
        GRANT UPDATE(holder) ON email_outbox_slot TO permesi_runtime;
        GRANT INSERT, UPDATE(consumed_at) ON password_reset_tokens TO permesi_runtime;
        GRANT INSERT ON email_outbox_policy TO permesi_runtime;
        GRANT DELETE ON email_outbox TO permesi_runtime;
        REVOKE ALL ON FUNCTION reserve_email_slots(boolean),maintain_email_outbox(),retire_email_job(),trim_email_history() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION reserve_email_slots(boolean),maintain_email_outbox() TO permesi_runtime;
        GRANT INSERT, UPDATE ON TABLE
            users,user_roles,oauth_client_redirect_uris,
            oauth_scopes,oauth_client_scopes,oauth_authorization_requests,
            oauth_authorization_codes,user_sessions,email_verification_tokens,email_outbox,
            auth_rate_limits,user_mfa_state,user_mfa_recovery_codes,user_mfa_bootstrap_sessions,
            user_mfa_challenge_sessions,totp_deks,totp_credentials,security_keys,passkeys,
            user_public_profiles,username_reservations,user_avatars,
            avatar_storage_deletions
            TO permesi_runtime;
        GRANT INSERT (actor_id,public_rate,protocol_rate) ON request_limit_events TO permesi_runtime;
        GRANT INSERT ON TABLE platform_operators,platform_operator_enable_requests,
            platform_operator_audit_log,role_audit_log,user_lifecycle_audit_log,user_deletion_audit_log,user_profile_audit_log,application_audit_log,oauth_grant_scopes,
            applications,application_users,oauth_clients,oauth_grants,
            oauth_client_secrets,oauth_token_issuances,oauth_access_revocations,oauth_refresh_families,oauth_refresh_tokens,
            opaque_exchanges,webauthn_exchanges,admin_attempts,totp_audit_log,
            security_key_audit_log,passkey_audit_log,user_image_switch_events,human_check_events,email_registration_events,sign_out_events,
            avatar_moderation_events,username_withdrawal_events,sign_in_activity,
            network_blocks,network_limit_requests,network_limits,network_bans,network_limit_events,
            user_public_keys,public_key_audit_log,
            identity_providers,identity_provider_audit_log,user_identities,provider_exchanges,
            user_origins,entry_rules,entry_rule_audit_log,spent_admissions,
            application_machines,application_machine_scopes,application_machine_secrets,application_machine_tokens
            TO permesi_runtime;
        GRANT DELETE ON TABLE users,user_sessions,platform_operator_enable_requests,
            oauth_client_redirect_uris,oauth_client_scopes,
            oauth_scopes,auth_rate_limits,opaque_exchanges,webauthn_exchanges,
            user_mfa_bootstrap_sessions,user_mfa_challenge_sessions,totp_credentials,security_keys,passkeys,
            username_reservations,user_avatars,avatar_storage_deletions,network_limits,network_bans,
            user_public_keys,application_users,identity_providers,user_identities,provider_exchanges,entry_rules,spent_admissions,
            application_machine_scopes TO permesi_runtime;
        GRANT UPDATE (client_id,client_secret,enabled,revision,updated_at,address,new_people,company_hours,
            name,domains,authorization_endpoint,token_endpoint,jwks_uri,userinfo_endpoint,client_auth,names_issuer,
            pairwise,discovered_at) ON TABLE identity_providers TO permesi_runtime;
        -- Whose account it is at the provider never changes; somebody connects it again instead.
        GRANT UPDATE (last_used_at) ON TABLE user_identities TO permesi_runtime;
        GRANT UPDATE (address,organization,confirmed_at) ON TABLE user_origins TO permesi_runtime;
        GRANT UPDATE (subject) ON TABLE entry_rules TO permesi_runtime;
        -- Identifiers, issuer, audience and type of a registration never change.
        GRANT UPDATE (name,access,disabled_at,deleted_at) ON TABLE applications TO permesi_runtime;
        GRANT UPDATE (status,assigned_by) ON TABLE application_users TO permesi_runtime;
        GRANT UPDATE (name,disabled_at,deleted_at,backchannel_logout_uri) ON TABLE oauth_clients TO permesi_runtime;
        GRANT DELETE, UPDATE (attempts,next_attempt_at) ON TABLE oauth_logout_messages TO permesi_runtime;
        GRANT UPDATE (revoked_at) ON TABLE oauth_grants TO permesi_runtime;
        GRANT UPDATE (country,asn,times,blocked_at,blocked_until) ON TABLE network_blocks TO permesi_runtime;
        GRANT UPDATE (closed_at) ON TABLE network_limit_requests TO permesi_runtime;
        GRANT UPDATE (expires_at,revoked_at) ON TABLE oauth_client_secrets TO permesi_runtime;
        GRANT UPDATE (name,disabled_at,deleted_at) ON TABLE application_machines TO permesi_runtime;
        GRANT UPDATE (expires_at,revoked_at) ON TABLE application_machine_secrets TO permesi_runtime;
        -- Only for SELECT FOR SHARE; a trigger refuses every change.
        GRANT UPDATE (scope_id) ON TABLE application_machine_scopes TO permesi_runtime;
        REVOKE ALL ON FUNCTION protect_application_machine(),forbid_application_machine_scope_rewrite(),
            initialize_application_machine_secret(),protect_application_machine_secret(),
            record_application_machine_use(UUID,UUID,CIDR),application_machine_token_live(UUID) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION record_application_machine_use(UUID,UUID,CIDR) TO permesi_runtime;
        GRANT EXECUTE ON FUNCTION application_machine_token_live(UUID) TO permesi_runtime;
        GRANT UPDATE (is_failure) ON TABLE admin_attempts TO permesi_runtime;
        -- SELECT FOR SHARE needs an UPDATE privilege; identities/history remain immutable.
        GRANT UPDATE (enabled,token_revision) ON TABLE platform_operators TO permesi_runtime;
        -- A repeated step-up replaces the session's grant in place. Rows are removed only
        -- by the session cascade, which runs with the table owner's privileges.
        GRANT INSERT ON TABLE platform_operator_elevations TO permesi_runtime;
        GRANT UPDATE (operator_revision,expires_at,created_at,credential_id) ON TABLE platform_operator_elevations TO permesi_runtime;
        GRANT UPDATE (requested_by,requested_at,reason) ON TABLE platform_operator_enable_requests TO permesi_runtime;
        GRANT UPDATE (scope_id) ON TABLE oauth_grant_scopes TO permesi_runtime;
        GRANT UPDATE (revoked_at,revocation_reason) ON TABLE oauth_refresh_families TO permesi_runtime;
        GRANT UPDATE (consumed_at) ON TABLE oauth_refresh_tokens TO permesi_runtime;
        REVOKE ALL ON FUNCTION email_registration_enabled(),user_images_enabled(),avatar_uploads_allowed(UUID),
            avatar_image_blocked(TEXT) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION email_registration_enabled(),user_images_enabled(),avatar_uploads_allowed(UUID),
            avatar_image_blocked(TEXT) TO permesi_runtime;
        -- Counting an attempt changes only the counter, never what or whom a record is about.
        GRANT UPDATE (attempts,last_at,ip_address,country) ON TABLE sign_in_activity TO permesi_runtime;
        REVOKE ALL ON FUNCTION purge_sign_in_activity(INTEGER,INTEGER),protect_sign_in_activity(),
            record_sign_in_event(TEXT,TEXT,UUID[],UUID,INET,TEXT) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION purge_sign_in_activity(INTEGER,INTEGER),
            record_sign_in_event(TEXT,TEXT,UUID[],UUID,INET,TEXT) TO permesi_runtime;
        -- The service only spends a link. Making one is for whoever runs the servers.
        GRANT DELETE ON TABLE operator_link TO permesi_runtime;
        REVOKE ALL ON FUNCTION create_operator_link(BYTEA,TEXT,INTEGER) FROM PUBLIC,permesi_runtime;
        REVOKE ALL ON FUNCTION had_platform_operator() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION had_platform_operator() TO permesi_runtime;
        REVOKE ALL ON FUNCTION sign_everybody_out(UUID) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION sign_everybody_out(UUID) TO permesi_runtime;
        REVOKE ALL ON FUNCTION cleanup_expired_tokens() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION cleanup_expired_tokens() TO permesi_runtime;
        REVOKE ALL ON FUNCTION application_access_allowed(UUID,UUID),application_permits(UUID,UUID),
            entry_rule_matches(UUID,UUID),instance_admits(UUID),entry_allowed(UUID),own_sign_in_allowed(UUID),
            session_allowed(UUID),company_deadline(UUID),end_lost_entry(),end_lost_entry(UUID,BIGINT) FROM PUBLIC;
        REVOKE ALL ON FUNCTION protect_identity_provider(),limit_company_session(),refuse_company_password(),refuse_company_with_password() FROM PUBLIC;
        REVOKE ALL ON FUNCTION fill_oauth_client_auth_method(),require_secret_method_of_oauth_client() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION application_access_allowed(UUID,UUID),application_permits(UUID,UUID),
            entry_rule_matches(UUID,UUID),instance_admits(UUID),entry_allowed(UUID),own_sign_in_allowed(UUID),
            session_allowed(UUID),company_deadline(UUID),end_lost_entry(),end_lost_entry(UUID,BIGINT) TO permesi_runtime;
        REVOKE ALL ON FUNCTION oauth_access_token_live(UUID) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION oauth_access_token_live(UUID) TO permesi_runtime;
        GRANT EXECUTE ON FUNCTION oauth_scope_ids_valid(UUID[]),oauth_scope_names_valid(TEXT[]) TO permesi_runtime;
        ALTER DEFAULT PRIVILEGES REVOKE ALL ON TABLES FROM permesi_runtime, PUBLIC;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM permesi_runtime, PUBLIC;
        ALTER DEFAULT PRIVILEGES REVOKE ALL ON SEQUENCES FROM permesi_runtime, PUBLIC;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM permesi_runtime, PUBLIC;
        ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    END IF;
END $body$
$policy$, 'permesi_runtime', prefix||'permesi_runtime');
END $$;

-- Last, so that it is recorded only when everything above succeeded.
INSERT INTO schema_revisions (revision) VALUES (12) ON CONFLICT DO NOTHING;
