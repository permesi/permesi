# OAuth/OIDC foundation

The standalone [OAuth scenario runner](oauth-scenarios.md) exercises real services,
Web login/consent, shared PostgreSQL code state and application/credential lifecycles on a
disposable stack. Its coverage matrix distinguishes browser/HTTP checks from internal
redemption, runtime-role HTTP issuance and rotating refresh families; broader token services remain deferred.

Permesi implements identity/authentication, sessions, [applications](applications.md) with an access
rule, OAuth registration management, Authorization Code + S256 PKCE, and [transactional
token exchange](oauth-token-exchange.md) with signed access/OIDC ID tokens. An application owns
multiple clients, each with an immutable public/confidential classification.
For example one Crono application can own crono-web, crono-cli, and
crono-worker with independent configuration. Classification alone enables no flow.
A program that acts for itself is no client but a [machine](applications.md#machines); no client can use
the client credentials grant.

The Rust `oauth` module owns applications, client types, scope tokens, redirect validation, grant
context, and transactional persistence. HTTP adapters require a full session of an enabled
platform operator and resolve the application from the path before invoking
that layer, which checks the operator again after taking its locks. Everybody else gets `403`, whether or
not the application exists. A client or scope ID of another application returns 404;
missing/partial sessions return 401. Database details and submitted
security configuration are excluded from error logs.

## Try a first authorization-code flow

1. Start the [local stack](../README.md#quick-start-full-local-stack), sign in as a
   [platform operator](operator-designation.md), and choose **Create application** under
   Platform admin → Applications. Give it a name and decide who can sign in.
2. Choose a public client, enter your test app's exact callback URL and keep the `openid` scope.
   The next page shows the client ID, issuer and audience.
3. Set your OIDC library's issuer to the configured HTTPS Permesi API origin.
   The local default is `https://auth.permesi.localhost`, with the same port
   override as the local stack. Load the issuer's OpenID discovery document.
4. Start a browser sign-in through the library with authorization code, S256
   PKCE, state, and a nonce. A public client must send the nonce; for a client with a
   secret it is recommended. After consent, have the library check the callback
   and exchange the code once using the original redirect URI and PKCE verifier.
   Use its OIDC validation for the returned ID token before opening a session.

For an executable local example, run the [isolated OAuth smoke suite](oauth-scenarios.md#running).

## Persistence and identifiers

`oauth_clients` belongs to `applications`. The internal `id` and public `client_id`
are independently generated UUIDv4 values. The public value is suitable for exposure
and remains globally unique after deletion; it is never a credential. Names are
unique among non-deleted clients in an application. Client type, identifiers, and
application binding cannot change through the API. Disabled clients remain visible
to managers for remediation; deleted clients are hidden. The reusable active-client
loader rejects disabled/deleted clients and clients of a paused or deleted application.

`oauth_client_redirect_uris` stores exact URI strings with per-client uniqueness.
Reserved OAuth/OIDC response query keys, including encoded equivalents, are rejected
at registration and before establishing authorization redirect trust, including for legacy rows.
`oauth_scopes` stores case-sensitive tokens, descriptions, and a protocol/application
kind in each application. Fixed protocol records are seeded for existing/new
applications. `oauth_client_scopes` connects registrations to that application's
registry using composite foreign keys. These prevent cross-application assignments,
even through direct SQL. API scope deletion removes dependent allow-list and grant
edges; recreating the name creates a new ID and does not restore client authority.

`oauth_client_secrets` stores salted Argon2id PHC hashes for confidential clients only.
The composite foreign key enforces that classification; plaintext is never persisted.
The service issues 256 random bits in canonical `pcs.<credential-uuid>.<base64url>` form,
returns plaintext once, and validates Argon2id v19, supported costs, salt and output
before verification. Registration/metadata DTOs never include hashes or secrets.
A supplied value cannot upgrade a public client to confidential. `/token`, `/revoke` and
`/introspect` accept only the method in the client's registration (`auth_method`): Basic for
confidential clients and public `none`, both with S256 and an existing user authorization code. The machine grant is separate.

`oauth_grants` binds one user, client, application and that application's audience. Consent first
share-locks the application and then checks its access rule in a later statement, so it sees the
state before or after a change of access and never a mixture. Keep consent transactions short.
`oauth_grant_scopes` references both the grant context and
the client's configured scope edges, preventing arbitrary or foreign scopes. One
non-revoked grant per user and client is permitted. Revocation is permanent;
reauthorization must create a new grant. Revoking still succeeds after a lost access
or lifecycle changes. Registration management still creates no implicit grants. The authorization
flow records consent only after a bound full session explicitly allows the exact
validated request; saved grants may skip that minimal screen.

Identity and access to an application are separate trust boundaries. The chosen resource
context is the exact client application; delegation across applications is not supported.
Authorization, transactional code redemption, refresh and UserInfo recheck the access rule, all
lifecycle states and consent. An application has no move API and its audience never changes.
Persisted consent alone never proves current authorization.

Disabling/deleting a client revokes its credentials and saved grants. Re-enabling
does not restore either. Replacing redirect or scope allow-lists revokes saved
consent conservatively and commits atomically under a client lock. Failed validation
rolls back every change, including revocation. An empty scope allow-list delegates
no authority, and an empty redirect allow-list permits no interactive redirect flow.

Deleting an [application](applications.md#pausing-and-deleting) takes its clients, secrets and
everybody's access along in one transaction. Creating a client or scope share-locks the application, so
either the creation or the deletion comes first and the other one sees it.
A deleted application cannot authorize outstanding requests or redeem old codes.
OPAQUE login/reauthentication uses shared encrypted PostgreSQL state, independently
of OAuth request/code persistence. Reauthentication binds the exact original full session;
see [shared authentication exchanges](opaque-exchanges.md).
Future immediate JWT revocation and cache policy must account for these configuration changes;
signed-token revocation limits are documented in [token exchange](oauth-token-exchange.md); refresh uses [rotating families](oauth-refresh-tokens.md).

The schema is `db/sql/02_permesi.sql`. 0.7.0 starts on an empty database: setup, upgrade and the
service all refuse one that a 0.6 release created and leave it unchanged. No RLS is added.

## Management API

The base is `/v1/applications/{app_id}`. The application itself is described in
[Applications](applications.md#api). Client paths use the public `client_id`; scope paths use registry
UUIDs. All of them need a full session of an enabled platform operator.

| Method | Suffix | Behavior |
| --- | --- | --- |
| POST, GET | `/clients` | Create a client registration or list them, [50 at a time](applications.md#listings-and-size-limits) |
| GET, PATCH, DELETE | `/clients/{client_id}` | Inspect, update name, disabled state or the [sign-out address](ending-access.md#be-told-when-access-ends), or soft-delete |
| GET, PUT | `/clients/{client_id}/redirect-uris` | Inspect or atomically replace exact redirects |
| GET, PUT | `/clients/{client_id}/scopes` | Inspect or atomically replace delegated scope names |
| POST, GET | `/scopes` | Define an API scope or list API/protocol entries |
| PATCH, DELETE | `/scopes/{scope_id}` | Update API description or delete API authority |

Client creation accepts `name`, `client_type`, and optional `redirect_uris`/`scopes`
arrays (default empty). PATCH accepts `name` and/or `disabled`; classification is
immutable. PUT payloads contain `redirect_uris` or `scopes`; an empty array removes
that allow-list. A change of the scopes also names the ones that the client has now in
`expected_scopes`, which is needed as soon as it has one. If they are others, the answer is 409
`scopes_changed` and nothing changes, so two operators can't give back what the other took away.
Replacing the redirects, creating a client with some, or enabling a disabled client also needs a sign-in within the last ten minutes,
because a stolen session could otherwise send login codes elsewhere; without one the answer is
401 `reauthentication_required` and nothing changes. The session is checked again inside the
write, so one that ends or grows too old while the request waits changes nothing either. The console asks for the password and
keeps the edited list. Scope creation accepts `name` and optional `description`; only the
description may be patched. Unknown request fields are rejected. Responses expose
reviewed registration/registry fields, never credential hashes or internal permissions.
Configuration errors and JSON parsing errors return 400. Payload deserialization
errors such as unknown fields return 422; the parser also classifies invalid enum
shapes as 400. Missing JSON content type returns 415, and uniqueness conflicts
return 409. OpenAPI registers these management endpoints
under `oauth-clients` and `oauth-scopes` without protocol placeholders.

## Redirect and scope policy

Redirect registration uses the existing URL parser to validate structure while
retaining original bytes for storage and exact comparison, following
[RFC 9700 §2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1).
It accepts absolute HTTPS for either client type. Only public clients may register
HTTP with canonical `127.0.0.1` or `[::1]` authorities. It rejects fragments,
wildcards, userinfo, whitespace/control characters, backslashes, non-ASCII URIs,
malformed percent escapes, parser-repaired authorities, relative URIs, other HTTP
hosts, and private-use schemes. URIs are capped at 2048 bytes and duplicate original
strings are rejected. A client can have 100 of them, and 100 scopes; an application can
define 100 scopes. Percent-encoded literal characters are not wildcard patterns.
There is no prefix, host-only, case-folded, decoded, or normalized URI comparison.

Loopback ports currently match exactly, too. Native-client application metadata,
private-use schemes, and the
[RFC 8252 loopback ephemeral-port exception](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)
must be introduced deliberately before native authorization is supported.
`localhost` DNS names and production HTTP are rejected; use HTTPS for web development
or a public client's canonical loopback IP registration.

Scope names follow the case-sensitive printable ASCII scope-token syntax from
[RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3), capped at
128 bytes. Tokens are not trimmed or lowercased. Permesi's application convention is
`<resource>:<action>`: the resource is the thing being protected and the action is
the operation being delegated. For example, `jobs:read` means delegated permission
to read jobs, and `runs:cancel` delegates cancellation of runs. Actions are defined
by the application; `approve`, `invite`, and `manage` are as valid as `read` or `write`.
The canonical persisted/wire value is still just `name`, not separate resource/action
columns. `ApplicationScope` validates the convention without interpreting action semantics.
Whitespace, controls, quotes, backslashes, empty tokens, and duplicates
are rejected. `openid`, `profile`, `email`, `address`, `phone`, and `offline_access`
are server-defined protocol entries; case variants cannot be defined as API scopes.
The internal `platform:` and `users:` namespaces are also reserved to prevent
misleading overlap with Permesi capabilities.

Application registrations must now contain exactly one colon and two nonempty parts.
Colon-free names (`jobs`, `custom.scope+value`), multi-part names (`urn:example:scope`),
and empty parts (`:read`, `jobs:`, `jobs::read`) are rejected. This is a deliberate
Permesi convention, not an OAuth requirement. OAuth scope tokens themselves remain
opaque, and protocol scopes are system-managed exceptions. Any valid single-colon
application name is interpreted according to this convention; actions are free-form
OAuth-safe strings, not a vocabulary inferred by the server.

No rows, assignments, or grants are automatically renamed or deleted. Nonconforming
rows remain visible for explicit cleanup but cannot be newly assigned to clients.
Existing assignments remain until explicitly removed; the console shows unsupported
configured names with removal-only controls and requires removing them before Save.
Create replacement scopes and update client configuration deliberately. The database
schema remains unchanged, retaining its OAuth-token constraints and one name column.

The console creates conventional names from Resource and Action fields, previews
the composed token, and still submits `{name, description}`. Lists show derived
resource/action labels; client allow-lists group conventional names by exact resource,
with immutable OIDC entries in a separate group. No action list is
hard-coded. `users:invite` remains reserved under the existing internal namespace
policy; an application-specific resource such as `members:invite` is allowed.
These are OAuth delegated scopes, completely separate from Permesi internal
permissions such as `platform:admin` and `users:write`. Client assignment establishes
only the maximum scopes a client may request; it does not grant those permissions
to a user or prove that they may sign in.

`Principal.scopes` remains the existing internal permission field. OAuth tokens
are distinct `OAuthScope` values with no Principal conversion. The pure requested-scope
helper fails unless every requested token belongs to both the configured client
allow-list and the independently verified user authority set. Protocol scopes
require additional OIDC policy: for example
[`offline_access` consent rules](https://openid.net/specs/openid-connect-core-1_0.html#OfflineAccess).
The helper alone does not authorize claims, issue tokens, or validate consent.

## Authorization Code + PKCE

![OAuth 2.0 and OIDC Authorization Code + S256 PKCE Flow](diagrams/oauth-oidc-flow.svg)

*Source: [diagrams/oauth-oidc-flow.d2](diagrams/oauth-oidc-flow.d2)*

`GET /authorize` validates an active public client identifier, its active application and the exact
registered redirect before it trusts any redirect destination. It supports `response_type=code`
and query responses. Scopes are explicit, space-delimited, case-sensitive registry
names; empty tokens and duplicates fail. Each requested token must be in the client's
allow-list. OIDC claim scopes require `openid`. With `openid` a public client must send a
`nonce`. A confidential client may leave it out, and its ID token then has no `nonce` claim; send one if
your program can. The registered client type decides this, not the request. An empty, repeated or
over 2048 bytes long nonce, or one without `openid`, fails for every client. `offline_access` requires `openid` and
explicit `prompt=consent`, even when saved consent exists; it enables a hashed refresh family. S256 is mandatory for both public
and confidential clients, with canonical 43-character base64url SHA-256 challenges.
There is no plain fallback or omitted-method downgrade. Verifiers must have 43–128
ASCII unreserved characters and their S256 result is compared in constant time,
following [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html).

The client alone decides which application a request is for. Its [access rule](applications.md#who-can-sign-in)
decides whether this person may sign in. Someone who may not is sent back to the client with
`access_denied`. There is no role-to-OAuth-scope mapping: platform operators
and internal `Principal.scopes` confer no delegated authority. Application APIs remain
responsible for their object/operation authorization; a future finer application policy
must be checked here and during redemption instead of inventing delegation from
internal permissions.

`oauth_authorization_requests` snapshots registry IDs and names, exact redirect,
PKCE, state, nonce, application and issuer/resource audience in PostgreSQL.
A random host-only Secure/HttpOnly/SameSite=Lax `__Host-permesi_oauth` cookie binds the
browser to its stored request using a SHA-256 hash. Without a full session the backend
redirects to the existing Web `/login?oauth_request=<opaque UUID>&oauth_expires=<milliseconds>`
route. The frontend retains the locator and a nonauthoritative cleanup deadline in
session storage across login/MFA, returning to `/authorize/resume` only from that flow
when a full session exists. MFA enrollment and recovery-driven re-enrollment wait until
users acknowledge their one-time recovery codes before resuming. Expired locators on login
show a restart notice and are removed from session storage; navigation outside login/MFA
also clears them. If the local deadline passes during MFA, the frontend still asks
`/authorize/resume` to decide. The backend shows a value-free restart page when the
request is unavailable. Restart begins in the requesting application with a fresh
authorization request and PKCE verifier; no browser-provided callback becomes a link.
Changing the browser deadline never changes PostgreSQL expiry. The cookie and
server snapshot enforce integrity; modifying the locator cannot change authority.
Deploy the Web API base URL against the same issuer origin, over HTTPS. All replicas
must share PostgreSQL, session/OPAQUE configuration and issuer.
OPAQUE password login/reauthentication exchanges use shared encrypted PostgreSQL state;
WebAuthn/passkey ceremonies also use [shared sealed PostgreSQL state](webauthn-exchanges.md).
No OAuth request/code state depends on process-local state or requires sticky routing.

An optional `provider` parameter names an enabled sign-in provider from
`GET /v1/auth/providers`. The server stores the canonical provider ID with the
request and ignores unknown, malformed or disabled values. The frontend can
start the provider automatically for a person without a session. If a full
session already exists, authorization pauses before consulting saved consent
until the person has chosen the displayed account or the provider.
`prompt=none` ignores the provider preference.

The browser-bound decision uses a CSRF proof scoped to the current session.
Starting the provider commits the one-use decision with its existing provider
exchange. Continuing with the displayed account binds that exact full session
and resumes ordinary access and consent checks. Cancelled or refused provider
sign-in falls back to ordinary sign-in. The authorization locator also survives
a required human check. After choosing the provider from a full session, that
same session cannot silently complete the request while the person is signing
in again. See [Add a provider button](connect-your-first-app.md#add-a-provider-button).

The first authorized full session is bound permanently by user and session hash.
Resume and consent recheck an active user/session, the application and its access rule,
redirect and every original registry ID. Deleting/recreating a scope cannot revive the
snapshot. The minimal backend consent page shows the application/client,
current account email and registered callback origin alongside registry descriptions
and readable system OIDC labels. The email comes from the active session/user lock;
the origin comes from the exact registered redirect. Its scope set is read-only.
To switch accounts after the first full-session binding, the user must cancel, sign
out of Permesi, then restart from the application. A different user or session cannot
inherit that request.
The only form inputs are request locator, random CSRF capability and Allow/Cancel;
unknown form fields fail, and CSRF is bound to that browser and full session. All display
text is escaped and scripts, framing and external resources are prohibited. Consent
responses are never cached. Their CSP omits `form-action`: Chromium applies it to POST
redirects and cannot match registered IPv6 literal callbacks. The server, not CSP,
authorizes the exact registered redirect; the fixed form action and fully escaped display
fields cannot submit scopes or inject another form. Consent uses `Referrer-Policy:
same-origin` so native POSTs carry the real issuer Origin even in browsers without Fetch
Metadata. Other responses use `no-referrer`, including every redirect, so client callbacks
receive no issuer referrer. Opaque `Origin: null` posts still require browser-provided
`Sec-Fetch-Site: same-origin` in addition to browser/session/CSRF proofs. Foreign and
cross-site opaque origins are rejected; non-browser callers omitting Origin require all
stored proofs. Repeated completed consent POSTs and unavailable resume locators return
a generic, friendly 400 page instructing the user to restart from the application,
without reissuing a code or reflecting a callback URL.
`prompt=consent` requires a new explicit decision. `prompt=none` uses saved consent
only and returns `login_required` or `consent_required` when interaction is needed.
`prompt=login`, also together with `consent`, and `max_age` demand a new sign-in: a session that proved nothing since the
demanded time leads to the sign-in page, or to `login_required` with `prompt=none`. [Ask for a new sign-in](step-up.md)
says what counts and what the application has to check.
Other prompt values, response modes, Request Objects/URIs, resource/
audience overrides, ID-token hints and ACR selection are rejected in this phase.
Unknown extensions and the `claims` parameter are ignored, but known duplicate parameters fail without redirect.

Saved `oauth_grants` belong to one application. An active grant can skip consent only when
it covers all requested registry IDs. Explicit Allow adds exactly those IDs to saved
consent; prior saved authority never enlarges a new code. Cancel permanently completes
the request and returns `access_denied`. Client allow-lists are always maximum authority,
never consent. Configuration changes revoke saved grants under existing client locks.
Client, application, access-rule and scope checks run independently of the saved grant.
The Connected apps console lists the signed-in user's current grants in pages of 50,
showing the exact client, application and delegated scopes. It contains no link to managing
the application. The session-authenticated `/v1/me/oauth/grants` API never accepts a user selector;
the delete route revokes only a grant owned by that user, returning the same 404 for
foreign, unknown and already-revoked IDs. Both responses prohibit caching. Revocation
is permanent and serialized against code redemption and refresh through PostgreSQL
grant row locks. It stops future issuance under that grant, including on other replicas,
but cannot retract a JWT already issued to a resource server. Client, scope and application
configuration management remain separate from this user self-service page.

Issuance generates 256 OS-random bits encoded as unpadded base64url and persists only
SHA-256 in `oauth_authorization_codes`. Code rows bind the exact user, client, application,
grant, redirect, scope IDs/names, PKCE, nonce, issuer/resource audience and
session authentication time. Request completion and code insertion commit together;
a unique request key prevents issuing twice. Composite grant foreign keys and snapshot
validation triggers prevent binding/scope mutation, and consumption is irreversible.
Database timestamps enforce expiry. Defaults are 120 seconds for codes and 600 seconds
for requests, configurable within 1–300 and 1–1800 seconds respectively. Expired requests
and codes are removed by the existing cleanup job after seven days.

`redeem_authorization_code` is a transaction-owned domain helper, not an HTTP endpoint.
It requires the caller's exact public client, redirect and typed verifier,
locks the current application, client and code state, verifies issuer/audience, expiry, unused state,
S256, active user, access rule and current consent/scope edges, then performs a guarded
consumption UPDATE. The token service owns the transaction and commits
consumption and token persistence/issuance together; rollback restores the code after
failed issuance. Two service instances with separate pools can issue/resume/redeem against
the same database. Concurrent committed redemptions have one winner. Confidential client authentication happens before this helper in the transaction-owning token guard; it does not authenticate
clients or issue tokens. Wrong bindings do not consume a valid code. A replay with the right verifier also ends the tokens of the first use; see [Ending access](ending-access.md).

Start, resume and consent share the PostgreSQL-backed IP limiter's independent
`authorize` action and existing auth IP/window settings. Each stored request also uses
a keyed request-locator/browser-digest counter with the existing account/window budget. Counters contain
HMAC tags, not raw locators or IPs; failures return direct 429 and consume no login budget.
Existing trusted-proxy IP extraction policy is unchanged; without sanitized forwarding
headers all traffic shares the existing sentinel bucket. Shared client/application locks
permit independent users to proceed concurrently while excluding management writes.
Race-safe grant insertion and row locks serialize consent only for the relevant grant;
configured transaction-local lock and statement timeouts bound PostgreSQL waits. The
token HTTP adapter applies independent shared IP/client throttling before hashing or redemption.

Unknown/inactive clients, unregistered redirects and malformed requests get a page with status 400 and no Location. Its text is
the same for all of them and repeats nothing that was sent.
After redirect trust is established, supported protocol errors return through that exact
registered URI with `error`, unchanged `state` and configured `iss`. If a parameter was refused, `error_description` names it in a
fixed sentence, without its value. Successful redirects add `code`,
unchanged `state` and RFC 9207 `iss`, preserving the original URI/query bytes. No scopes, user IDs,
nonce or raw metadata are returned. SQL failures return generic direct
500 responses. Diagnostics log only SQLSTATE class under the existing request route/span,
never SQL/error text, parameters, raw codes, verifiers, cookies or submitted authorization
values. Client callback handlers must immediately remove codes from URLs and protect
their own referrers/logs. Proxy/access logs must also exclude sensitive query/Location data.

## OIDC configuration and key lifecycle

`PERMESI_OIDC_ISSUER` / `--oidc-issuer` accepts one explicit canonical HTTPS origin,
without path, trailing slash, userinfo, query or fragment. It has no
default, and Permesi does not start without it. The access tokens of an application carry its own audience,
`<issuer>/apps/<application ID>`, shown in the console and by the API; ID
tokens use the requesting public client ID as `aud`, not this resource audience.
Clap validates values and dispatch validates them again.
The issuer must be the public origin that serves Permesi itself (production:
`https://auth.permesi.com`), not the frontend: every advertised endpoint is derived
from it, and `/authorize` reads the host-only `__Host-permesi_session` cookie set by that
same host. Discovery is therefore at `<issuer>/.well-known/openid-configuration`. TTL settings
are `PERMESI_OAUTH_CODE_TTL_SECONDS` / `--oauth-code-ttl-seconds` and
`PERMESI_OAUTH_REQUEST_TTL_SECONDS` / `--oauth-request-ttl-seconds`.
`PERMESI_OAUTH_LOCK_TIMEOUT_MS` / `--oauth-lock-timeout-ms` defaults to 1000 ms and
accepts 1–10000 ms; transaction-local lock and statement deadlines apply to every
authorization/redemption transaction and credential operation. Existing client writers
apply the statement deadline to ownership/lock coordination and restore the database's
previous statement policy afterwards so bulk consent revocation can finish. Their
individual lock waits retain the configured limit.

`PERMESI_OIDC_SIGNING_KEY` / `--oidc-signing-key` selects a single transit key name,
default `oidc-signing`, under the existing configured OpenBao transit mount. OpenTofu
provisions a distinct nonexportable, nondeletable RSA-2048 key with 30-day automatic
rotation. Runtime reads public key metadata and signs through transit, but cannot rotate, retire or export.
Private key material stays in OpenBao. Startup fails if enabled OAuth cannot load a usable
key. `/.well-known/jwks.json` (the advertised `jwks_uri`; `/jwks.json` is a compatibility
alias with the same cache and refresh limits) converts all retained shared OpenBao public versions to RS256 JWKs and
uses RFC 7638 thumbprints as stable `kid` values. A per-replica single-flight cache absorbs
concurrent reads; it contains only public response data, never authoritative signing or
authorization state. `PERMESI_OIDC_JWKS_CACHE_TTL_SECONDS` / `--oidc-jwks-cache-ttl-seconds`
defaults to 30 seconds, bounded to 1–300. Refresh failures are briefly cached and fail
closed after expiry, never returning stale keys. Positive discovery/JWKS HTTP responses
use the same public max-age; failures remain no-store. Ordinary public metadata does not consume
login or database rate-limit budgets: discovery is static, and the single-flight cache
bounds OpenBao reads to at most one per cache interval on each replica, including failures.
There are no local
signing keys or local authoritative active-version caches. Selecting a different
key/mount requires the corresponding operator-provisioned read policy.

Operators can rotate the transit key using the existing OpenBao management workflow;
old public versions remain published for verification. A new version
[signs only 15 minutes after it was made](oauth-token-exchange.md), and until then the previous one does. Do not
trim/retire previous versions until, counted from the first use of the new one, all signed-token lifetimes and
downstream cache windows expired, including rollback requirements. A [leaked key](ending-access.md#if-the-signing-key-leaks) is the exception:
withdraw it at once. Runtime cannot perform these operations. Each exchange resolves a fresh shared signing
version and derives its matching published kid, then verifies OpenBao's signature locally.
Versions below `min_encryption_version` are skipped, because OpenBao refuses to sign with them. The log of each
server says once which version it uses, and warns when no version may sign yet.
Unknown-kid clients can force a rate-limited fresh JWKS read using `Cache-Control: no-cache`.
See [token exchange](oauth-token-exchange.md) for cache/rotation policy and bounded lifetimes.
Admission-token PASERK keys and internal admin signing keys remain separate trust domains.

### Discovery metadata

The backend serves one metadata document at two public paths:
`/.well-known/openid-configuration` (OpenID Connect Discovery 1.0) and
`/.well-known/oauth-authorization-server` (RFC 8414). The document carries the required
members of both specifications, and RFC 8414 registers the OIDC members it shares, so
both paths return identical JSON. Every URL is derived from the configured issuer: the
handler reads no request header, database, OpenBao or NATS state. Responses are
`application/json` with `Cache-Control: public, max-age=<JWKS cache TTL>`; an
unconfigured issuer returns 503 with `no-store`. Neither path depends on the frontend or
its SPA fallback.

The document advertises only implemented behavior:

- Endpoints: `authorization_endpoint`, `token_endpoint`, `revocation_endpoint`,
  `introspection_endpoint`, `userinfo_endpoint`, and `jwks_uri` at `<issuer>/.well-known/jwks.json`.
- Flows: response type `code`, response mode `query`, PKCE `S256`, and the
  `authorization_code`, `refresh_token` and `client_credentials` grants. The last one is for
  [machines](oauth-token-exchange.md#machines) only. Implicit and hybrid flows are not implemented.
- Signing and subjects: RS256 ID tokens and `public` subjects.
- Client authentication: `client_secret_basic` and `none` (public clients), for both the
  token and revocation endpoints. Introspection takes `client_secret_basic` only.
- Sign-out messages: `backchannel_logout_supported`; see [ending access](ending-access.md).
- Issuer identification: RFC 9207 `iss` on authorization responses.
- Scopes: `openid`, `profile`, `email` and `offline_access`. Application scopes are
  registered per application and are not listed. `address` and `phone` are accepted
  scope names but release no claims, so they are not advertised.
- UserInfo needs a token with `openid`. Another valid token gets 403 `insufficient_scope`, and a
  request without a token gets a plain `Bearer` challenge.
- `prompt`: `none`, `login` and `consent`.
- Claims: `sub`, `iss`, `aud`, `exp`, `iat`, `auth_time` if it is known, `nonce` if the client sent one, `at_hash`, `name`,
  `profile`, `picture`, `website`, `email` and `email_verified`.
- `request`, `request_uri` and `claims` parameters are explicitly unsupported; the first two are
  refused with `request_not_supported` and `request_uri_not_supported`, and `claims` is ignored. There is
  no end-session, registration, device or PAR endpoint.

Permesi is not certified. [OpenID Connect conformance](oidc-conformance.md) has the results of the official test suite
and what is missing.

Verify a deployment with:

```sh
curl -fsS https://auth.permesi.com/.well-known/openid-configuration | jq
curl -fsS https://auth.permesi.com/.well-known/oauth-authorization-server | jq
curl -fsS https://auth.permesi.com/.well-known/jwks.json | jq
```

The first two must be identical and `issuer` must equal `PERMESI_OIDC_ISSUER` exactly.
Every advertised endpoint must answer on that host. The JWKS must contain only public
RSA members (`kty`, `use`, `alg`, `kid`, `n`, `e`).

### Issuer host and migration

Permesi serves the OAuth protocol, console login and management API from one backend
on one host, and that host's origin is the issuer. The hosted deployments use
`https://auth.permesi.com` (production) and `https://auth.permesi.dev` (development),
with the console at `permesi.com` / `permesi.dev`. A self-hosted deployment sets
`PERMESI_OIDC_ISSUER` to its own HTTPS origin; the issuer and every discovery URL derive
from it. The OPAQUE server ID is configured separately and has no default: set
`PERMESI_OPAQUE_SERVER_ID` and `opaque_server_id` in the web app's `config.js` to the same
string, by convention the issuer host.

One host is required because `__Host-permesi_session` and the OAuth browser-binding cookie
are host-only. `/authorize` must see the session created by console login, and the
console resumes authorization at `<API base URL>/authorize/resume`. The web app's
`api_base_url` must therefore equal the issuer. The session cookie is also
`SameSite=Lax`, so the console's credentialed API calls work only when the console and
the issuer are on the same site (for example `permesi.com` and `auth.permesi.com`).
Self-hosted deployments must keep both under one registrable domain. Splitting management and
protocol across hosts would require widening the session cookie's scope, a separate
trust-boundary decision.

Ingress must route every path on the issuer host, including `/.well-known/*`, to the
Permesi backend without path rewriting. It must not send them to the frontend or its
SPA fallback. A previous issuer hostname can remain as a temporary alias to the same
backend; it serves the same routes, but discovery and tokens always name the
configured issuer.

The issuer of a live deployment cannot be changed. The audience of every application contains it and
never changes, so the server refuses to start with another issuer while applications exist, and names
the original one. Choose the final host before creating the first application. Changing it later means
deleting the applications, starting with the new issuer and creating them again: every client gets a new
ID, and everyone has to give consent again.

`PERMESI_OPAQUE_SERVER_ID` is bound into every password registration. Changing it, for example with the
host, invalidates existing passwords, and users must reset them. Frontend and backend must change it in
the same deployment. Passkeys are unaffected because their RP ID follows the frontend origin.

## Confidential-client credentials

Let `C` denote `/v1/applications/{app_id}/clients/{client_id}`. `GET C/secrets` lists current and unexpired retiring
metadata (`id`, `created_at`, `expires_at`). `POST C/secrets` accepts strictly `{}`
and creates an initial credential. `POST C/secrets/rotate` accepts only
`{"current_secret_id":"<uuid>"}`; both issuance routes return 201 with `credential`,
one-time `client_secret`, and optional `previous` metadata. `DELETE C/secrets/{secret_id}`
soft-revokes an owned credential at transaction commit and returns 204, including repeated
revocation. Wrong application/client IDs return 404. All credential responses use `no-store`.

Reads and writes require a full session of an enabled platform operator. Creating and rotating also
need a sign-in within the last ten minutes,
otherwise the answer is 401 `reauthentication_required`; revoking does not, so an emergency
revocation never waits for a password. The service rechecks the operator, the application
and the client inside its transaction. Global user roles provide no
bypass. Public clients cannot receive credentials; disabled clients cannot create or
rotate, but owned records remain revocable. Existing disable/delete operations revoke
all credentials; re-enabling restores none. Mutations reject untrusted browser Origins
and use shared PostgreSQL per-user/client counters with HMAC subjects and the existing
configured account-attempt/window limits. Revocation has an independent counter, so
exhausting issuance/rotation attempts does not block emergency revocation. Client
existence and authorization are checked before consuming counters. These budgets
do not substitute for the independent token-endpoint authentication budgets.

Transaction-scoped PostgreSQL advisory locks coordinate each public client across
replicas: authorization/authentication readers take shared locks and mutations take
exclusive locks before authority row locks. Mutations first resolve immutable ownership
inside the selected application, so the client ID of another application cannot join
an exclusive queue. They reload authority after acquiring the lock. Queued writers prevent new readers from
bypassing revocation. Row locks still protect current authority and the application. Metadata
reads do not lock client or credential rows. A partial unique index permits
one non-revoked current credential; an overlap trigger permits one unexpired retiring
credential. Rotation atomically sets the old deadline and inserts the replacement.
A stale expected ID or another live overlap returns 409 without changing credentials.
Revoke the retiring credential to rotate immediately, or wait for its deadline.
PostgreSQL time determines expiration, not the browser clock. Identity/hash/creation
fields are immutable under updates, revocation cannot be undone by updates, and an
existing deadline may only shorten. New records start live with database-assigned creation
time; the first retirement cannot exceed the 3600-second policy ceiling. Runtime roles
cannot directly delete or truncate credential history, or physically delete its client
and application. Parent-row foreign keys retain their physical-deletion semantics
for privileged maintenance. The [database hardening phase](database-hardening.md)
defines the canonical service-role privileges and their validation status.
These controls do not protect against a compromised schema owner or turn shared
service credentials into authority for one application; handlers must still enforce current
user and operator authorization.

The overlap default is 900 seconds, configurable from 1 to 3600 with
`--oauth-client-secret-grace-seconds` / `PERMESI_OAUTH_CLIENT_SECRET_GRACE_SECONDS`.
Argon2id defaults are 19456 KiB, two iterations and parallelism one, with two hashing
workers. Configure `--oauth-client-secret-memory-kib` (19456–65536),
`--oauth-client-secret-iterations` (2–6), `--oauth-client-secret-parallelism` (1–4),
and `--oauth-client-secret-hash-workers` (1–8); corresponding environment names use
`PERMESI_OAUTH_CLIENT_SECRET_` followed by `MEMORY_KIB`, `ITERATIONS`, `PARALLELISM`,
and `HASH_WORKERS`. Clap and dispatch revalidate bounds even when OIDC is disabled.
Transaction-local lock and whole-statement deadlines reuse `--oauth-lock-timeout-ms`;
SQLSTATE 55P03/57014 return 503 for credential operations and the existing client
patch/delete/redirect/scope writers during coordination. Those writers restore the
database's prior statement policy after taking client authority locks, allowing bulk
consent revocation to finish while individual lock attempts remain bounded. Pool acquisition
is separately bounded by the existing SQLx pool policy. A short transaction rejects inaccessible/stale
states before hashing, releases its locks, and the final mutation reloads authority.
Hashing uses bounded blocking workers;
permits are acquired after database preflight/candidate lookup, immediately before
blocking work, and remain held through cancellation until that worker finishes.
Saturation returns 503 instead of queuing unbounded work. Capacity is local to a replica,
while credential validity and rotation state are exclusively PostgreSQL-backed.

The console shows current/retiring IDs and deadlines, confirms mutations, and provides
one-time copy/disclosure. Dismissal/navigation clears plaintext; browser storage and
URLs contain none. An ambiguous issuance failure refreshes metadata without retrying.
If an unreceived current credential exists, revoke it and create another; the previous
retiring credential retains its original deadline. This explicit recovery does not
recover or silently reissue the lost plaintext.

The internal verification helper returns client/application authentication
proof only. It hashes before taking authority locks, then reloads and share-locks the
active client, application and credential and checks expiration after acquiring locks.
The low-level proof itself carries no transaction lifetime; `/token` wraps authentication
and redemption in a private transaction-owning guard and verifies matching client/application
fields before signing and commit. Direct helper callers must still retain their
transaction until their operation completes. Credentials establish no user consent or scopes.

## Roadmap

See the [controlled beta tracker](https://github.com/permesi/permesi/issues/22) and [open issues](https://github.com/permesi/permesi/issues) for progress and design work.

### Implemented

- **Client & scope management:** Application-owned public and confidential clients, exact redirect URI allow-lists, `<resource>:<action>` API scopes, immutable OIDC system scopes, and confidential-client secret creation/rotation/revocation.
- **Authorization Code + S256 PKCE:** Durable PostgreSQL authorization requests across login/MFA, binding to one application and its audience, minimal consent and saved grants, hashed single-use codes, RFC 9207 `iss` callback parameters, and Connected apps user self-service grant review/revocation (`/v1/me/oauth/grants`).
- **Token exchange & OIDC:** Transactional `POST /token` with OpenBao-signed RS256 access tokens (`at+jwt`) and OIDC ID tokens, `/.well-known/jwks.json` (alias `/jwks.json`) with single-flight caching and forced refresh, accurate OIDC and RFC 8414 discovery, [rotating refresh-token families](oauth-refresh-tokens.md), `POST /revoke` for access tokens and refresh families, [`POST /introspect`](ending-access.md) for applications that must know at once, and header-only `GET`/`POST /userinfo`.
- **Machines:** programs with an identity of their own that get short tokens with [client credentials](oauth-token-exchange.md#machines), separate from people, consents and clients.
- **Shared multi-replica state & governance:** AEAD-sealed PostgreSQL [OPAQUE](opaque-exchanges.md) and [WebAuthn](webauthn-exchanges.md) ceremonies, [MFA lifecycle](mfa-lifecycle.md), [shared admission quotas](authentication-operations.md), [applications with an access rule](applications.md) and [bounded mutation deadlines](mutation-deadlines.md), [database least privilege](database-hardening.md), [account containment](account-containment.md), and the [isolated multi-replica OAuth scenario suite](oauth-scenarios.md) (including `openidconnect-rs` and Better Auth fixtures).

### Planned

- **Additional grant types:** the Device Authorization flow, and `private_key_jwt` as a second way for machines and clients to authenticate.
- **Broader governance & UX:** Administrator grant/family management views and consent history without widening consent.
- **Operations & conformance:** The open differences in [OpenID Connect conformance](oidc-conformance.md), Firefox/Safari browser coverage, multi-host load/fault testing (including PostgreSQL MultiXact churn under shared application locks and fair writer coordination).

## Deliberate deviations from RFC 9700

[Permesi and RFC 9700](rfc9700.md) goes through every requirement. These differ on purpose:

- **Loopback ports match exactly.** Section 4.1.3 wants any port to be accepted for programs on a person's own device. Permesi
  compares the whole address, which is stricter: such a program has to use the port that was registered.
- **Some errors go back to the application before anybody signed in,** for example for an unknown scope. Section 4.11.2 wants
  the sign-in first. Permesi redirects only to the exact address that an operator registered, and never sends a code without a
  sign-in and consent. Applications can show or log their mistake this way. If strangers can ever register
  clients themselves, this has to change first.
- **The sign-in page can load the human check of Cloudflare.** Section 4.2.4 advises against content of third parties. It happens only
  where an operator [turned it on](human-check.md) and somebody is asked. The pages of `/authorize` load nothing.
- **Nobody may put the consent page into a frame.** Section 4.16 suggests a list of allowed sites for each client. Permesi has none
  and forbids it for all.

Two more points are planned: access tokens bound to a key of the client
([#108](https://github.com/permesi/permesi/issues/108)) and client authentication with a key instead of a secret
([#109](https://github.com/permesi/permesi/issues/109)). As a client of other sign-in providers, Permesi
itself still authenticates with a secret, too.

## Operational & Security Trade-Offs

- **Nonce:** [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest) leaves `nonce` optional in the code flow. Permesi requires it with `openid` from public clients. Confidential clients may omit it, because some programs send none and have no setting for it. For them the client secret and the mandatory S256 PKCE protect the code. What they lose is the second link between the ID token and the browser session that started the sign-in, and Permesi doesn't notice if a program forgot it. Send a fresh random nonce for every sign-in if your program can. A fixed one protects nothing.
- **Per-request rate-limit keying:** The authorization request budget keys on both the opaque request ID and the browser-binding digest before HMAC hashing, preventing a leaked locator from exhausting another browser's budget. NAT-heavy deployments should size IP quotas for multi-step start/resume/consent traffic.
- **Reverse-proxy log hygiene:** Consent's `Referrer-Policy: same-origin` preserves incoming query parameters on same-origin POSTs (without carrying authorization codes); configure reverse-proxy access logs to strip query strings and `Referer` headers.
- **Ambiguous commit acknowledgements:** If a connection drops during a credential-issuance or token-exchange `COMMIT`, the server may have committed without delivering the response. Clients must not blindly retry issuance; refresh credential metadata (or start a fresh authorization flow) to reconcile state.
- **Key retirement:** Never trim or retire previous `oidc-signing` versions in OpenBao until all issued token lifetimes, downstream JWKS caches, and rollback windows have elapsed. Count from the first use of the new version, which is `--oidc-signing-key-delay-seconds` (15 minutes) after its creation. Only a [leaked key](ending-access.md#if-the-signing-key-leaks) is withdrawn at once.
- **Application lock contention:** Authorization and redemption take the application row with a `SHARE` lock; sustained overlapping readers can hold back a change to that application until `--application-lock-timeout-ms` returns `503`. Fair coordination remains planned.
