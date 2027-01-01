# Authorization-code token exchange

`POST /token` exchanges an issued authorization code for an OpenBao-signed RS256 access
token and, when `openid` was granted, an OIDC ID token. It also implements
`grant_type=refresh_token` with [hashed rotating families](oauth-refresh-tokens.md) after
explicit offline consent. UserInfo, revocation and [introspection](ending-access.md) are implemented, and
[machines](#machines) get tokens for themselves. This implementation does not claim OIDC certification.

Send `application/x-www-form-urlencoded` with `grant_type`, `code`, the exact original
`redirect_uri` and `code_verifier`. Public clients also send their public `client_id`.
Confidential clients authenticate with HTTP Basic: form-encode the client ID and
secret separately, join them with a colon, and standard-base64 encode the result,
as specified by [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3.1).
A repeated nonempty body ID must match the Basic ID. Empty parameters are absent;
unrecognized extensions are ignored as RFC 6749 requires.
Duplicate parameters, multiple authentication headers, ambiguous encoding, scope on code exchange,
are rejected. Unimplemented resource/audience extensions are ignored;
the audience of the client's application always applies. Ignored extensions never affect
the code's saved authority. Session cookies and internal Principal permissions confer no token authority.
S256 remains mandatory for both client types; neither secrets nor rotation bypass PKCE.
Each client has one registered way to authenticate, `oauth_clients.auth_method`: `none` for a public
client and `client_secret_basic` for a confidential one. `/token`, `/revoke` and `/introspect` first
determine what a request presented and compare it with that, before any secret is checked. No other
way is tried afterwards. A difference is `invalid_client`, and the log names the client, the presented
and the expected method. A secret (`client_secret`) or a signed assertion (`client_assertion`) in the
form is no method of any client: `invalid_client`, without looking the client up. Two ways in one
request are an `invalid_request`.
Native/back-channel clients use this endpoint independently of browser sessions. Browser
cross-origin access follows the existing configured CORS boundary; no wildcard is added.

The service owns one PostgreSQL transaction from current client authentication through
redemption, signing, hash-only receipt insertion and commit. Current/retiring secret
verification is bounded Argon2id, followed by shared client, credential and application locks
and an expiration check. The code redeemer locks its hash row, verifies exact client,
redirect, S256, expiry, unused state, configured issuer/audience, active user,
the application and its access rule, original grant, current user authorization revision and scope edges. The HTTP form never selects
the application. Those locks remain held through signing and commit, coordinating
with management revocation and lifecycle changes across replicas. A private transaction
guard prevents detaching or substituting authentication proofs.

Only committed tokens enter the response. Signing, deadline or receipt failures before
commit roll back consumption. A disconnected or timed-out COMMIT can have succeeded
without returning a response; retry then fails as `invalid_grant` and the client must
start a new authorization. Redeeming a consumed code again, by the same authenticated client
with the matching redirect and PKCE verifier, revokes the refresh token family that the first
redemption created and commits that before answering `invalid_grant`. The code may have been
stolen; a client that sends the same exchange twice loses its refresh token too, and has to
start a new authorization. Without both matches nothing is revoked, so a leaked code alone
cannot end somebody's access. This needs the stored code, which cleanup deletes seven days after
it expires; a later repeat is refused but revokes nothing. While signing is unavailable the
endpoint answers 503 before it looks at the code, so a repeat has to arrive again afterwards.
Access tokens already issued stay valid until they expire. Codes and unique issuance receipts prevent a second winner,
including concurrent exchanges on different processes. PostgreSQL stores SHA-256 code
and token hashes, receipt JTI/context and bounded timestamps, never bearer plaintext.
The runtime role can read/insert receipts but cannot update/delete/truncate them.
Redirect retirement does not erase receipts. Normal APIs revoke grants and soft-delete
resources, so receipts and refresh history outlive them until they expire. Only
[deleting the account](account-deletion.md) takes them along: without a receipt, UserInfo and refresh refuse the token. Privileged
maintenance cleanup removes expired receipts seven days after the later of their
access-token and ID-token expiry. No process-local map, filesystem or sticky session
supplies authority.

Access tokens follow the [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) shape:
`typ=at+jwt`, fixed `alg=RS256`, public `kid`, `iss`, user `sub`, resource `aud`, `iat`,
`exp`, random `jti`, public `client_id`, exact space-delimited granted `scope`, and one
`application_id` and `grant_id`. `principal_kind` is `user`: a person acts. Resource servers must verify the
signature, fixed algorithm/type, exact issuer/resource audience, `principal_kind`, expiry, application
context and required delegated scopes. These JWTs never authenticate internal Permesi
management APIs. They contain pseudonymous identifiers, not profile/email attributes.

ID tokens use `typ=JWT`, the public client ID as audience, bound user/issuer, issued/expiration
times, `auth_time`, the exact nonce if the client sent one, and the RS256 `at_hash` of the
returned access token, following [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html).
`auth_time` says when the person first proved something to Permesi in this sign-in. **It can be missing**: for people who came in with a
provider only, and for sessions from before the upgrade that brought it. With a `max_age` that was met it is always there; see
[Ask for a new sign-in](step-up.md). Access tokens don't have it. Permesi accepts an access token with `auth_time` or `acr` only if
its receipt says the same, so that a later version can add them while both run.

ID tokens are absent when `openid` was not granted. `GET` or `POST /userinfo` accepts a
header-carried access token whose exact SHA-256 hash matches a committed issuance
receipt. Permesi also verifies the fixed RS256 access-token signature, issuer, audience,
type, lifetime against the database clock and every authority claim against the receipt
before disclosure, so replica clock skew cannot reject freshly issued tokens.
That receipt records the scopes and credential revision actually issued, including narrowed refresh
exchanges; its current user, credential revision, grant, client, application and access rule must still
be active. The response always contains the ID token's public `sub` and adds current
`name` only for `profile`, and current `email`/`email_verified` only for `email`. Address
and phone claims are not stored and are omitted. Query/form bearer credentials and ID
tokens are rejected; responses are `no-store`. Resource servers
still validate signed JWTs independently until expiry. Access and identity
audiences/types are distinct and must not be substituted for each other.

Each exchange fetches shared OpenBao metadata afresh, selects an explicit current
RSA-2048 version, derives its published thumbprint `kid`, asks transit to sign with
SHA-256/PKCS#1 v1.5, and locally verifies every returned signature/version. It never
uses a cached active signing version or exports private keys. Signing reads never write
the public JWKS cache, so delayed metadata cannot replace a newer refresh. Ordinary JWKS reads
retain the bounded public cache and advertise only the snapshot's remaining lifetime.
New key versions are published before use, because a gateway such as Envoy keeps the published keys for
minutes and refuses a token whose key it doesn't know. Issuers sign with the newest version that is older
than `PERMESI_OIDC_SIGNING_KEY_DELAY_SECONDS` / `--oidc-signing-key-delay-seconds`: 900 seconds by default, at
least the JWKS TTL and at most a day. When there is none, because the older versions were withdrawn, they sign
with the oldest one that is older than the JWKS TTL, and with none before that. Keep the previous version
enabled during the delay, use the same two settings on all issuer replicas, and synchronize their clocks with
OpenBao. Keys that applications and gateways cache longer than the delay need a longer one. On an unknown kid, clients can request the advertised `jwks_uri` (`/.well-known/jwks.json`, or its `/jwks.json` alias)
with `Cache-Control: no-cache` or `max-age=0`; that forces a fresh read under a separate
shared `jwks_refresh` IP budget. Directive names are case-insensitive; repeated header
fields and quoted zero are accepted. Retained old versions verify already-issued tokens.
Runtime OpenBao policy adds signing permission only; rotation/export/retirement remain
operator actions. Apply the repository policy/schema updates before deploying this
binary, using the existing operator workflow; repository tests change only fresh stacks.

Each replica resolves signing metadata before checking out the exchange transaction.
Actual signing still runs inside the transaction so a refusal preserves the original
code or refresh token. With two or more connections per replica, concurrent exchanges
use at most the pool capacity minus one. The remaining connection is available to
other database operations. A single-connection pool can run one exchange at a time.
An exhausted exchange budget returns OAuth `temporarily_unavailable`.

Discovery advertises `/token`, `/revoke`, `client_secret_basic` and public `none`,
the authorization-code and refresh-token grants, and S256. Trusted authorization responses, including errors,
also carry the configured `iss`; clients must validate it alongside unchanged state,
as specified by [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html). Untrusted
redirects still receive direct errors. Registrations containing reserved response query
keys (`code`, `state`, `error`, `error_description`, `error_uri`, `iss`), including
encoded equivalents, are rejected; pre-existing conflicting rows fail authorization
directly without redirecting. Response parameters never carry application/scopes/user
metadata. Treat duplicate callback protocol parameters as invalid and remove code/state
from client URLs promptly; application/proxy logs must exclude bearer material.

All token responses are `no-store` with `Pragma: no-cache` and no Location. Errors
use value-free OAuth JSON. Invalid grants/requests return 400; failed Basic authentication
returns 401 with a Basic challenge; shared budget exhaustion returns 429; unavailable
exchange dependencies return 503. PostgreSQL/HMAC IP and client/IP-pair budgets
apply to the independent `token_exchange` action before hashing/signing. The form is read once,
before the budgets, and a form that is complete but malformed is charged to its network as well. A body
above the general limit, one that arrives too slowly and one that finds no free reader are refused
before, without a charge. Token budgets
are independently configured, preserving login policy. A known client ID cannot exhaust
all users' allowance across other IPs. Missing IPs share a sentinel; the existing trusted
proxy boundary must sanitize forwarding headers. Storage failures fail closed. Every 429 has `Retry-After`. No automatic exchange
retry is performed.

## Machines

A [machine](applications.md#machines) asks for a token for itself with the client credentials grant of
[RFC 6749, 4.4](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4). Its ID is the client ID:

```sh
printf 'user = "%s:%s"\n' "$MACHINE_ID" "$(cat permesi-secret)" |
  curl --config - \
  --data grant_type=client_credentials \
  --data-urlencode scope=metrics:write \
  https://auth.example.com/token
```

The secret is in a file that only the program can read. It reaches curl through its input, because other people on the
computer can read the arguments of a program.

```json
{"access_token": "…", "token_type": "Bearer", "expires_in": 274, "scope": "metrics:write"}
```

There is no refresh token and no ID token: the program asks again before the end. Each token lives up to a
fifth shorter than the setting, so that programs which started together don't come back together. The
claims are those of an access token with these differences:

| Claim | Value |
| --- | --- |
| `sub` | `machine_` and the ID of the machine. No person has such an ID |
| `client_id` | The ID of the machine |
| `principal_kind` | `machine` |
| `grant_id` | Missing, because nobody consented |

`scope` is required. A machine gets exactly the scopes that it asks for, or `invalid_scope` when one of
them isn't assigned to it.

| Answer | When |
| --- | --- |
| `401 invalid_client` | Unknown machine, a wrong, ended or expired secret, a stopped machine, a paused application. The answer doesn't say which. The log names the machine and the reason, but says nothing about an ID that no machine has or a secret of the wrong form |
| `400 unauthorized_client` | A client of people asks for this grant |
| `400 invalid_scope` | No scope, one that isn't assigned, or a protocol scope such as `openid` |
| `400 invalid_request` | An input of another grant, or two ways to authenticate |
| `400 invalid_client` | The secret is in the form. Only the `Authorization` header is accepted |
| `429 temporarily_unavailable` | A budget is used up; `Retry-After` has the seconds |
| `503 temporarily_unavailable` | PostgreSQL or OpenBao doesn't answer, or no version of the signing key [may sign yet](ending-access.md#if-the-signing-key-leaks) |

Each step protects the next:

1. The form is read, and its grant chooses the budgets. A secret in the form is refused from memory, up to
   128 a second for each replica and an eighth of that for one network.
2. The network has 16 requests a second at each replica, or 32 at once after a pause, and 1,200 a minute at all of them
   together, apart from those of people behind the same address. Each replica
   answers four machines at a time and at most 128 a second.
3. The ID of the secret finds its record, and its SHA-256 is compared in constant time. The secret has 256
   random bits, so a slow hash would protect nothing.
4. Only then the machine's own budget is charged, 60 a minute, so a stranger can't use it up.
5. The token is signed without holding a database connection.
6. One short transaction locks the application, the machine, the secret and the scopes, checks all of them
   again and stores a receipt with the hash of the token. After its commit the token leaves the server.

The budget of step 2 belongs to an address and the one of a replica to all machines. Somebody at the same address
can use up the first without a secret, and many addresses together the second. People keep their own shares. A
limit in front of Permesi, such as one for each address in the proxy, helps against both.

Therefore no token is issued after the answer to stopping a machine, ending a secret, taking a scope away or
pausing the application. The network that used the secret is noted afterwards, for operators.

## Settings

Runtime settings are clap-defined and revalidated at dispatch:

| Environment variable / CLI flag | Default | Bounds |
| --- | --- | --- |
| `PERMESI_OAUTH_TOKEN_RATE_WINDOW_SECONDS` / `--oauth-token-rate-window-seconds` | 60 s | 1–3600 s |
| `PERMESI_OAUTH_TOKEN_RATE_IP_ATTEMPTS` / `--oauth-token-rate-ip-attempts` | 120 | 1–100000 |
| `PERMESI_OAUTH_TOKEN_RATE_CLIENT_IP_ATTEMPTS` / `--oauth-token-rate-client-ip-attempts` | 30 | 1–100000 |
| `PERMESI_OAUTH_INTROSPECTION_RATE_ATTEMPTS` / `--oauth-introspection-rate-attempts` | 6000 | 1–1000000 |
| `PERMESI_OAUTH_MACHINE_TOKEN_RATE_IP_ATTEMPTS` / `--oauth-machine-token-rate-ip-attempts` | 1200 | 1–1000000 |
| `PERMESI_OAUTH_MACHINE_TOKEN_RATE_ATTEMPTS` / `--oauth-machine-token-rate-attempts` | 60 | 1–100000 |
| `PERMESI_OAUTH_MACHINE_TOKEN_TTL_SECONDS` / `--oauth-machine-token-ttl-seconds` | 300 s | 60–900 s |
| `PERMESI_MAX_MACHINES_PER_APPLICATION` / `--max-machines-per-application` | 5000 | 1–25000 |
| `PERMESI_OAUTH_ACCESS_TOKEN_TTL_SECONDS` / `--oauth-access-token-ttl-seconds` | 300 s | 1–3600 s |
| `PERMESI_OIDC_ID_TOKEN_TTL_SECONDS` / `--oidc-id-token-ttl-seconds` | 300 s | 1–3600 s |
| `PERMESI_OAUTH_TOKEN_TIMEOUT_MS` / `--oauth-token-timeout-ms` | 5000 ms | 1–30000 ms |
| `PERMESI_OAUTH_TOKEN_MAX_BODY_BYTES` / `--oauth-token-max-body-bytes` | 8192 bytes | 1024–65536 bytes |

The attempts count for each `PERMESI_OAUTH_TOKEN_RATE_WINDOW_SECONDS`, also those of machines: with a longer window
the numbers have to grow too.

The existing explicit issuer/resource audience, code TTL, lock timeout, credential
policy and JWKS TTL remain applicable. All replicas must use the same deployment
policy. A resource that checks only the signature accepts a JWT until it expires, whatever happened since.
[Ending access](ending-access.md) describes what ends a token and how a resource asks about it. Keep short lifetimes and
retain verification keys through token lifetimes, downstream caches and rollback windows.

## Testing

Run `just oauth-scenario-build`, then `target/debug/permesi-oauth-scenario --suite token`
for the disposable real-service checks. See [scenario coverage](oauth-scenarios.md)
for HTTP/SQL/browser distinctions, artifacts and cleanup. Unit and router tests additionally
exercise deadline/signing rollback, expired codes, lost application access, wrong bindings,
claim verification and concurrent single-use issuance with real PostgreSQL and OpenBao.
