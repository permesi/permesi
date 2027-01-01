# Password and MFA session lifecycle

Password rotation replaces the OPAQUE registration record and revokes all full,
MFA bootstrap and MFA challenge sessions in one PostgreSQL transaction. It removes
that user's pending OPAQUE/WebAuthn proofs and unconfirmed TOTP enrollments. It also
revokes [refresh families](oauth-refresh-tokens.md) and advances the authorization revision
so older codes cannot issue fresh delegated authority. Permanent
confirmed TOTP credentials, passkeys and hardware keys remain registered. Recovery
codes and MFA policy remain unchanged; a fresh primary login still must satisfy MFA.
The password finish route rechecks the exact full session, expiry and recent-authentication
time after admission verification and identity/session lock waits. Rotation and revocation
use that same guarded connection, so a stale principal snapshot cannot change the password
after logout, recovery or another rotation.

## Flow and concurrency

Factor completion rechecks the exact original cookie and active user inside a bounded
transaction. The guard locks the user before the original session, using `FOR NO KEY
UPDATE` to serialize lifecycle writers while permitting foreign-key checks. Password
rotation takes the same user writer lock. If factor completion wins, rotation revokes
its newly issued authority; if rotation wins, completion rejects the removed cookie.
Expired, missing, foreign-user and wrong-kind sessions never elevate. Expiry and attempts are checked
in a statement after the one that locks the session, so a session that expires during the wait is refused too. Bootstrap
cookies authorize enrollment only in `required_unenrolled` state. Completion removes
all bootstrap rows; a second
old bootstrap cannot replace or add a factor after that transition.

Everything that signs in, ends sessions or deletes an account takes its locks in one order:

1. Accounts, in the order of their IDs. Who deletes their own account takes the lock for the deletion right here. A sign-in
   adds the owner of the session it replaces, with a lock that only a deletion waits for.
2. Full sessions.
3. Limited sessions, those for an enrollment first.

Two cases differ, and neither holds anybody up for good. Completing a limited session holds it while it ends the full one it
replaces. A sign-in looks at the limited session that its browser had, but doesn't keep it locked. The module comment of
`authority_guard.rs` says why this is enough.

TOTP enrollment/verification, hardware-key enrollment/verification and recovery use
this guard. A TOTP code is accepted once (RFC 6238 section 5.2): each credential stores
the highest time step it has accepted, enrollment included, and a correct code for that
step or an earlier one is refused like a wrong one. Successful factor completion consumes the exact original cookie and commits
replacement authority before returning `Set-Cookie`. Recovery consumes its code, changes
MFA to required enrollment, revokes full/challenge/older bootstrap sessions and issues only a limited
bootstrap session in the same transaction. Recovery likewise revokes refresh families
and advances the user revision. Recovery batch regeneration and factor/passkey
mutation also recheck current authority under lifecycle locks. Recovery codes belong to the account and not to
one factor: with an authenticator app or a security key the owner can make them, and removing the app keeps
them while a security key is left. Internal roles/scopes
remain server-resolved and never become delegated OAuth scopes.
Recovery batch regeneration and TOTP disabling recheck recent authentication from the
locked session row. Full-session TOTP and hardware-key enrollment/deletion use the same
ten-minute policy; required-enrollment bootstrap sessions remain usable only while MFA
is unenrolled. Passkey registration and deletion check recency before issuing options
and again under the current-session lock before persisting credentials. A stale full
session must reauthenticate or sign in again. Storage failures and password/passkey MFA-state
failures return generic 503 without publishing partial authority or new recovery codes.

"Recent" means that this session proved a password or passkey of the account itself. The time
is kept in `user_sessions.local_auth_at`. Confirming a password or passkey inside Permesi moves only this time:
nobody signed in, so what applications learn about the sign-in stays. A session whose first factor was confirmed by an outside provider has no such time
and is refused like an old one until the password is entered, or a passkey is used
(`/v1/auth/passkey/reauth/start` and `/finish`). The one exception is the first passkey of an account that has neither: see
[Accounts without a password](sign-in-providers.md#accounts-without-a-password). It also can't set up a required second
factor or use a recovery code: whoever does that decides who can sign in from then on. The bootstrap and challenge sessions carry
this fact, so neither a second factor nor a recovery code changes it, and a session that replaces another
after enrollment keeps the times and the end of the old one, and its cookie lives no longer.

Separately, `proved_at` says when the person first proved something to Permesi in this sign-in: a password, passkey, code,
security key or recovery code that the account had before. It is the time of the password and not of the code after it. It is read
from the database before the proof is checked, so it can be a moment too early but never too late. A
provider alone leaves it empty, and so does a factor that is set up right after it; a code or security key after a provider
fills it. Limited sessions carry it. It is empty for sessions from before the upgrade that brought it, because their time isn't known. Applications get it as `auth_time`, and [a demanded sign-in](step-up.md) is compared with it.

A new sign-in ends the full session whose cookie the browser sent, even if it belongs to another account: the cookie is
overwritten, so nobody could use or end that session any more. With a second factor this happens when the factor is accepted,
and the limited session remembers which session it replaces, for as long as it can be completed. Operators open the admin pages again after it. Other browsers stay
signed in. If a request is using the old session at that moment, the sign-in waits for it, but it spends at most half a
second altogether on that session. After that it fails, with 503 or back on the sign-in page after a provider, and the old session is as before.
A sign-in that still needs the second factor doesn't wait for it. If it waits for something else for too long, it fails in the same
way, and the person starts again with the first factor.

If a browser finishes two sign-ins at the same moment, both new sessions exist and the browser keeps only the cookie that arrives
last. The other session stays until it expires or its owner ends it under **Security**. Permesi can't tell which cookie won, and
ending the session that was stored first could end the one the browser uses.

A limited session whose cookie was overwritten isn't ended either, and **Security** doesn't list it. It opens nothing without the
second factor or its setup, and it ends by itself: when its time is over (5 minutes for a code and 10 for an
enrollment), when its attempts are used up, when an enrollment is completed (only those for an enrollment), or with everything else when the person signs
out everywhere, changes the password or uses a recovery code, and when an operator suspends them or signs them out.

No guarded path acquires another connection from its own pool. TOTP state/audit changes
use the guard's connection. WebAuthn proof state is consumed before opening the guard;
passkey login verifies against current locked credentials and resolves MFA on that same
connection. Hardware-key finish rechecks/locks the current credential before issuing a
session. Enrollment persists the key, MFA state and audit together. Storage/commit failures
publish no replacement cookie. Rejected TOTP proofs commit their failure audit and challenge attempt,
while retaining the original session and never publishing replacement authority. An already confirmed TOTP credential is rejected as a new
enrollment: a known credential identifier and arbitrary code cannot stand in for proof.

These changes intentionally replace the original cookie after enrollment, including
full-session enrollment. Callers must adopt the returned cookie before subsequent API
requests. Hardware-key bootstrap enrollment now returns the replacement full cookie,
matching TOTP enrollment. Failed/canceled transactions roll back authority and protected
factor changes. Single-use WebAuthn references remain consumed even if subsequent SQL
fails, so clients must restart that ceremony.

## Validation boundaries

Real PostgreSQL tests cover both password/elevation ordering, full/limited revocation,
exact-session consumption, rollback, pending ceremony cleanup and wrong-kind rejection.
Real RSA HTTP hardware-key flows register on A and finish on B, replace bootstrap and
challenge cookies, reject replay/rotation and work with a one-connection issuance pool.
OpenBao/PostgreSQL TOTP tests cover replacement cookies, revoked enrollment/verification/
recovery routes, removed pending TOTP credentials and the confirmed-credential bypass
regression. Existing MFA deletion/state tests stay enabled.

Run `cargo test --locked -p permesi mfa_lifecycle --lib`,
`cargo test --locked -p permesi password_lifecycle --lib`,
`cargo test --locked -p permesi webauthn_http --lib` and
`cargo test --locked -p permesi mfa::integration_tests --lib`.
Broader browser MFA/account-switching scenarios and multi-host fault/load tests remain
tracked separately.

Successful enrollment preserves other existing full sessions. Recovery retains registered
factors while requiring enrollment again, allowing a recovered user to explicitly replace
or remove them. Shared account/IP budgets limit enrollment and verification requests.
Every primary-login MFA challenge also carries its own PostgreSQL failure count and
issuance-time limit, default five and configurable from 1 to 20 with
`--mfa-challenge-max-attempts` / `PERMESI_MFA_CHALLENGE_MAX_ATTEMPTS`. Invalid TOTP,
recovery and hardware-key finish proofs share that count, including malformed JSON and
recovery codes. At the limit, the response has `mfa_challenge_exhausted` and the cookie
can no longer elevate on any replica; the Web console asks the user to sign in again and
routes a reloaded, unresolvable challenge back to login.
Missing dependencies return 503 without spending an attempt. This counter does not
replace the independent account/IP budgets. Deploy the schema before this version and
finish replacing old replicas before relying on terminal lockout: old binaries do not
read the new counter columns.

## Lock after many wrong authenticator codes

An authenticator code has six digits, so somebody who knows the password could guess it with enough
attempts. The limits above start again with every sign-in or window. Wrong codes are therefore also
counted on the authenticator itself, over all sign-ins, until a right one is entered:

| Wrong codes in a row | Codes are refused for |
| --- | --- |
| 10 | 1 hour |
| 20 | 4 hours |
| 30, and every 10 after that | 24 hours |

While locked, the answer is `429` with `Retry-After` even for the right code, and the console shows
the countdown. Attempts during a lock don't count and don't extend it. A guesser gets about ten
codes a day.

Only somebody who has the password or a connected [account at a provider](sign-in-providers.md) can cause this
lock. The owner can still sign in with a security key or a recovery code, and should change the password
or disconnect the provider; the activity shows which one was used. Setting up a new authenticator starts
without a lock.
