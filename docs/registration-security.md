# Registration and verification security

Public registration creates a pending identity, not an authenticated principal.
Activating it takes both a valid email-verification capability and the signup
binding held by the browser that registered.
A Genesis admission token authenticates the admission contract; it does not prove
that a caller is human, owns an email address, passed KYC or owns another resource.

This policy addresses synthetic signup and verification-boundary abuse. In the
incident pattern that motivated it, synthetic accounts were followed by application
code trusting self-declared asset ownership and accepting stale business actions.
Those application decisions require independent enforcement even when every account
has a verified email address. No private incident addresses or customer data are
needed to reproduce the IAM abuse cases.

## Admission tokens

**One admission token pays for one mail.** Finishing a signup, asking for the verification mail again and asking
for a password reset each use up the token they came with, whether or not a mail goes out. Permesi stores the ID of
the token (`jti`) and when it expires, nothing else, in the transaction that queues the mail. Of two requests with
the same token one succeeds, also on different replicas; the other one sends nothing and gets the answer for an invalid token: 400 for signup, 403 for a reset, and the usual silent 204 for
another verification mail. It uses up no allowance of the mailbox, unless both arrive at the same moment. If the transaction fails, the token can be used again. If the database cannot say whether
a token was used, the answer is 503. The IDs are deleted every hour and by the daily cleanup job, once the token
expired. Every other step only verifies the token; signing in has a single-use exchange of its own.

**An admission token fits only what it was requested for.** The web app names the step when it asks Genesis for a
token (`/token?client_id=<uuid>&purpose=signup`), and Genesis signs it into the token as the claim `purpose`:

| Purpose | Accepted for |
|---|---|
| `signup` | registering, confirming an address, asking for the verification mail again |
| `login` | signing in with a password, a passkey or an identity provider |
| `reset` | asking for a password reset and finishing it |
| `account` | signing in again, changing the password, adding or removing a passkey |
| `limit` | asking for a higher limit for a network |

A token for another purpose, or without one, gets the same answer as an invalid one and is not used up. Genesis
refuses a request that names no purpose (`400`). The caller chooses the purpose,
so it proves nothing about them; it keeps tokens collected for one step from being spent on another one.

Genesis and the web app name the purpose since 0.7.3, and it is required since 0.7.4. When you come from an older
version, replace Genesis, Permesi and the web app together while visitors are kept out, as in
[Upgrading the database](../SETUP.md#upgrading-the-database). A page that was opened before has to be reloaded once.
A program of your own that asks Genesis for tokens has to send the `purpose` of the step it uses the token for.
Never put a Genesis before 0.7.3 in front of this version.

## Signup admission

`--signup-mode` (`PERMESI_SIGNUP_MODE`) defaults to `public`. `restricted` requires
one or more `--signup-allowed-domain` values (`PERMESI_SIGNUP_ALLOWED_DOMAINS`,
comma-separated); matching is exact and does not include subdomains implicitly.
`closed` denies new registrations while existing accounts retain their login flow. A
[sign-in provider](sign-in-providers.md#let-people-in-without-registering) that is open to anyone
follows the same mode for new accounts; people whom an operator listed come in regardless. The
policy also covers signups that are not confirmed yet: closing or restricting registration
stops their activation and resends with the same generic answers, and cancels confirmation
mail that is still queued. Password resets are not affected. A link that was already mailed
works again if registration reopens before it expires; after a cancelled mail the person has to
ask for a new one.
Allow-list settings outside restricted mode fail startup rather than being ignored.
All replicas must use the same policy.

`--signup-refused-domain` (`PERMESI_SIGNUP_REFUSED_DOMAINS`, comma-separated, empty by default)
refuses new registrations for these domains and everything below them, so `throwaway.example`
also covers `mx.throwaway.example`. Use it while a wave of signups names one mail service. Like a
closed registration it answers 403 at signup, sends no confirmation mail and stops the activation
of pending signups, while accounts that are already active keep signing in and resetting their
password. Permesi ships no list of its own, and a refused domain that is also allowed or a
development domain fails startup.

When you close or restrict registration or refuse a domain, stop or replace every running replica:
one that still runs with the old policy can go on accepting signups and sending queued mail.

Reserved/example namespaces are rejected by default, including `example.com`,
`example.net`, `example.org`, `.example`, `.test`, `.invalid`, `.localhost` and
`.local`, with their subdomains. Matching respects DNS label boundaries:
`sub.example.com` is reserved, while `notexample.com` and
`example.com.attacker.tld` are not classified as reserved. This classification
is not a reputation judgment about other domains. See
[IANA example domains](https://www.iana.org/help/example-domains) and
[RFC 2606](https://www.rfc-editor.org/rfc/rfc2606.html).

Signup, resend and recovery use the SMTP envelope parser before creating a verifier
or inserting a message. The delivery policy validates DNS labels,
rejects trailing dots and address literals, and bounds the normalized email to 255 bytes. International domain names must use ASCII
A-labels. Existing OPAQUE email normalization and login identifiers are unchanged;
new registration eligibility does not disable existing users. Both signup endpoints
apply policy independently, including a direct finish request, and persistence checks
it again before inserting a user. Disallowed registration returns generic 403;
malformed protocol requests retain 400. Accepted and existing-user signup responses
remain indistinguishable. Browser-supplied status, roles and verification claims
are rejected, and registration never creates an entry of an application or delegated consent.

For isolated development only, `--signup-development-domain example.test`
(`PERMESI_SIGNUP_DEVELOPMENT_DOMAINS`) permits that exact reserved domain and limits
delivery to exactly the listed domains while any exception is set. Exceptions must be
reserved domains. Together with the loopback capture transport under
[Email delivery](#local-capture) this is the only sandbox; production defaults never
infer exceptions from environment names or debug builds.

The existing PostgreSQL IP/account request budgets still apply: defaults are 100
requests per IP/action and 10 per account/action per 600 seconds. Signup start and
finish both count, and signup start also counts as a
[password attempt](authentication-operations.md#password-attempts-on-one-account). Configure these through `--auth-rate-limit-*`; trusted transport
handling is described in [authentication operations](authentication-operations.md).

Two daily ceilings bound the mail that signups and resends can cause. One client network may
cause 200 per day (`--signup-mails-per-network-day`, `PERMESI_SIGNUP_MAILS_PER_NETWORK_DAY`)
counted by `/48` for IPv6, and one mailbox may get 20 (`--signup-mails-per-mailbox-day`,
`PERMESI_SIGNUP_MAILS_PER_MAILBOX_DAY`). A day starts with the first request counted. Requests
count before the account is looked up, whether or not they lead to a mail; otherwise the answer
would show which addresses are registered. Many people behind one address, such as an office or a mobile carrier, share the network's
limit; raise it before an event where they all sign up. Over a limit, signup answers 429, and a resend answers
204 as always and sends nothing. For counting only, a mailbox is the
address without its `+tag` and, at Gmail, without dots, so variants of one address share a
budget while each can still register. A repeated signup within the resend cooldown keeps the
link that was already mailed and sends nothing new. Behind a proxy that is not configured as
[trusted](authentication-operations.md#transport-trust), every visitor counts as one network,
so configure that before opening registration.

These controls constrain request volume, not the number of distinct people, and do
not guarantee availability against distributed automation. The optional
[human check](human-check.md) makes automation more expensive. Signup analytics remain a separate
roadmap item.

An account whose address was never confirmed is deleted 30 days after signup, once its last
link has been expired for a week. It never had a session, and the address can sign up again.
The daily `cleanup_expired_tokens()` job does this; without that job nothing is deleted.

### Registration with email

**Registration with email** is on by default. To accept new accounts only through
[sign-in providers](sign-in-providers.md#let-people-in-without-registering), follow these steps.

1. Enable a provider and let new people in through it. Check that the people you want to admit
   can use it.
2. Elevate your session and open **Admin Dashboard**. Choose **Turn off registration with email**
   and confirm. Permesi checks the provider settings again and refuses the change with HTTP 409
   (`no_provider_for_new_people`) if no provider qualifies.
3. To reopen email registration, turn it on in the same place. Removing the last provider never
   reopens it. While it is off and no provider lets new people in, nobody new can join.

All replicas share the switch. While it is off, nobody can start or finish an email signup,
activate a pending account or request another confirmation mail. The worker cancels waiting
confirmations when it checks them. It cannot recall mail already handed to the relay. Existing
accounts can still sign in and reset passwords. Turning the switch on leaves
`PERMESI_SIGNUP_MODE` and domain restrictions in force.

Elevated operators read and change the switch with `GET` and `PUT` on
`/v1/auth/admin/email-registration`. The public `GET /v1/auth/settings` reports whether email
registration is available under both the switch and the server mode. Each signup request still
has to pass the server's checks.

### When fake signups arrive

Scripts that register `name1`, `name2` and so on are the most common abuse of a public signup.
The mail they cause can cost money, and bounces and complaints can make a mail provider pause the
whole account, so watch these and set alerts for them:

- `permesi_email_events_total{purpose="verify_email",event="enqueued"}` rising far above the
  number of people who confirm, and `permesi_email_pending_depth` or `permesi_email_retained_depth`
  growing towards the caps.
- The bounce and complaint rates your mail provider reports. Permesi cannot see them: the relay
  accepts a message before it bounces.

Then act in this order, on every replica:

1. If the addresses share a mail service, refuse it with `--signup-refused-domain`.
2. If they come from few networks, find them under Network Limits in the console, block those at the
   proxy and lower `--signup-mails-per-network-day`.
3. If they come from many networks, set the [human check](human-check.md) to Always in the console.
4. If a sign-in provider lets new people in, turn off [registration with email](#registration-with-email)
   to stop email signups and confirmation mail while keeping provider signups available.
5. If that is not enough and they use many domains, set `--signup-mode closed` until the wave
   ends. Existing accounts keep working, and queued confirmation mail is cancelled. Permesi never
   closes registration by itself, because an attacker could then trigger that on purpose.

No limit here stops somebody who controls many networks and many real mailboxes.

### Human check

Permesi can ask visitors to pass Cloudflare Turnstile, or let their browser solve a puzzle, before they sign up, resend a verification link
or request a password reset. It is off until you set up one of them, and signing in
never needs it. [Human check](human-check.md) explains how to turn it on and what it does.

## Signup binding

Anyone can start a signup for an address they do not control, and the mailed link
only proves that whoever opens it reads that mailbox. If the link alone activated
the account, the first registrant would choose the password that the mailbox owner
turns on by clicking. Optional mailbox password reset applies only to active,
verified accounts; it does not authorize a pending signup. Two rules protect activation.

A signup for an address whose account is still pending replaces that account's
registration record, retires its outstanding links and queued verification mail,
and issues a fresh link. Within the resend cooldown a link that was already mailed stays
live instead, and activates only in the browser of the latest signup. An unverified record carries no authority, so squatting on
an address does not block its owner. Accounts that are active or disabled are never
touched, and the response stays the same generic 201 in every case.

Signup finish also sets an `HttpOnly` cookie, `__Host-permesi_signup`, derived with a keyed
MAC from the pending account and its exact registration record. Verification
activates the account only when the link arrives with that cookie, compared in
constant time under the user lock. A link opened in any other browser answers 409,
consumes nothing and stays usable in the right one. The cookie activates nothing
without the mailed link, stops matching as soon as the record is replaced, expires
with the link and is cleared on activation. An address that cannot be registered
gets a cookie of the same shape, derived under another key and just as stable when the
same upload is repeated, so the response does not reveal that the address is taken. Nothing is stored for the binding; every replica derives it from
the shared OPAQUE seed.

The consequence for users is that the verification link must be opened in the
browser used to sign up. Someone who opens it elsewhere is told to open it there or
sign up again, which replaces the pending record and sends a new link. An attacker
who keeps re-registering a victim's address can delay that signup, bounded by the
per-address signup limit, but cannot activate a password of their own.

## Atomic verification and bounded coordination

Verification first resolves the token's account, then locks that user row before
mutating token state. Only `pending_verification` may become `active`. Disabled
accounts remain disabled, expired/replayed capabilities fail closed and successful
activation retires every sibling link. Database wall-clock time is checked after
lock acquisition, so waiting cannot extend a link's validity. The token table holds
only the hash; the sealed outbox necessarily holds the link for delivery,
and only until then: a row that is delivered or abandoned has its payload erased
in the statement that records the outcome.
Neither is a public account-management interface.

Resend takes the same user-first lock before checking status/cooldown and enqueueing.
Concurrent replicas therefore cannot both pass the same cooldown. These are short
per-user row locks; unrelated accounts do not join a global signup lock. OPAQUE
computation and external network calls are outside the protected transactions.

`--auth-registration-timeout-ms` (`PERMESI_AUTH_REGISTRATION_TIMEOUT_MS`) defaults
to 1000 ms and accepts 1–10000 ms. It bounds the complete signup/verification/resend
persistence phase, including pool acquisition and commit. Transaction-local lock and
statement deadlines provide an additional bound. Cancellation before commit drops
and rolls back the tracked transaction. As with any networked database, losing a
commit acknowledgement can leave a valid committed result despite a 503 response;
it cannot undo an accepted commit. Verification retries never reactivate users or
reuse consumed capabilities; after an uncertain verification result, try signing in.
Signup retries for a pending address replace its record; for any other existing
account they retain the opaque conflict response. Storage/deadline failure
returns generic 503 without
SQL details; resend retains opaque 204 for ordinary unknown-account/cooldown cases, and answers
429 only when its [network is blocked](authentication-operations.md#networks-that-keep-going-over-the-limit).

## Security notices

The owner of an account gets a mail when a passkey starts or stops opening the admin pages, and when a sign-in
provider is connected or disconnected. It says what changed and links to **Account > Security**. It is queued in
the transaction of the change, and a change that adds something is refused with 503 when the queue has no place.
Ending something always works: if its mail cannot be queued, that is logged as an error and the change goes on.
Ending all sessions or suspending the account does not stop a notice; changing the address does. An account
without a confirmed address gets none. These changes need a recent password or passkey, and the limit on changes
of sign-in methods bounds the number of mails.

## Email delivery

Signup, resend and reset requests write their mail to one sealed outbox row in the
same PostgreSQL transaction that creates the account state and the one-time link. A
worker in each replica sends it afterwards, so a relay outage never fails the
request and never loses the original link. The worker has one sender for verification mail, one
for password resets and one for security notices, each with its own relay connection, so a flood of signups
does not delay the others. The relay's own rate and connection limits still apply to all together: allow at
least three connections per replica. Mail settings are required: there is no
default relay and no delivery mode to switch.

| Option | Environment variable | Notes |
| --- | --- | --- |
| `--smtp-host` | `PERMESI_SMTP_HOST` | Required |
| `--smtp-port` | `PERMESI_SMTP_PORT` | Required |
| `--smtp-from` | `PERMESI_SMTP_FROM` | Required sender mailbox with a valid domain |
| `--smtp-tls` | `PERMESI_SMTP_TLS` | Required: `implicit`, `starttls` or `none` (local capture only) |
| `--smtp-ca-pem-file` | `PERMESI_SMTP_CA_PEM_FILE` | Optional PEM bundle containing at least one certificate, added to the public roots |
| `--smtp-credential-source` | `PERMESI_SMTP_CREDENTIAL_SOURCE` | `none` (default) or `openbao` |
| `--smtp-timeout-seconds` | `PERMESI_SMTP_TIMEOUT_SECONDS` | `10` (1 to 300) |
| `--email-lease-seconds` | `PERMESI_EMAIL_LEASE_SECONDS` | `60` (5 to 600) |
| `--email-outbox-pending-cap` | `PERMESI_EMAIL_OUTBOX_PENDING_CAP` | `10000` (2 to 20000) |
| `--email-outbox-retained-cap` | `PERMESI_EMAIL_OUTBOX_RETAINED_CAP` | `20000` (2 to 20000, at least the pending cap) |

The lease must exceed the send deadline plus two database phase budgets
(`--auth-registration-timeout-ms`) plus one second. The first replica to start fixes
the two caps in PostgreSQL; a replica configured with different values refuses to
start, so set them identically everywhere. Each pending or terminal message occupies
a retained slot until purge: one day after it becomes terminal for verification mail,
seven days for password resets and security notices. At the
default cap, even a healthy relay can exhaust admission after 16,000 signups in a day.
The daily limit per network keeps one network far below that. One account keeps at most four finished messages: when
another one finishes, the oldest goes, so repeated requests for the same address cannot fill the
queue. Messages that finish at the same moment can briefly leave more; the worker's regular
maintenance removes them. Signup and verification mail may use four fifths of each cap; the last fifth
is kept for password resets and security notices, which only go to verified accounts, so a flood of signups
cannot stop people from recovering theirs. Monitor `permesi_email_retained_depth` against
`permesi_email_retained_capacity` as well as pending depth. The worker flags (poll interval, batch
size, backoff) are listed in the [service README](../services/permesi/README.md#email-outbox-worker-flags).

Normal QA uses owned local fixtures. The separately authorized
[operator SMTP smoke](smtp-external-smoke.md) sends one synthetic message to check external
relay acceptance, not inbox delivery.

### TLS, credentials and keys

Choose `implicit` TLS or mandatory `starttls` and set the port your relay documents.
The relay's certificate chain and host name are always verified against the public
roots plus the optional CA file. There is no option to skip verification and no
fallback to plaintext after a failed STARTTLS.

With `--smtp-credential-source openbao` the worker reads the KV v2 record `smtp`
(fields `username` and `password`) from the same KV mount as the configuration
secret, using its own OpenBao identity, once at startup. Credentials are used only
after TLS is verified and never travel on a command line or in an environment
variable. The sealing key ring is a separate record, `email-outbox`, holding
`active_kid` and a `keys` map of 1 to 32 base64 keys of 32 bytes each; the OPAQUE
seed is not reused. Grant the workload read access to those two records and nothing
broader.

Startup validates the settings, the CA file, the key ring, the credentials and the
capacity policy, and it never contacts the relay. Invalid or missing input stops
the process before it listens. A valid configuration with a relay that is down,
refuses connections or fails TLS still starts: readiness, login and every other
route are unaffected, and mail waits in the outbox (see
[email delivery metrics](authentication-operations.md#email-delivery-metrics)).

### Local capture

`--smtp-tls none` is accepted only together with `--smtp-allow-local-plaintext=true`,
a literal loopback IP as host, at least one `--signup-development-domain`, no CA
file and no credential source. It exists for private capture in development.
`just mailpit` starts a capture-only Mailpit (SMTP `127.0.0.1:1025`, UI and API
`http://127.0.0.1:8025`), and `just start` points the services at it. Mailpit only
keeps captured messages until its retention limit or restart. Inspect messages in the UI
or through the REST API under `/api/v1/`. Native metrics are available at `/metrics`.
`just dev-start-infra` starts this same sink. Use `just mailpit-stop` and
`just mailpit-restart` for its lifecycle. These recipes check the checkout label,
image, capture configuration and loopback port bindings before acting on a container
ID. If an older or different checkout owns the name, inspect the container and
stop it from its owning environment. The shipped sink never forwards messages.
`just signup-verify-url <recipient>` opens the newest verification message for an
exact synthetic recipient in the Mailpit UI. Follow the link in the browser that
started the signup, because activation needs that browser (see
[Signup binding](#signup-binding)).

### Retry, leases and expiry

The pending index orders jobs by the later of their retry time and any lease expiry.
Each poll uses the database statement's start time to bound the index scan, including
when every remaining job is deferred or already leased. Reapplying the schema builds
this index before removing the former retry-time index.

A worker claims one due row with `SKIP LOCKED`, stamps a random lease with an
expiry, and commits before any network call. It then re-checks on the database
clock that the link is still live, submits the stored message, and records the
result with a compare-and-set on its own live lease. No lock or pooled connection
is held during SMTP. A late result from a stale worker cannot overwrite a newer
claim, and a crashed worker's lease expires so another replica takes the row.

The worker reuses one healthy relay connection per replica. If an idle socket loses
its first MAIL reply or reports 421, the worker opens one replacement within the same
submission deadline. Once MAIL is confirmed, a transport failure goes through durable
settlement. A disconnect after DATA can leave relay acceptance unknown.

Retryable failures move the due time with exponential backoff and jitter. Each retry
reuses the original one-time token, expiry and Message-ID until the capability expires,
is consumed, or is revoked. Greeting, sender, TLS and AUTH policy refusals remain
retryable so an operator can repair the configuration. A network timeout before DATA
cannot have submitted content. A timeout while sending content or waiting for the
final reply can leave submission ambiguous.

The worker records `smtp_rejected` on a permanent refusal of this specific envelope:
RCPT replies 550, 551, 553 or 554, a 554 refusal of DATA, or a final 5xx after the
body. The transition releases the pending slot and erases the payload without
changing the account or pausing other mail. RCPT 552 can mean a legacy transient
recipient limit and remains retryable. The worker ignores forwarding suggestions.
Operators can correct relay policy before a user requests a new message.
[SMTP reply semantics (RFC 5321)](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.5)

### Relay acceptance is not inbox delivery

A job counts as done when the relay returns a positive final reply to `DATA`,
recorded as `smtp_accepted`. That says nothing about the inbox, a spam folder or a
later bounce. Acceptance and the PostgreSQL acknowledgement cannot be one atomic
step, so a crash or lost reply between them can send the message again with the same
Message-ID. Delivery is at least once while the link stays single-use. Mailbox
control is established only when the link is actually used.

### Sealing, retention and rotation

The stored link is XChaCha20-Poly1305 ciphertext authenticated against the
recipient, purpose, token, expiry and Message-ID, so a reader of the database alone
cannot recover it. A terminal row (`smtp_accepted`, `smtp_rejected`, `expired` or `cancelled`) loses
its payload and key id in the statement that records the outcome. PostgreSQL retains
the recipient address, account ID, Message-ID and outcome until the terminal row is
purged: after one day for verification mail, seven days for password resets and security notices. Restrict read access to this personal data. Backups, WAL
and replicas may still hold earlier ciphertext and recipient metadata.

Rotate in two rollouts. First add the reader key to `keys` on every replica while
keeping the old `active_kid`. Once all replicas can read both keys, switch `active_kid`
and roll again. Retire the old reader only after all old writers have stopped and no
pending rows reference its key id. Every key in the ring is validated at startup. A job whose key id is missing is retried until
it expires instead of being dropped. Destroying a key makes ciphertext sealed under
it permanently unreadable, backups included, and strands unexpired jobs under that
key until they expire.

### Message links

Each message is `multipart/alternative` with matching text and HTML links of the form
`<base>/verify-email#token=...` or `<base>/reset-password#token=...`. Browsers never send the
fragment to a server, so a scanner that only fetches the URL never sees the token. The
page reads and clears it, and activation needs an explicit click that POSTs from the original
browser; nothing posts automatically. Turn off open and click tracking for this
sender at the relay: rewriting the link breaks the fragment and hands the one-time
capability to a third party.

`--frontend-base-url` is an exact HTTPS origin plus an optional prefix of slash
separated segments made of letters, digits, `-`, `.`, `_` or `~`, with no trailing
slash. Only link composition uses the prefix. CORS and OAuth origin checks keep using
the bare origin, so a prefix never widens what the origin allows. The
bundled frontend, in its OCI image (`nginx.conf`) and as a Cloudflare Pages
deployment (`_redirects`), answers exactly `/console/verify-email` and
`/console/reset-password` with a `308` to `/verify-email` and `/reset-password` on the
same origin; the browser keeps the fragment. Use `https://<host>/console` as the base
to rely on them. A self-hosted front door with another prefix, for example `/mail`,
needs the same two exact rules and nothing broader:

```nginx
location = /mail/verify-email   { absolute_redirect off; return 308 /verify-email; }
location = /mail/reset-password { absolute_redirect off; return 308 /reset-password; }
```

On Pages the equivalent lines are `/mail/verify-email /verify-email 308` and
`/mail/reset-password /reset-password 308`. Do not use wildcard or pattern redirects
and do not add the prefix to the registered OAuth redirect URIs.

## Setting up

Provision the schema as described in [SETUP](../SETUP.md),
write the `email-outbox` key ring and the optional `smtp` record to OpenBao, and
start every replica with identical mail settings.

## Application responsibilities

Consuming APIs must validate access-token signature, algorithm, issuer, audience,
type and expiration, then enforce the current operation's resource authority.
An ID token is not an API access token, a client allow-list is not user consent, and
email or browser-submitted metadata must not become ownership or administrator
permissions. Internal Permesi permissions remain separate from OAuth scopes.

OIDC `email_verified` records affirmative verification of email control, not KYC,
proof of human identity or ownership of an external asset. It remains derived from
server state and disclosed only under the existing `email` scope. See
[OIDC standard claims](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims).
Business APIs must independently enforce ownership proofs, limits, current status,
operation expiry and replay protection; public endpoints need their own narrowly
scoped authorization policy. A human check and verified mail do not replace those checks.

Offline signature verification alone cannot observe a newly disabled account or
revoked grant. Applications can [ask Permesi](ending-access.md) whether a token still
counts. High-risk consumers must choose an authoritative current-state check rather than assuming
that possession of any valid JWT proves ongoing eligibility. The current access
and ID tokens do not carry an email-verification claim; applications needing it
must use the existing authenticated, scoped UserInfo response and bind its subject
to the authenticated user. Missing verification information must not be treated as
verified. Permesi does not issue a KYC or asset-ownership claim.

## Testing and limits

PostgreSQL/HTTP integration tests in `services/permesi` cover reserved-domain denial, signup admission modes, pending-record replacement and the browser binding (a link never activates a record registered from another browser), disabled-account activation rejection, single-connection verification under rate limits, outbox lease claim/acknowledgement, and local TLS SMTP peers (certificate rejection, mandatory STARTTLS, and stalls). The isolated multi-replica scenario `authentication.registration_policy` exercises reserved-domain rejection, cross-replica verification with the binding (and its refusal without it), replay denial, and disabled-account protection.

External mail provider deliverability, DNS authentication records (SPF/DKIM/DMARC), and production SMTP tuning are operator responsibilities. The recipes that qualify mail delivery are listed in [CI and testing](ci-and-testing.md#email-qualification).

## Incident containment

Password reset is off by default. To enable it, set `PERMESI_PASSWORD_RESET_ENABLED=true`.
The TTL (`PERMESI_PASSWORD_RESET_TTL_SECONDS`) defaults to 900 seconds and accepts 60–3600.
The cooldown (`PERMESI_PASSWORD_RESET_COOLDOWN_SECONDS`) defaults to 60 seconds and must be
1–600 and shorter than the TTL; it spaces out new links after one was used or could not be
delivered. Set the same policy on every replica.

Two daily limits bound the mail that reset requests can cause. One client network may ask 200
times per day (`--password-reset-mails-per-network-day`,
`PERMESI_PASSWORD_RESET_MAILS_PER_NETWORK_DAY`), counted by `/48` for IPv6, and 10 times for one
mailbox (`--password-reset-mails-per-mailbox-day`,
`PERMESI_PASSWORD_RESET_MAILS_PER_MAILBOX_DAY`). The second limit is also per network: strangers
elsewhere cannot use up the owner's requests. Requests count whether or not the address belongs to
an account, and over a limit the answer is the same empty 204. From many networks together, one
account gets at most one new link per link lifetime, 96 a day with the defaults, as long as nobody
uses the links and they can be delivered.

`GET /v1/auth/settings` is public and tells the console whether reset is offered. It
describes the deployment and never an account. With reset off, the sign-in page has no
"Forgot password?" link and `/forgot-password` says to contact the operator. If the console
cannot read the setting, `/forgot-password` offers to check again instead of showing the
form, and sign-in is not affected. A server without this route (`404`) predates the setting,
so the console offers the form as before.

The three POSTs under `/v1/auth/opaque/password-reset/` require Genesis admission.
`request` accepts an email; an empty 204 does not confirm account existence or delivery. It answers
429 with `Retry-After` only when the whole network is blocked, whatever the address.
Only an active verified account receives a link, addressed to its stored mailbox.
The fragment carries a single-use capability, not an account identifier. While a mailed link still
works, further requests change nothing and send nothing, because anyone can ask for any address
and could otherwise keep replacing the owner's link. A new link is sent once the earlier one was
used or expired, or when the relay refused its mail at the first attempt. Reset start has its own limit per account, so
someone else's sign-in attempts cannot make the mailed link useless; over it the answer is 429. Missing or rejected admission on an enabled reset endpoint returns
403 before the server checks the mailed token. The browser keeps the link in memory for
a retry with fresh admission within its original lifetime. `start` takes the token and OPAQUE
registration request; only an authorized start returns `registration_response` and
the canonical `client_identifier` in a `no-store` response. Use those identifier bytes
with the configured OPAQUE server identifier to complete registration. `finish` takes
the same token and the registration record. Do not log or persist the token or response.

A successful finish clears the session cookie and revokes existing sessions, pending
proofs, unfinished MFA enrollments and refresh authority. It does not sign the user
in, remove enrolled factors, change their MFA requirement, or regenerate recovery
codes. Sign in with the new password and complete ordinary MFA. Offline JWT
verification cannot observe the rotation: already-issued access tokens can remain
acceptable to offline consumers until their existing expiry.

The [operator account lifecycle](account-containment.md) complements registration
prevention with auditable suspension and explicit recovery. It revokes durable
session/delegated authority across replicas without letting old verification or
login proofs reactivate an account. Immediate rejection of already-issued access
JWTs at offline resource servers remains separately planned.
