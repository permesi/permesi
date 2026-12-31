# Platform-operator designation

Platform-operator designation is separate from global user roles
and delegated OAuth scopes. It includes managing every [application](applications.md). An active, mailbox-verified account can be
designated through the user-detail console. The API requires an enabled operator's
exact full session with authentication in the last ten minutes. The console uses
the existing OPAQUE password reauthentication flow and asks the operator to type
the target email before submitting. Session cookies authorize these mutations across
Permesi replicas; an admin elevation is not required and adds nothing to them.
The console shows the requester, reason and request time for pending approvals,
and lets the actor choose a fixed audit reason; it does not accept free-form
incident text.
Admin elevation, the step-up that opens the dashboard settings, is recorded in PostgreSQL
against the exact session. Every replica reads the same record, and it is deleted with the
session.

`POST /v1/users/{id}/operator/request-enable` records a pending request with a
fixed audit reason; it grants no authority. A different enabled operator approves
it through `POST /v1/users/{id}/operator/enable`. Requests expire after the same
ten-minute recent-authentication window and cannot be taken over while current.
The only exception lets the sole bootstrap operator explicitly approve the first
new second operator, while there has only ever been one designation; an operator who
deleted their account still counts. Once a
second designation exists, every later approval needs a different enabled
operator, including restoration of a disabled designation. If only one enabled
operator remains, recovery needs a separately audited administrative procedure;
the API does not silently reopen the bootstrap exception. Rejected attempts do
not create success audit events. Keep at least three enabled operators before
incident response so disabling one still leaves two people for later approvals.

`POST /v1/users/{id}/operator/disable` removes another operator's designation
immediately. Self-action and disabling the last enabled operator are rejected.
Disable and enable rotate the designation's token revision and remove the target's
full/limited sessions and unfinished OPAQUE/WebAuthn exchanges. A fresh login is
required after approval. Every admin elevation binds the operator's current
revision. Settings access rechecks it against PostgreSQL, so an elevation
from before disable cannot revive after re-enablement. Infrastructure access
also checks that the operator account is currently active, so suspension blocks an
otherwise valid elevation. Account status transitions rotate the revision,
preventing old elevations from reviving after reactivation. Global roles
and saved OAuth grants are untouched by designation changes.

## The first operator

Two ways lead to the first operator, and only while nobody ever ran this instance. The history
counts, so deleting the only operator does not open them again.

- Somebody with an OpenBao token of the operator policy enters it at `/console/admin/claim`.
- The infrastructure operator makes a one-time link for one person, who needs no OpenBao token.

To hand an instance over with a link:

1. Choose the person's email address. Their account may exist already or be created later.
2. Run the command with a database login that may make links:

   ```bash
   PERMESI_OPERATOR_LINK_DSN='postgres://...' permesi operator-link \
     --email alice@example.com --frontend-base-url https://example.com
   ```

   It prints the link once. The link works for 24 hours, or for `--valid-hours` from 1 to 168.
3. Give the person the link. The link alone is useless: it also takes an account with that
   confirmed address and a passkey. Whoever has both the link and the mailbox can use it, though,
   so a page that needs another sign-in is the safest place for it. When you email it, keep
   `--valid-hours` short and ask the person another way to confirm that they are in. Somebody else
   was faster if the page refuses the link and the instance already has an operator; replace the
   instance then, while it is still empty.
4. The person signs in with that address, adds a passkey under **Security**, opens the link and
   confirms with the passkey. Somebody who has no account signs up first; sign-up must be open then.
5. Together name at least two more operators soon, as described above.

The code stands behind the `#` of the link, so no server or proxy sees it in an address. The page
moves it into memory and clears the address bar before anything else. PostgreSQL keeps only its
SHA-256 hash, the address and the end. A new link ends the one before. One transaction checks the
code, the confirmed address, the session and the passkey, names the operator, trusts exactly that
passkey, spends the link and opens the admin pages. A refusal changes nothing and does not say
which condition failed.

The service's own database login cannot make a link; `create_operator_link` refuses it. Give the
command a login that can do nothing else:

```sql
CREATE ROLE permesi_operator_link LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE permesi TO permesi_operator_link;
GRANT USAGE ON SCHEMA public TO permesi_operator_link;
GRANT EXECUTE ON FUNCTION create_operator_link(BYTEA,TEXT,INTEGER) TO permesi_operator_link;
```

On the development stack, `just operator-link alice@example.test` does all of step 2.

### In Kubernetes

Run the command once as a Job, with the image of the version you deployed. It needs the database only: no
OpenBao login and none of the server's settings.

1. Create the login above, and keep its connection string in a Secret of its own. The database usually needs
   verified TLS; mount its CA too when that is a private one, and name the file as `sslrootcert`:

   ```bash
   kubectl -n permesi create secret generic permesi-operator-link \
     --from-literal=dsn='postgres://permesi_operator_link:...@postgres.example.com/permesi?sslmode=verify-full'
   ```

2. Apply the Job. Choose the version and the addresses. A network policy that limits who may reach the database
   has to allow this pod.

   ```yaml
   apiVersion: batch/v1
   kind: Job
   metadata:
     name: permesi-operator-link
     namespace: permesi
   spec:
     backoffLimit: 0
     ttlSecondsAfterFinished: 600
     template:
       spec:
         restartPolicy: Never
         automountServiceAccountToken: false
         containers:
           - name: operator-link
             image: ghcr.io/permesi/permesi:VERSION
             args:
               - operator-link
               - --email=alice@example.com
               - --frontend-base-url=https://example.com
               - --valid-hours=1
             env:
               - name: PERMESI_OPERATOR_LINK_DSN
                 valueFrom:
                   secretKeyRef:
                     name: permesi-operator-link
                     key: dsn
             securityContext:
               allowPrivilegeEscalation: false
               readOnlyRootFilesystem: true
               capabilities:
                 drop: [ALL]
   ```

3. Read the link with `kubectl -n permesi logs job/permesi-operator-link`. It is now in the log of the pod, and
   in your log collection if you have one. That is why the link should end soon.
4. Delete the Job and the Secret, and drop the login: no other link can be made once an operator exists.

## Opening the admin pages with a passkey

An operator with a trusted passkey opens the admin pages with it instead of an OpenBao token, for
ten minutes at most and only for that session. A passkey can be added with a recent password, so
having one is not enough: only a trusted one counts. The link above trusts one, and every operator can
make their own passkey trusted. Naming operators, applications and sign-in providers need no admin
elevation.

To use your passkey instead of a token from now on:

1. Add a passkey under **Account > Security**, if you have none.
2. Open `/console/admin/claim` and enter an OpenBao token.
3. Tick **Use my passkey from now on**, choose **Elevate** and confirm with the passkey.

Next time, **Use passkey** on the same page is enough. To end it, choose **Stop** next to the passkey under
**Account > Security**. That works for the last trusted passkey too, because an OpenBao token always opens the
pages again. The passkey still signs you in.

`POST /v1/auth/admin/passkey/trust` checks the token with OpenBao and the passkey in the same request. An admin
page that is already open does not count, so a trusted passkey can never make another one trusted. Only an
enabled operator can do it, and only for a passkey of their own.
`DELETE /v1/me/webauthn/credentials/{credential_id}/trust` ends it and needs a password or passkey used within
the last ten minutes. Both are kept in the audit history, as `trust_passkey` and `untrust_passkey`, and the owner
gets a mail. If the mail cannot be queued, the passkey is not made trusted; ending the trust
works anyway. An account whose address is not confirmed gets no mail.

`POST /v1/auth/admin/passkey/start` gives the session a challenge that counts once, and
`POST /v1/auth/admin/passkey/elevate` takes the answer. User verification is required. The
elevation remembers its passkey: when the passkey is removed or no longer trusted, the pages close.
An operator cannot remove the last passkey that opens them without ending its trust first. The limits on attempts are the same as
for OpenBao tokens. The audit history keeps with each `bootstrap` and `elevate` whether an OpenBao
token, the link or a passkey was used.

## Admin elevation

`POST /v1/auth/admin/elevate` takes an OpenBao token carrying the operator policy
from an enabled operator's full session. The token is validated with OpenBao on every
call and never stored. On success Permesi writes one row for that session in
`platform_operator_elevations` and returns only its expiry.

The live dashboard stays open when elevation ends. Anyone holding an operator's session cookie
can read `GET /v1/auth/admin/infra` until the session ends or the operator loses access.
This read grants no ability to change anything. Each request checks the active account, live
full session and enabled operator designation in PostgreSQL. A missing, expired or limited
session or an inactive account gets 401. A user without an enabled designation gets 403,
regardless of role. A failed lookup gets 503. Reading status never updates session activity,
extends the session or renews an elevation.

The `admission_key_ids` in that status list the public IDs of the Genesis keys Permesi accepts, so an
operator can compare them with the active key in `/paserk.json` of Genesis. It is `null`
while Permesi accepts no keys, including when all keys were withdrawn. Permesi reads
them from OpenBao and never asks Genesis.

Reading or changing [registration with email](registration-security.md#registration-with-email),
the [human check](human-check.md) or the [user image switch](public-identity.md#turning-all-user-images-off) requires
a current elevation, as does [removing one account's image](public-identity.md#removing-one-accounts-image).
Changes recheck elevation under the identity and session locks.

The elevation lasts no longer than `--platform-admin-ttl-seconds` (1 to 46800, default
43200), the remaining life of the OpenBao token, or the session. The OpenBao bound is
a deadline fixed on the database clock before the token is looked up, less one second
for OpenBao's rounding, so time spent waiting for OpenBao or for a lock shortens the
elevation and never extends it; a token with a second or less left grants nothing.
It belongs to one session: another session of the same user is not elevated, and
logout, session replacement, a password change, containment and session cleanup delete
it with the session. The row is written under the same identity and session locks as
every lifecycle change, after the OpenBao call, so a session that ended while OpenBao
was answering gets no elevation. Elevating again replaces the row; step-ups that
overlap on one session are applied in the order they commit, each backed by its own
valid OpenBao token. Responses of the `/v1/auth/admin` routes carry
`Cache-Control: no-store`.

Each elevation or bootstrap attempt is reserved in `admin_attempts` before OpenBao is
asked: three per user and ten per address in ten minutes, and a fifteen-minute
cooldown after three in a row that did not succeed. The limits are checked and the
attempt reserved in one transaction under a lock for the user and one for the
address, so requests that arrive together cannot all be admitted. Once reserved, an
attempt is committed and counts as a failure until it is marked otherwise, so a
request that OpenBao or storage fails afterwards still uses up that attempt. A
successful elevation marks its attempt in the same transaction that writes the grant:
the grant and its success mark are recorded together or not at all. A failure of
OpenBao or of storage answers `503`. A reservation that cannot be completed, because
the attempt log cannot be read or written, answers `429`: a limit that cannot be
checked is treated as reached. A request that fails creates or replaces no grant,
unless the failure was the loss of the commit's acknowledgement; an earlier grant of
the same session that is still live keeps authorizing. A successful status read says nothing
about whether the session is elevated.

The actor/target identities are locked in UUID order, and a bounded PostgreSQL
transaction rechecks the exact session and enabled operator record after waiting.
A designation advisory lock serializes the sole-operator exception and last-operator
rule across replicas. The request, designation transition, session/proof retirement
and append-only audit event commit atomically. `platform_operator_audit_log` records
the actor, target, operation, fixed reason, approver/requester binding and database
time. The initial bootstrap is audited in the same table. The runtime role can
insert audit rows but cannot update or delete them.

Every elevation is recorded there too, as `elevate`. The elevation itself disappears with its
session and the log of attempts after a day; this record stays.

Any enabled operator can [sign everybody out](ending-access.md#sign-everybody-out) in an emergency.
It needs a password or passkey proof of the last two minutes instead of ten, because a stolen
operator session could otherwise interrupt everybody.

An account suspension still does not silently change its operator designation.
Incident responders should disable a compromised operator separately before account
reactivation. Suspension clears any pending designation request involving the
account. A resource that validates OAuth access JWTs offline accepts issued ones until they
expire; see [Ending access](ending-access.md). Operator designation does not itself confer any
delegated OAuth scope.

## Traffic and authentication diagnostics

**Admin Dashboard** and **Traffic & Limits** open with an enabled operator's full session.
Both use `GET /v1/auth/admin/infra` so the status and history come from the same
replica. Recent attempts count bootstrap and elevation reservations made in the
last hour. A reservation starts with its failure flag set. It remains set until
the operation commits successfully, so the failure count also includes attempts
still in progress. See [metrics](metrics.md#traffic-in-the-admin-console).

**Test authentication flow** on **Admin Dashboard** asks Genesis for a real token first. The check then sends a fresh login admission in the
`X-Permesi-Zero-Token` header of an empty `POST /v1/auth/admin/flow-check`. The
same offline verifier used by real sign-in returns accepted, rejected, or
unavailable when the verifier has no usable keys. A missing header is rejected.
The endpoint also runs a bounded PostgreSQL query and an OpenBao health probe, and names the
replica that answered.
It leaves the token usable, creates no sign-in, and makes no database changes.
Each replica accepts up to three checks per operator per minute and runs one at a
time. A refused check returns HTTP 429 with `Retry-After`.

## Request limits

1. Elevate in the console and open **Traffic & Limits**. **Request limits** shows the deployment
   default and the rate in use on the replica that answers.
2. Enter a public or protocol rate between 64 and 1024 requests per second or
   choose the deployment default. A save applies both fields together and
   appends the actor and change time to the database audit. The API reports the
   timestamp and keeps the actor's identity in the audit table. When another operator changed
   the limits after the page read them, the save is refused with `409` and the page shows the
   new numbers.
3. Allow a few seconds for the other replicas to pick up the change. A restart
   restores the stored policy. To undo the change, save the deployment defaults.

The public budget serves signup, recovery and other browser authentication work.
The protocol budget covers OIDC and OAuth routes and their session checks. A
small bounded fallback gives sign-in traffic a path through a reduced budget.
A distributed flood can still exhaust a shared pool of requests, the fallback or
another dependency. The usual network and account protections apply throughout.
See [request limit configuration](../services/permesi/README.md#request-limits).

## Testing

Runtime-role PostgreSQL and HTTP tests cover distinct-operator approvals, the
one-time bootstrap exception, the one-time link and its refusals, passkey elevation, trusting a passkey and ending that, request expiry, replay, concurrent approval,
cross-replica state, rollback, exact recent-session checks, fixed audit reasons,
and suspension token retirement.
