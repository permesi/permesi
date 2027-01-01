# Sign-in activity

Permesi records who signed in, how, from which address and country, and with what result. The records live in
`sign_in_activity` and are shown in the console.

## What is recorded

| Kind | When | Methods |
| --- | --- | --- |
| `login` | A login succeeded, was refused, or was started and never completed | `password`, `passkey`, `totp`, `security_key`, `recovery_code`, `provider:<name>` such as `provider:google` |
| `provider_connected`, `provider_disconnected` | The owner connected or disconnected a [sign-in provider](sign-in-providers.md) | `provider:<name>` |
| `app_sign_in` | An application received an authorization code; includes its application | `existing_session`, or `new_session` when the login happened after this request began, in this tab or another |
| `password_reset` | A reset link was used to set a new password | `email_link` |
| `session_ended` | One action ended one or more sessions | `user`, `operator`, `password_change`, `recovery_code`, `system` |
| `app_access_revoked` | An application's saved access, or tokens that were still valid, were revoked. One action is one record for each affected account | `user`, `operator`, `application` (it was paused or deleted, its access rule or a person's entry changed, its client was disabled, deleted or given other redirects or scopes, or the client revoked its own token), `password_change`, `recovery_code`, `system` |

A `login` has one of four outcomes:

- `success`: a full session was issued.
- `second_factor_required`: the password, passkey, provider or recovery code was right, and a second factor
  must still be verified or set up. If no later `success` follows, someone knew the first factor
  and got no further.
- `failed`: the server refused a passkey, one-time code, security key or recovery code, or an account at a
  provider that nobody connected or whose owner is suspended.
- `incomplete`: a password login was started and the password was never proven. With OPAQUE the
  browser finds out by itself that a password is wrong and stops, so the server cannot tell a
  wrong password from a closed tab. Each attempt is counted when it starts and cleared when the
  password is proven, so a count of 0 means that every password was right, not that every login
  finished. An attempt also stays counted if the server fails before it can finish the login.

Requests refused by a rate limit, a missing admission token or the limit on pending logins are not
recorded. Sessions that simply expire are not recorded, and neither is each refresh of an
application's token.

## What is never recorded

Records hold no email address, password, token, authorization code or link. A
password attempt on an unknown, suspended or unverified account has no `user_id`. Known and unknown accounts run the same statement and get the
same response, so the record does not reveal whether an account exists.

An operator's address is not stored on the account they acted on. The address comes from the
trusted proxy setting, and the country from a header that proxy sends; without one it stays empty. Both are described in [authentication operations](authentication-operations.md#transport-trust).

## Who can read it

| Reader | Page | API | What they see |
| --- | --- | --- | --- |
| Any user | Account → Security → Recent activity | `GET /v1/me/activity` | Everything recorded about their own account |
| Platform operator | Admin → Sign-in Activity | `GET /v1/admin/activity` | Every record on the platform |

An application's **Activity** link opens the operator list filtered by that application.

Lists have 50 records a page, newest first. They are ordered by the time a record was created,
which never changes, so paging does not repeat or skip records. The operator list
can be filtered with `account`, `application`, `outcome`, `from` and `to`. Dates are whole UTC
days. Accounts are selected by ID, not by email address, because filters are part of the URL and
URLs end up in logs. In the console, select a name in the list to filter by it.

Hourly counters that dropped to 0 are not shown. A password login in progress appears as
`incomplete` until it finishes.

## Finding people

**Users** in the console lists all accounts with the providers linked to them now and their last successful sign-in.
It uses `POST /v1/users/search`; without a body field it returns the first page:

```json
{"search": "example.com", "order": "last_login", "after": "<next_cursor of the page before>"}
```

- `search` finds a part of the email address or display name, in any case; `%` and `_` have no special meaning. It is in
  the body and not in the address, because addresses end up in proxy logs. Permesi doesn't log it either.
- `order` is `last_login`, with accounts without a recorded one at the end, or `newest`. A cursor is valid only for the
  order it came from.
- `total` counts all matches. A search reads every account; the database ends it after three seconds, and the answer is `503`.
- Anyone who may read users can use it. Providers, last login and the order by it are only for platform operators.
  Others get neither, and `last_login` answers `403`, because the order alone would tell who signed in last.
- `last_login_at` is missing for somebody who never signed in, and for accounts from before Permesi recorded it. Then
  `login_tracking_complete` is false and the console says "Not recorded" instead of "Never".

Somebody who signs in while an operator goes through the pages moves to the top. They are then on the first page
again, and the later pages don't show them if they had not come up yet. Nobody appears twice, and the order `newest` skips nobody.
The older `GET /v1/users` still lists accounts by age, without search.

## Limits on growth

Unsuccessful attempts are counted per hour instead of stored one by one. For a known account there
is one row per hour, method, outcome and address. All unknown accounts share 256 slots per hour,
method and outcome. If a slot counts more than one address, it stores no address, and the same goes for the country.

## When a record cannot be saved

- A login, an application sign-in, or connecting or disconnecting a provider is refused. It commits in the same transaction as its record.
- A refused login stays refused.
- A password reset, a logout and any revocation still go through, and an error is logged. Keeping
  a session open because its history is unavailable would be worse than losing the record. Such a
  record waits for a database lock at most a tenth of the request's database deadline, and never
  more than 150 ms. When a change to an application's client revokes the access of many accounts,
  no further batch of 500 is recorded after one second.
- A sign-in that ends the session its browser had before goes through as well. If the account of that session is busy, the
  record follows after the sign-in and waits for up to ten seconds, because whoever holds the session could keep the account busy. Four such records can wait at
  once in one replica; beyond that the record is missing and the server logs an error with the account.
- A refused second factor still uses up one of the allowed attempts.

## Retention

Records, with their IP addresses and countries, are deleted 90 days after they were last updated. Change this with
`--activity-retention-days` / `PERMESI_ACTIVITY_RETENTION_DAYS` (30–365). Every replica checks once
an hour, so deletion can be up to an hour late, or later if Permesi is not running. Backups keep
their own copies for as long as the backups exist.

The runtime database role cannot delete records directly. It can call `purge_sign_in_activity`,
which refuses a retention under 30 days and never deletes a record created more recently than
that. A trigger rejects changes to completed records. Hourly counters move by one attempt at a time,
and counters of refused attempts never go down. `incomplete` counters can, because a proven password
clears its attempt. Deleting an account deletes its records, and the runtime role can delete accounts.
