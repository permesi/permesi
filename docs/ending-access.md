# Ending access

An access token is signed, so an application can check it without asking anybody. That is fast, but the
signature stays right after the person was suspended or disconnected the application. Whoever checks only
the signature accepts the token until it expires: five minutes by default, one hour at most
(`PERMESI_OAUTH_ACCESS_TOKEN_TTL_SECONDS`).

Permesi therefore answers a second question: does this token still count now?

## Which check to use

| Your API is about to | Check |
| --- | --- |
| Show something ordinary | The signature, issuer, audience, `principal_kind` and expiry. The delay above is acceptable |
| Pay, delete, publish, change rights, show sensitive data | Ask Permesi with `POST /introspect`, every time |
| Do anything at all, but must never act for somebody who lost access | Ask Permesi for every request |

If Permesi does not answer, refuse the request. An error never means that the token counts.

`principal_kind` says who acts, in the token and in the answer of `/introspect`: `user` for a person,
`machine` for a [machine](applications.md#machines) that acts for itself. An API for people accepts only
`user` and refuses a token with another kind or without one.

## Ask about a token

Your API needs a client of its own: a **confidential** client in the same application, with a secret.
It does not need a return address or scopes. Browser and device apps cannot ask, because they have no secret.

```sh
printf 'user = "%s:%s"\ndata-urlencode = "token=%s"\n' \
  "$API_CLIENT_ID" "$(cat api-client-secret)" "$ACCESS_TOKEN" |
  curl --config - https://auth.example.com/introspect
```

The secret is in a file that only your API can read. It and the token reach curl through its input, because other
people on the computer can read the arguments of a program.

A token that counts:

```json
{
  "active": true, "token_type": "Bearer", "principal_kind": "user",
  "iss": "https://auth.example.com", "aud": "https://auth.example.com/apps/…",
  "sub": "…", "client_id": "…", "scope": "openid jobs:read",
  "iat": 1798452000, "exp": 1798452300, "jti": "…"
}
```

Everything else, with status 200:

```json
{"active": false}
```

That is also the answer for refresh and ID tokens and for tokens of another application, so a client cannot
learn anything about them. Check the `scope` and `principal_kind` yourself: `active` does not mean that this
request is allowed, or that a person made it.

For a machine `principal_kind` is `machine`, `sub` is `machine_` with the ID of the machine, and
`client_id` is that ID. There is no person in the answer, and `/userinfo` refuses such a token.

The endpoint follows [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html) and is listed as
`introspection_endpoint` in the discovery document. Do not keep an answer. If you must, keep it for a few
seconds and never past `exp`; for that long an ended access goes on.

## What ends a token

`/introspect` and `/userinfo` use the same check, `oauth_access_token_live` in the database. A token of a
person stops counting as soon as one of these changes is committed:

| Change | Ends |
| --- | --- |
| The account is suspended or deleted | Every token of the person |
| The password is changed or reset | Every token of the person |
| The person signs out everywhere, or an operator signs them out | Every token of the person |
| The address or company that let the person in is removed | The person's tokens for what they may no longer use |
| The company has to confirm the person again | Every token of the person, until they sign in again |
| The person disconnects the application | The person's tokens for that client |
| The person may no longer sign in to the application | The person's tokens for that application |
| The application is paused or deleted, or the client disabled or deleted | All its tokens |
| A scope that the token carries is deleted or taken from the client | Tokens with that scope |
| `/revoke` with the access token | That token |
| `/revoke` with the refresh token | The refresh tokens of that sign-in and the access tokens that came from them |
| A refresh token or a code is used twice | The same, because two parties hold it |

A token of a machine has a check of its own, `application_machine_token_live`. It stops counting when

- the machine is stopped or deleted,
- the secret with which it was issued is ended. A secret whose time merely runs out ends no token,
- a scope that it carries is deleted or taken from the machine,
- the application is paused or deleted.

`/revoke` can't end it and answers `400 unsupported_token_type` until the token expires, also when it already
stopped counting: the answer doesn't tell what happened to the machine. Stop the machine or end its secret
instead. An API or gateway that checks only signatures accepts the last token until it ends, and Envoy for 60 seconds
more. Count on six minutes with the default settings.

"Sign everybody out" is about people and leaves machines alone. Pause the application to stop them all.

Signing out of Permesi in one browser is not in this list. It ends that browser session, and the
applications keep their access. **Sign out everywhere** under **Security** (`DELETE /v1/me/sessions`) ends
every session and every token of the person, and a sign-in that is under way elsewhere can't finish. The applications stay connected, so signing in again asks for no
new consent.

## Be told when access ends

Your application usually has a session of its own, which no token check ends. Give its client a **sign-out
address** in the console, and Permesi tells it when somebody's access ended. This is
[OpenID Connect Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html), which many
libraries support.

1. The change that ends access writes a message in the same transaction: everything about a person or an
   application in the table above. `/revoke` and reuse concern a single sign-in, and after a scope is deleted
   from the application its people still have access, so these send none. After a change of a rule, the messages
   follow as the sessions are removed, 1,000 accounts at a time.
2. Within a few seconds, Permesi sends `POST` with the form field `logout_token` to your address.
3. Check the token like an ID token: signature, `iss`, `aud` (your client ID), `iat` and `exp`. Its header has
   `typ` `logout+jwt`, `events` contains `http://schemas.openid.net/event/backchannel-logout`, and there is no
   `nonce`. Refuse it otherwise.
4. End all your sessions of the person in `sub`, also if there are none, and answer `200`.

After any other answer Permesi tries again: after 10 seconds, then twice as long each time, up to an hour, for
one day. Removing the address also drops the messages that are waiting. You may get a message twice. One that could not be delivered within a day is dropped and logged with
the client ID. So the message makes your application fast, and `/introspect` makes it certain.

The address must be HTTPS with a host name that leads to a public address, on the usual port. If your
applications run in the same private network, start Permesi with `--logout-private-addresses`
(`PERMESI_LOGOUT_PRIVATE_ADDRESSES=true`). Operators can then make the server connect to HTTPS services there.
Whoever restricts outgoing connections has to allow these addresses. A message names the person only by the
account ID and gives no reason; changing the address needs a recent sign-in.

## Limits

`PERMESI_OAUTH_INTROSPECTION_RATE_ATTEMPTS` is the number of questions per address and window, 6000 in 60
seconds by default. They have a budget of their own and never use up the one of the token endpoint. A
secret is checked with the slow password hash once per server process and recognized afterwards; its record
is still read each time, so a revoked secret is refused at once.

## Sign one person out

Under **Users**, on the page of the person, an operator chooses **Sign out everywhere** (`DELETE /v1/users/{id}/sessions`,
with a password or passkey proof of the last ten minutes). It ends their sessions and what applications may do for them, and
nothing else: they can sign in again at once. Use it when somebody lost a device. Whoever must stay out has to be
[suspended](account-containment.md).

## Sign everybody out

For an emergency: sessions or tokens leaked, for example with a log or a backup, and nobody knows whose. For one
person use the button above or [suspension](account-containment.md), for one application pause it.

1. Close the hole first. Otherwise the new sessions leak too.
2. An operator opens **Security** in their own account, chooses **Sign everybody out** at the end, and types the phrase and their own password
   (`DELETE /v1/sessions`, with a password or passkey proof of the last two minutes).
3. If no operator can sign in, run this as the schema owner in the Permesi database instead:

   ```sql
   SELECT * FROM sign_everybody_out(NULL);
   ```

It ends every session, every sign-in that is under way, open password resets, and everything applications may do
for anybody, all in one transaction. Applications with a sign-out address are told. Accounts, passwords, second
factors and connected applications stay, so whoever knows a password can sign in again. The operator is signed out
too. An application that checks only signatures accepts tokens until they expire. The client secrets of
applications stay as well; replace them if they leaked.

A request that was accepted just before may still finish, for example saving a display name or loading
their own picture. Everything that gives new access checks the session again.

While it runs, nobody can sign in: about four seconds for 100,000 accounts on a developer machine. Expect many
sign-ins at the same moment afterwards. `sign_out_events` keeps who did it, when, and how many accounts and
sessions it ended; without an operator it was done in the database. Every person who had a session finds the end of it in their
sign-in activity.

## If the signing key leaks

Then somebody can sign tokens that Permesi never issued. `/introspect` and `/userinfo` refuse them, because
every real token has a record. An application that checks only signatures accepts them for as long as it
trusts the key, and applications keep published keys for a while.

The key never leaves OpenBao. Somebody else can sign if OpenBao or an unprotected copy of its data was exposed, or
if they hold an OpenBao login of Permesi, which may ask for signatures. Close that first and revoke such logins.
Then, with an operator token of OpenBao. If you changed the mount or `PERMESI_OIDC_SIGNING_KEY`, use your names:

Do the first two steps together. A new version signs only 15 minutes after it was made
(`PERMESI_OIDC_SIGNING_KEY_DELAY_SECONDS`), so after the first step alone the leaked key goes on signing for all
that time.

1. Make a new version and note its number, `latest_version`:

   ```sh
   bao write -f transit/permesi/keys/oidc-signing/rotate
   bao read -field=latest_version transit/permesi/keys/oidc-signing
   ```

2. Withdraw all older versions at once. Do not wait for old tokens to expire, as a normal rotation does:

   ```sh
   bao write transit/permesi/keys/oidc-signing/config min_decryption_version=N min_encryption_version=N
   ```

   For as long as `PERMESI_OIDC_JWKS_CACHE_TTL_SECONDS`, 30 seconds by default, applications get no new tokens.
   Then Permesi signs with the new version, because every server has published it and no older one is left.
   A gateway may still trust the leaked key and refuse the new one for its own cache time, five minutes for
   Envoy Gateway. Restart it if you can't wait.
3. Check that `/.well-known/jwks.json` lists one key.
4. [Sign everybody out](#sign-everybody-out), and ask the people who run applications to load the published keys again.

A later `tofu apply` leaves the withdrawn versions withdrawn. If you run
`openbao/prune_transit_versions.sh` on a schedule, stop it before step 1, wait until no run is left, and start it again after step 3, but only the one of
0.7.7 or later: earlier ones make withdrawn versions valid again.
