# Ending access

An access token is signed, so an application can check it without asking anybody. That is fast, but the
signature stays right after the person was suspended or disconnected the application. Whoever checks only
the signature accepts the token until it expires: five minutes by default, one hour at most
(`PERMESI_OAUTH_ACCESS_TOKEN_TTL_SECONDS`).

Permesi therefore answers a second question: does this token still count now?

## Which check to use

| Your API is about to | Check |
| --- | --- |
| Show something ordinary | The signature, issuer, audience and expiry. The delay above is acceptable |
| Pay, delete, publish, change rights, show sensitive data | Ask Permesi with `POST /introspect`, every time |
| Do anything at all, but must never act for somebody who lost access | Ask Permesi for every request |

If Permesi does not answer, refuse the request. An error never means that the token counts.

## Ask about a token

Your API needs a client of its own: a **confidential** client in the same application, with a secret.
It does not need a return address or scopes. Browser and device apps cannot ask, because they have no secret.

```sh
curl -u "$API_CLIENT_ID:$API_CLIENT_SECRET" \
  --data-urlencode "token=$ACCESS_TOKEN" https://auth.example.com/introspect
```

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
learn anything about them. Check the `scope` yourself: `active` does not mean that this request is allowed.

The endpoint follows [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html) and is listed as
`introspection_endpoint` in the discovery document. Do not keep an answer. If you must, keep it for a few
seconds and never past `exp`; for that long an ended access goes on.

## What ends a token

`/introspect` and `/userinfo` use the same check, `oauth_access_token_live` in the database. A token stops
counting as soon as one of these changes is committed:

| Change | Ends |
| --- | --- |
| The account is suspended or deleted | Every token of the person |
| The password is changed or reset | Every token of the person |
| The person disconnects the application | The person's tokens for that client |
| The person may no longer sign in to the application | The person's tokens for that application |
| The application is paused or deleted, or the client disabled or deleted | All its tokens |
| A scope that the token carries is deleted or taken from the client | Tokens with that scope |
| `/revoke` with the access token | That token |
| `/revoke` with the refresh token | The refresh tokens of that sign-in and the access tokens that came from them |
| A refresh token or a code is used twice | The same, because two parties hold it |

Signing out of Permesi is not in this list. It ends the browser session at Permesi, and the applications
stay connected.

## Limits

`PERMESI_OAUTH_INTROSPECTION_RATE_ATTEMPTS` is the number of questions per address and window, 6000 in 60
seconds by default. They have a budget of their own and never use up the one of the token endpoint. A
secret is checked with the slow password hash once per server process and recognized afterwards; its record
is still read each time, so a revoked secret is refused at once.

## If the signing key leaks

Then somebody can sign tokens that Permesi never issued. `/introspect` and `/userinfo` refuse them, because
every real token has a record. An application that checks only signatures accepts them for as long as it
trusts the key. Rotate the key and withdraw the old version as described in the
[OAuth foundation](oauth-foundation.md), and expect applications to keep published keys for a while.
