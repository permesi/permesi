# Connect your first app

Any software that supports OpenID Connect can let people sign in with Permesi. You create an
application in the console and copy three or four values into your software. You need to be a
[platform operator](operator-designation.md). For Grafana there is a [guide of its own](grafana.md). A program that needs your API without a person is a
[machine](oauth-token-exchange.md#machines) and needs no client.

## 1. Find the return address

Permesi sends people back to one exact address after they signed in. Your software documents it as
"redirect URI" or "callback URL", for example `https://shop.example/callback`. It must match character
by character, including a final slash, and must use HTTPS. Only a program on a person's own device may
use `http://127.0.0.1/…` or `http://[::1]/…`; the name `localhost` is refused.

## 2. Create the application

Open **Applications** in the console (`/console/applications`) and choose **Create application**.

1. **Name:** people see it when they sign in.
2. **What is it?** Choose "Website with a server" if your server can keep a secret. A browser app and a
   program on a device cannot, so they get none.
3. **Return address:** the one from step 1.
4. **Who can sign in?** Everyone with an account, or only people you add. This also applies to you: an
   operator who isn't added cannot sign in to an application of the second kind.
5. **What may it ask people for?** Your software always learns a permanent account ID. Choose profile or
   e-mail address only if it needs them.

If you have not entered your password in the last ten minutes, the console asks for it. After
verifying it, select **Create application** again.

## 3. Copy the values

| Value | Where it goes |
| --- | --- |
| Issuer | "issuer", "discovery URL" or "provider URL". Software that wants the whole address needs `<issuer>/.well-known/openid-configuration` |
| Client ID | "client ID" |
| Client secret | "client secret", on your server only. It is shown once; if it gets lost, create a new one |
| Audience | Only for your own API: it must accept access tokens with this audience and no others |

If your software asks for more:

| Setting | Value |
| --- | --- |
| Scopes | `openid`, plus `profile` and `email` if you chose them in step 2 |
| Response type | `code` |
| PKCE | on, method `S256`. Permesi requires it, also for a website with a secret |
| Nonce | on. Required without a client secret; with one it is recommended, but works without |
| Client authentication | `client_secret_basic`; `none` without a secret |
| Name and e-mail address | from the UserInfo endpoint. The ID token does not contain them |

## 4. Sign in once

If only assigned people may sign in, add yourself under **Who can sign in** first. Then open your app and
sign in. Permesi asks for your consent, and your app shows up under **Connected apps** in your account.

Store the account ID (`sub`) as the identity, never the e-mail address: an address can belong to somebody else later.

### Add a provider button

To add a Sign in with Google button, build the same `/authorize` request and add
`provider=google`. Use the provider ID from `GET /v1/auth/providers`; a server that operators
added has one such as `oidc_acme`. For example

```text
https://auth.example.com/authorize?client_id=…&response_type=code&scope=openid&redirect_uri=…&state=…&nonce=…&code_challenge=…&code_challenge_method=S256&provider=google
```

Generate the state, nonce and PKCE verifier for each request as usual. Only a client with a secret may
leave the nonce out. Keep a
regular Sign in button that omits `provider`. If the provider is unavailable or
the person cancels, the regular sign-in page lets them choose another method.
People must first connect their provider account in Permesi when that provider
allows no new people. A person already signed in to Permesi sees which account
would be used and can choose to continue with it or sign in through the provider.

### Build it safely

Software that you didn't write yourself usually does this already. If you write the client:

- **Make `state`, the PKCE verifier and the nonce new for every sign-in,** and keep them in the browser session that started it.
- **Check `iss` if your app offers several sign-in servers.** Permesi names itself in every answer to the return address.
  Remember which server you sent the person to, and stop before using the code if `iss` is missing or another one. Use a separate
  return address for each server, too.
- **Never forward to an address from a parameter** such as `?next=https://…` anywhere on the host of the return address.
  Accept only paths of your own app.
- **Remove the code from the address after the return.** Redirect to a clean page, load nothing from other sites before that and
  send `Referrer-Policy: no-referrer`.
- **Never put an access token into an address.** Send it in the `Authorization` header. Addresses end up in logs and in the history.

## 5. Decide how fast access must end

If your app has an API that accepts access tokens, checking the token itself is enough for ordinary requests:
the signature with the fixed algorithm `RS256`, the header type `at+jwt`, the issuer, the audience from
step 3, the expiry, the `scope`, and that `principal_kind` is `user`. Refuse a token with another kind or without one: its `sub` is not the account of a person.
Your API still accepts the token for up to five minutes after somebody was suspended or disconnected your app.
Before a payment, a deletion or a change of rights, ask Permesi whether the token still counts:
[Ending access](ending-access.md). There you also find how Permesi can tell your app to end its own session.

To make sure that the person is there right now, for example before changing a bank account, [ask for a new sign-in](step-up.md).

## If it doesn't work

| What you see | Usual cause |
| --- | --- |
| An error page of Permesi instead of the sign-in | Wrong client ID, a return address that differs in one character, or a disabled client or paused application |
| Your app reports `invalid_request` | No PKCE with `S256`, or no nonce from a client without a secret. `error_description` names the parameter |
| Your app reports `access_denied` | The person declined, or is not allowed to sign in to this application |
| Your app reports `invalid_scope` | It asks for a scope that the client is not allowed to use |
| Your app reports `invalid_client` | Wrong secret, or your app doesn't authenticate the way it is registered: `client_secret_basic` with a secret, `none` without one. The log of Permesi names both methods, except for a secret in the form, which is always refused |
| Your app misses the name or address | The scope is missing, or your app reads only the ID token |

The details are in the [OAuth foundation](oauth-foundation.md); managing applications later is described in
[Applications](applications.md).
