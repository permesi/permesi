# Sign-in providers

People can sign in with an account they already have at a provider. **Google** is supported today. Nothing
about your registration there is built in: an operator enters the client ID and secret that Google gave to this
instance, and can turn it off again at any time.

A person first connects the provider to their account under **Security**, while signed in with a password or
passkey. Permesi never creates an account for somebody who comes from a provider and never matches accounts
by e-mail address. Otherwise whoever controls an address at the provider could take over the account that uses
the same address here.

## Set up Google

You need to be a [platform operator](operator-designation.md), and the server needs `PERMESI_OIDC_ISSUER`.

1. On a deployment that is older than this feature, first [upgrade the database](../SETUP.md#upgrading-the-database)
   and Permesi. The new version doesn't start on the old tables, also if you don't use Google.
2. Prepare OpenBao. The client secret is encrypted with the Transit key `identity-providers`. On a deployment
   that is older than this feature, apply the [OpenTofu module](../openbao/contrib/opentofu/README.md) again; it
   creates the key and lets Permesi use it.
3. Let the API servers open HTTPS connections to `oauth2.googleapis.com`. With the
   [Helm chart](https://github.com/permesi/permesi-helm), add it to the egress rules if you restrict egress.
4. In the Permesi console open **Platform admin → Sign-in providers** and copy the return address. It is always
   `<issuer>/v1/auth/provider/google/callback`.
5. In the [Google Cloud console](https://console.cloud.google.com/auth/overview) choose or create a project and
   open **Google Auth Platform**:
   1. **Branding:** enter the name people should see, a support address, your website and its privacy policy.
   2. **Audience:** choose **External** so that people outside of your own Google organization can use it. While
      the status is **Testing**, only the [test users you list](https://support.google.com/cloud/answer/15549945)
      can sign in. Choose **Publish app** when you are ready.
   3. **Clients:** choose **Create client** and the type **Web application**. Under **Authorized redirect URIs**
      add the return address from step 4, character by character. JavaScript origins stay empty.
   4. Copy the client ID and the client secret. Google shows the secret only now.
6. Enter both in the Permesi console, tick **People can use it** and save. The console asks for your password if
   you have not entered it in the last ten minutes.
7. Connect your own Google account under **Account → Security**, sign out, and choose **Continue with Google**.

Permesi asks Google only for the scope `openid`, so it receives a permanent identifier and no name, address or
contacts. Use a separate Google client for each environment.

### Change or turn it off

- **New secret:** create a second one at Google, enter it here, then delete the old one there. The field is
  always empty because the server never returns the secret; leaving it empty keeps the stored one.
- **New client ID:** it always needs its own secret. Google's identifiers do not depend on the client, so people
  stay connected.
- **Off:** nobody can start or finish signing in with it, and connections stay. Sessions that exist go on.

Every change is recorded in `identity_provider_audit_log` with the operator and without the secret, for a year. If
the operator's account is deleted, the entry stays without a name. A change of the settings also ends the sign-ins that
are under way; saving the same settings again, without entering a secret, does not.

## What a person can do

| Action | Needs |
| --- | --- |
| Connect | A session with a password or passkey proof of the last ten minutes, when it starts and again when Google answers |
| Sign in | The connected Google account, then the second factor if the account has one. A recovery code needs a sign-in with the password or a passkey |
| Disconnect | A password or passkey proof of the last ten minutes. It works while the provider is turned off |

An account has one connection per provider, and a Google account belongs to one account here. Everybody keeps
their password, so disconnecting or losing the Google account locks nobody out.

A sign-in with Google is a full sign-in for applications, but no proof of the password: changing the password, a
factor, a connection, an application or an operator asks for the password first. So somebody who takes over a Google
account cannot take over the account here for good. For the same reason Google doesn't sign in an account that
still has to set up a required second factor: that takes the password or a passkey. See
[session lifecycle](mfa-lifecycle.md).

A password reset keeps the connection, like passkeys. If somebody else had access to an account, its owner should
also look at **Security** and disconnect a Google account and remove passkeys that aren't theirs.

Connecting and disconnecting appear in the [activity](sign-in-activity.md) of the account.

## How it works

1. The page asks the server to start. The server stores one row in `provider_exchanges`, sets a cookie for this
   browser (`__Host-permesi_provider`, `HttpOnly`, `Secure`, `SameSite=Lax`) and answers with Google's address.
2. Google sends the browser to the return address with a one-time code.
3. The server deletes the row that `state` and the cookie name together, and commits that before it uses the code.
   Every answer therefore works once, in the browser that started it.
4. It exchanges the code for an ID token outside of any database transaction, using PKCE, and checks the claims.
5. One transaction locks the account, the connection and the settings, and issues the session or stores the connection. A
   change of the settings, a suspended account or an ended session since step 1 refuses it.
6. The browser goes to `/login` or `/account/security` with `provider=done` or a fixed `provider_error`. These
   pages ask the server who is signed in; the address itself proves nothing. A sign-in to an application
   that waits in the same tab then continues.

The row holds `state`, the cookie and the session only as hashes, next to the provider, the purpose, the times and, for a
connection, the account. The PKCE verifier and the nonce are derived from the cookie's random value, so a copy
of the database cannot complete a sign-in.

**Why no signature check:** the ID token comes directly from Google's token endpoint over verified TLS.
[OpenID Connect Core 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) allows this
to replace checking the signature, and the keys to check it with would come over the same kind of connection. All other
rules apply: issuer, audience, authorized party, expiry, issue time, nonce and a usable identifier. The return must
also name Google as its issuer (`iss`, RFC 9207). No ID token is ever accepted from a browser.

### Errors on the page

| `provider_error` | Meaning |
| --- | --- |
| `cancelled` | The person declined at Google |
| `not_connected` | Nobody can sign in with this Google account. The answer is the same for a suspended account |
| `taken` | The Google account is connected to another account here |
| `reauthenticate` | The password is needed again before connecting |
| `password_needed` | The account must set up its second factor first, with its password or a passkey |
| `failed` | The return doesn't belong to this browser, was used, took too long, or its token is not valid |
| `unavailable` | Google, OpenBao or the database did not answer, a limit was reached, or Google refused the client. The server's log says which |

If Google itself shows `redirect_uri_mismatch`, the return address differs from the one in the console.

## Settings and limits

| Setting | Default | Meaning |
| --- | --- | --- |
| `--provider-timeout-seconds` / `PERMESI_PROVIDER_TIMEOUT_SECONDS` | `5` (1–10) | How long to wait for the provider |
| `--provider-login-ttl-seconds` / `PERMESI_PROVIDER_LOGIN_TTL_SECONDS` | `600` (60–3600) | How long somebody may take at the provider |

Starting, and returning with the cookie of a round trip, count against the network limit `provider_login`, which grows and can be raised like the
one for passwords. One network can hold only its share of pending sign-ins, and the oldest one goes when there are too
many. Both are described in [authentication operations](authentication-operations.md).

## API

| Route | Who |
| --- | --- |
| `GET /v1/auth/providers` | Anybody |
| `POST /v1/auth/provider/{provider}/login` | Anybody with an admission token |
| `GET /v1/auth/provider/{provider}/callback` | The provider sends the browser here |
| `GET /v1/me/providers`, `POST` and `DELETE /v1/me/providers/{provider}` | The owner of the account |
| `GET /v1/admin/providers`, `PUT /v1/admin/providers/{provider}` | Enabled platform operators |
