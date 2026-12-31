# Sign in to Grafana with Permesi

People open Grafana with their Permesi account, and Grafana gives them a role by their e-mail address.
Tried with Grafana 13.4.1; [what was tried](#what-was-tried) says what exactly. You need Permesi 0.7.7 or later: Grafana sends no nonce, and earlier versions
refuse such a sign-in. You also need to be a [platform operator](operator-designation.md).

The examples use `https://auth.example.com` for Permesi (the issuer) and `https://grafana.example.com` for
Grafana.

## 1. Create the application

Open **Applications** in the console and choose **Create application**.

1. **What is it?** Website with a server.
2. **Return address:** `https://grafana.example.com/login/generic_oauth`. This is Grafana's `root_url`
   followed by `/login/generic_oauth`, and it must use HTTPS.
3. **Who can sign in?** Everybody whom you let in here gets into Grafana. Choose **Only people I add** unless
   every account may see your dashboards.
4. **What may it ask people for?** Profile and e-mail address. Grafana needs the address.

Copy the client ID and the client secret. The secret is shown once.

## 2. Configure Grafana

Put this into `grafana.ini` and restart Grafana:

```ini
[server]
root_url = https://grafana.example.com

[auth.generic_oauth]
enabled = true
name = Permesi
client_id = <client ID>
client_secret = <client secret>
scopes = openid profile email
auth_url = https://auth.example.com/authorize
token_url = https://auth.example.com/token
api_url = https://auth.example.com/userinfo
use_pkce = true
validate_id_token = true
jwk_set_url = https://auth.example.com/.well-known/jwks.json
role_attribute_path = email && (contains(['alice@example.com'], email) && 'Admin' || 'Viewer')
```

- `use_pkce` is required. Permesi refuses a sign-in without PKCE.
- `validate_id_token` makes Grafana check the signature of the ID token with the keys at `jwk_set_url`.
- Don't add a `nonce` to `auth_url`. A fixed one protects nothing.

The sign-in page of Grafana now has the button **Sign in with Permesi**. The first time, Permesi asks people
whether Grafana may read their profile and e-mail address.

### Roles

`role_attribute_path` above makes Alice an administrator of the organization and everybody else a viewer. List
more addresses as `['alice@example.com','bob@example.com']`.

Keep `email &&` at the start. Grafana evaluates the expression with the ID token first, which contains no
address, and only then with the answer of `api_url`. Without that part everybody is a viewer. The same
happens if the expression has a mistake, so check the role of an administrator after a change.

## 3. Your own certificate authority

If the certificate of Permesi comes from your own authority, add its certificate to the trusted ones of the
system on which Grafana runs. For the container image, mount it into the directory of the system:

```sh
podman run … -v ./example-ca.pem:/etc/ssl/certs/example-ca.pem:ro docker.io/grafana/grafana:13.4.1
```

The file must be readable for the user of the container. The setting `tls_client_ca` alone is not enough:
Grafana doesn't use it for the keys at `jwk_set_url`, and the sign-in fails with `signing key not found`.
Leave `tls_skip_verify_insecure` off.

## 4. End access soon after Permesi does

With the settings above Grafana asks Permesi only when somebody signs in. Whoever you block in Permesi
keeps an open Grafana session. With refresh tokens Grafana asks again each time the access token runs out, which
is after five minutes unless you changed `--oauth-access-token-ttl-seconds`, and ends the session if Permesi says no.

1. In the console open the application, then **Clients** and its client. Under **Allowed Scopes** select
   `offline_access` and choose **Save Allowed Scopes**.
2. Change these settings of Grafana:

   ```ini
   scopes = openid profile email offline_access
   use_refresh_token = true
   login_prompt = consent
   ```

Permesi gives out refresh tokens only after asking the person, so `login_prompt = consent` is required, and
everybody confirms the access at each sign-in. Without it the sign-in fails with `invalid_scope`.

**A short outage then signs people out of Grafana.** Grafana 13.4.1 ends the session after nearly every failed refresh,
not only when Permesi says no: also when it can't reach Permesi or gets no answer within 15 seconds. It affects everybody who
uses Grafana while their access token has run out, and they can sign in again only when Permesi is back. So keep a local
administrator of Grafana for such a case, or leave refresh tokens off if open dashboards matter more than ending access soon.

## Signing out

| What somebody does | What ends |
| --- | --- |
| Signs out of Grafana | Only the Grafana session. While they are signed in to Permesi, the button lets them in again without a password |
| Signs out of Permesi | Only the Permesi session. Grafana stays open, also with refresh tokens |
| Revokes the access under **Connected apps** in Permesi | With refresh tokens, the Grafana session when its access token runs out |

On a shared computer, sign out of both.

## What was tried

With Grafana 13.4.1 in a browser, without a nonce:

- The sign-in, the roles Admin and Viewer, and what happens without `email &&` or with a mistake in the expression.
- A certificate of an own authority: trusted by the system, and with `tls_client_ca` alone.
- Refresh tokens with access tokens of 60 seconds. Grafana ended the session of a blocked person in under a minute, and
  after the access was revoked under **Connected apps** within 65 seconds. Without refresh tokens the session of a blocked
  person was still open after 90 seconds.
- Signing out of Grafana and signing out of Permesi.

Not tried:

- **Only people I add** in the application of Grafana.
- **Sign out everywhere** in Permesi while Grafana is open.
- The sign-out address of Grafana (`signout_redirect_url`).
- Access tokens with the default life of five minutes.
- An outage of Permesi. What this guide says about it comes from the source code of Grafana 13.4.1 (`oauth_token_sync.go`).

## If it does not work

The page of Grafana says little, but its log has the reason.

| In the log or the address | Cause |
| --- | --- |
| `certificate signed by unknown authority` | See [your own certificate authority](#3-your-own-certificate-authority) |
| `signing key not found` | Grafana couldn't load `jwk_set_url`, usually for the same reason; the line before says why |
| `error=invalid_scope` | The client may not use a scope in `scopes`, or `offline_access` without `login_prompt = consent` |
| `error=invalid_request` | Permesi is older than 0.7.7, or `use_pkce` is off |
