# Sign-in providers

People can sign in with an account they already have somewhere else. An operator chooses where: nothing is on until
the operator enters the registration that the provider gave to this instance.

| Provider | Server | Permanent identity | Address proof for new people |
| --- | --- | --- | --- |
| Google | Fixed | ID token subject | Verified Gmail or Google Workspace address |
| Microsoft | Fixed | Tenant and ID token subject | Email and verified domain owner in the ID token |
| GitHub | Fixed | Account number from `/user` | Verified primary email from `/user/emails` |
| GitLab | GitLab.com or your own | ID token subject | Verified email in the ID token |
| Discord | Fixed | Account number from `/users/@me` | Verified email in the same reply |
| Permesi | The other server | ID token subject | Verified email from `/userinfo` for that subject |
| [A server you add](#add-a-server-of-your-own) | The one you enter | ID token subject | Verified email in a domain that you entered |

There are two ways to use a provider.

- **Connect it.** If you already have an account here, sign in as usual, open **Security** and choose **Connect**.
  Confirm with your password or passkey. Do this once for each provider you want to use.
- **Come in without registering.** An operator can let new people in through any provider. The default is
  **Nobody**. See [who may come in](#let-people-in-without-registering).

**Turning a provider on connects nobody, even the operator who turned it on.** Until you connect it,
**Continue with GitHub** cannot sign you in to your existing account. When Permesi needs only the account
number, it requests no scope and GitHub may show “Public data only”.

Permesi never connects an existing account because the e-mail address is the same. Otherwise whoever controls an address
at the provider could take over the account that uses it here. Connecting never requests an email address.
Sign-in asks for one only when the provider can admit people or has already brought somebody in. An existing
connection uses the permanent identifier alone. A person who first came in through the provider needs fresh
address proof on each sign-in with it, even after a switch back to **Nobody**.

Applications that receive the `email` scope can read `email_verified: true` from UserInfo for a new account,
just as after a confirmed registration by email. This records the proof accepted at signup. It does not
guarantee continued control of a mailbox or membership in a company.

## Set one up

You need to be a [platform operator](operator-designation.md).

1. Prepare OpenBao. The client secret is encrypted with the Transit key `identity-providers`. The
   [OpenTofu module](../openbao/contrib/opentofu/README.md) creates the key and lets Permesi use it.
2. If you restrict outgoing connections, let the API servers reach the provider over HTTPS. With the
   [Helm chart](https://github.com/permesi/permesi-helm), add it to the egress rules.

   | Provider | Hosts |
   | --- | --- |
   | Google | `oauth2.googleapis.com` |
   | Microsoft | `login.microsoftonline.com` |
   | GitHub | `github.com`, `api.github.com` |
   | GitLab, Permesi | The server you enter |
   | A server you add | Every host that the check shows, also the one of the signing keys |
   | Discord | `discord.com` |

3. In the Permesi console open **Platform Admin → Sign-in Providers** and open the provider. The page shows the steps
   at the provider and the return address to enter there. It is always `<issuer>/v1/auth/provider/<provider>/callback`.
4. Enter the client ID and secret, keep **People can use it** ticked and save. The console asks for your password if
   you have not entered it in the last ten minutes.
5. Connect your own account under **Account → Security**, sign out, and sign in with it.

Use a registration of its own for each environment, and only for Permesi.

### Google

1. In the [Google Cloud console](https://console.cloud.google.com/auth/overview) choose or create a project and
   open **Google Auth Platform**.
2. **Branding:** enter the name people should see, a support address, your website and its privacy policy.
3. **Audience:** choose **External** so that people outside of your own Google organization can use it. While
   the status is **Testing**, only the [test users you list](https://support.google.com/cloud/answer/15549945)
   can sign in. Choose **Publish app** when you are ready.
4. **Clients:** choose **Create client** and the type **Web application**. Under **Authorized redirect URIs**
   add the return address, character by character. JavaScript origins stay empty.
5. Copy the client ID and the client secret. Google shows the secret only now.
6. For new people, allow `openid email`. Permesi requires a verified Gmail address or a managed account
   with the Workspace domain in `hd`.

### Microsoft

1. In the [Microsoft Entra admin center](https://entra.microsoft.com) open **Entra ID → App registrations** and choose
   [**New registration**](https://learn.microsoft.com/entra/identity-platform/quickstart-register-app).
2. As **Supported account types** choose **Any Entra ID Tenant + Personal Microsoft accounts**. Permesi supports only
   this type.
3. Add the return address as a redirect URI of the type **Web**.
4. Copy the **Application (client) ID**, create a client secret, and copy its value. Its ID is not the secret.
5. For **Anyone**, open **Manifest** and add `{"name":"xms_edov"}` to the `optionalClaims.idToken` array.
   Keep any existing entries and save. See [configuring optional claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims).

Permesi requests `openid email` when it needs an address. Microsoft documents
[`xms_edov`](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference) as a Boolean
about the **domain owner**. An administrator can set an email address. This claim gives no independent proof
that the person read a message there. Choose **Anyone** only if you accept that distinction. Permesi requires
both a usable email and the Boolean `true` in the ID token. Personal accounts have no exception. A missing claim
or the string `"true"` does not qualify.

A secret of Microsoft expires. Note the day and enter a new one before it. Microsoft also gives a person
[another identifier for every client ID](https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference),
so with another registration everybody has to disconnect and connect again. A company can require that its administrator
allows an app first.

### GitHub

Under **Settings → Developer settings → OAuth apps** of your account or organization choose **New OAuth app**, and enter
the return address as **Authorization callback URL**. Then generate a client secret. A GitHub App is something else and is
not needed. For new people Permesi asks for [`user:email`](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps).
It uses the same access token for `/user` and [`GET /user/emails?per_page=100`](https://docs.github.com/en/rest/users/emails#list-email-addresses-for-the-authenticated-user),
then discards it. Only a single verified primary address counts. A secondary address, a public profile address
or a [privacy alias](https://docs.github.com/en/account-and-profile/reference/email-addresses-reference) at
`users.noreply.github.com` cannot replace it. A missing permission or a 403 or 404 on the list gives no proof.

### GitLab

Add an [application](https://docs.gitlab.com/integration/oauth_provider/) for your user, a group or the whole server, with
the return address as redirect URI, **Confidential** ticked and the scopes `openid` and `email`. Update existing
registrations before selecting **Anyone**. GitLab supplies [`email` and `email_verified`](https://docs.gitlab.com/integration/openid_connect_provider/)
in the ID token when the application has the email scope: the primary address, or only a public one in old versions.
For another server, replace `https://gitlab.com` with its address. **Choose Anyone only for a server you trust.**
Its operators can claim any address.

### Discord

Create an application in the [developer portal](https://discord.com/developers/applications). Its **OAuth2** page
has the client ID and secret, and the list of redirects for the return address. Permesi requests `identify` alone
for identity, and `identify email` when it also needs an address. The [current user](https://docs.discord.com/developers/resources/user#get-current-user)
must have an `email` and `verified` must be true.

### Another Permesi

On the other server an operator creates an [application](connect-your-first-app.md) of the kind **Website with a server**
with the return address as its callback address, and decides there who may sign in. Enter its client ID and secret here
together with the address of that server, which is its `PERMESI_OIDC_ISSUER`. Allow the `email` scope alongside
`openid` for **Anyone**. **Choose Anyone only for a server you trust.** Its operators can claim any address.
Permesi returns the address only through [UserInfo](../services/permesi/src/oauth/userinfo.rs). The same
exchange supplies the access token. The `sub` in the response must exactly match the ID token's subject.

### Add a server of your own

Any server that speaks OpenID Connect can be added, such as Keycloak or a Microsoft Entra tenant, up to 16 of them.
It needs a discovery document, the authorization code flow with a client secret, PKCE with `S256`, and ID tokens signed
with `RS256`, `PS256` or `ES256`. A server that names other PKCE methods but not `S256` is refused. One whose document says
nothing about PKCE is accepted **without a notice**: Permesi sends the challenge anyway but can't know whether the server checks it.
The one-time `state` with its cookie and the nonce in the signed ID token protect the sign-in there. Ask the makers of
the server, and prefer one that says so.

1. Under **Sign-in Providers** choose **Add a server**. Enter the name that people see on the button, an identifier such as
   `oidc_acme`, and the issuer: the address before `/.well-known/openid-configuration`, with its path. The identifier is part
   of the return address, `<issuer of this server>/v1/auth/provider/oidc_acme/callback`. It and the issuer never change after
   saving. The name can't be the one of another provider, contain `/`, `\` or `:`, or mix Latin, Cyrillic,
   Greek and Cherokee letters. Small capitals and similar letters of phonetic writing, such as `ɢ` or `ᴏ`, are refused too.
2. Choose **Check server**. Permesi reads the document and shows every address it would use. Look at the hosts that differ
   from the one you entered, and confirm them: people type their password at one, and the token address receives the client
   secret. If you restrict outgoing connections, allow all of these hosts. Nothing is stored yet.
3. Register the return address from the page at the server, and enter the client ID and secret here.
4. Enter the domains whose addresses this server may confirm. **Without a domain nobody new comes in**, and people can only
   connect it to an account they have. With domains, an address counts only if it is in exactly one of them and the
   server confirms it: `email_verified` has to be `true` in the ID token. Domains where everybody can get an address, such
   as `gmail.com`, are refused.
5. Choose who may come in, and save. **Only addresses and companies I list** suits staff, because a listed company gets
   company accounts. **Anyone** creates [personal accounts](#personal-and-company-accounts): somebody who left the company
   can still sign in with a passkey or password of their own.

**The operators of that server can claim any address in these domains.** Enter only those that belong to them. With
domains you can choose **Only addresses and companies I list** as with Google. A company such as `@acme.example` is here
every confirmed address in that domain.

Removing a domain also deletes its rules and ends at once the access of everybody whom nothing else lets in. That includes
people who came in through a rule for their address and set a password later. Permesi uses the stored
addresses and never takes over new ones by itself. If the server moves one, use **Check again** and confirm them. Do the same when it
starts or stops naming itself in its answers (`iss`): Permesi refuses an answer without the name while it expects one. The
issuer never changes: for another one, add another server. To remove a server, turn it off first. Removing it is
refused while accounts that came from it exist, while anybody is connected to it, or while rules name it. A server that
people came in with usually can't be removed, so leave it turned off instead.

If somebody else changed the server while your page was open, nothing is saved (`409 provider_changed`). The page keeps what
you typed until you load the server again, so that you don't undo their change without seeing it.

The sign-in, sign-up and security pages show six providers at first and the others behind **Show all**. The security page always
shows the connected ones.

#### Keycloak

1. In the realm create a client of the type **OpenID Connect** and turn on **Client authentication**. Leave only
   **Standard flow** on.
2. Enter the return address under **Valid redirect URIs**, exactly and without `*`. Under **Advanced** you can require
   `S256` for PKCE.
3. The issuer is `https://<host>/realms/<realm>`, and the secret is under **Credentials**.
4. People need **Email verified** on their account there. Turn it on only for addresses that somebody checked, and don't
   let people change their address without checking it again.

This is tested with Keycloak 26.8.

#### A Microsoft Entra tenant

Use this for one tenant whose people you list by domain. The built-in [Microsoft](#microsoft) is for everybody.

1. Register an app for **Accounts in this organizational directory only**, with a **Web** redirect to the return address.
2. The issuer is `https://login.microsoftonline.com/<tenant ID>/v2.0`, with the ID and not a name. `common`,
   `organizations`, `consumers` and the tenant of personal accounts are refused, because everybody can be in them.
3. Add the optional claims `email` and `xms_edov` to the ID token. Here `xms_edov` has to be `true` in place of `email_verified`.
4. Enter only domains that the tenant has verified. **Guests of a tenant can carry confirmed addresses of other
   companies**, so what counts are the domains entered here. Whoever is a guest with an address in one of them comes in
   like an employee.

People get another identifier for every client ID there, so it can't change while anybody is connected.
We have not tested this with a real tenant.

### The address of a server

For GitLab and Permesi an operator enters the address: `https://` and a name, without a port or path. A [server that you
add](#add-a-server-of-your-own) can have a path, and a port only if it is on the list below. Permesi connects to it
only when the name leads to public addresses, checks this for every connection, and never follows a redirect. The addresses that an added server names in its document are checked the same way. Otherwise an
operator could make the server reach services that only it can reach.

If such a server is inside of your own network, whoever runs this server names it, because operators must not be able to
open the network themselves:

- `--provider-private-host=login.corp.example:8443` allows exactly this name with exactly this port, or 443 without one. Repeat
  it for more, or separate them with commas in `PERMESI_PROVIDER_PRIVATE_HOSTS`. The name may then lead to the private ranges
  `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`. Loopback and link-local addresses stay
  refused, and so do the metadata services that clouds put into these ranges. A private address of the machine that runs Permesi
  is like any other: if the name leads there, Permesi connects to it. Patterns and IP addresses are refused.
- `--provider-private-addresses` is the older option. It opens every address, port and IP address, also on the machine
  itself, for every server that operators enter. Prefer the list. Permesi doesn't start with both.

Requests to entered addresses always go directly: `HTTPS_PROXY` in the environment of Permesi doesn't count for them, because a proxy
would look up the name itself.

TLS is always verified, and nothing turns that off. If the certificate comes from your own authority, put the certificate of that
authority into a PEM file and set `--provider-ca-file`. It is trusted beside the usual authorities, for entered addresses only: not for
Google or another provider with a fixed address, OpenBao or mail. Permesi reads the file when it starts, and
doesn't start if it has no usable certificate. Restart it after changing the file.

The address of GitLab or Permesi can't change while people are connected, because another server could give the same identifier to somebody else.

Each server has only one entry, also when that entry is turned off: with two, one person could get two accounts, and the
rules for new people of one wouldn't apply at the other. Entering an address that GitLab, Permesi or an added server
has already is refused (`409 issuer_taken`). Entries that shared an address before 0.7.7 stay as they are:
Permesi starts, people keep signing in with both, and you can still change them or turn one off. Only their address can't be
entered anywhere else. Keep the one that people are connected to and turn the other off.

### Change or turn it off

- **New secret:** create a second one at the provider, enter it here, then delete the old one there. The field is
  always empty because the server never returns the secret; leaving it empty keeps the stored one.
- **New client ID:** it always needs its own secret. People stay connected, except with Microsoft.
- **Off:** nobody can start or finish signing in with it, and connections stay. Sessions that exist go on.

Every change is recorded in `identity_provider_audit_log` with the operator and without the secret, for a year. For an added server
it also has the name, the domains and the host of every address. If
the operator's account is deleted, the entry stays without a name. A change of the settings also ends the sign-ins that
are under way; saving the same settings again, without entering a secret, does not.

## Let people in without registering

An operator chooses who can get an account on the first sign-in with each provider.

| Choice | Who comes in |
| --- | --- |
| **Nobody** | No new people. This is the default. Accounts that connected the provider still sign in with it. People who first came in through it can't sign in any more |
| **Only addresses and companies I list** | Google and added servers with domains. A specific address or a domain such as `@example.com` |
| **Anyone** | New people with the required address proof who meet the signup policy. They can use applications open to everyone |

Only Google and [added servers](#add-a-server-of-your-own) can grant entry by a list, on this server or in an application. An added
server does it inside of its own domains only. The other providers can verify
an address without controlling who keeps it. They always create personal accounts. Their operators can choose
**Nobody** or **Anyone**.

**Anyone** follows the signup of this server for people who are new, so it is no way around it:

- With `--signup-mode closed` nobody new comes in this way. With `restricted`, only addresses of the allowed domains do.
  People you list, here or in an application, still come in: naming them is your decision. Accounts that exist go on
  signing in.
  The page of the provider shows the mode of this server and its domains under **Anyone**.
- Every new person counts like a signup of their network, and where a [human check](human-check.md) is on, they may have
  to pass it. They come back to the sign-in page for it and then go to the provider once more. Nobody who has an account, or
  whom you listed, is ever asked.

Domains in `--signup-refused-domain` can't come in at all.

An application can let in addresses and companies of its own, from Google or an added server, on its page **Who can sign in**. That also works while the
provider's choice is **Nobody**. These people get this application and no other. So "only alice@gmail.com may use this
application" is one entry there. Somebody blocked in an application stays blocked, whatever a list says.

People who registered here themselves don't depend on any of this. An address that already has an account can't be listed;
allow that person on the page of the application instead.

To make providers the only way to register, turn off
[registration with email](registration-security.md#registration-with-email) on **Admin Dashboard**.
At least one enabled provider must admit new people through **Anyone** under the server's signup
mode, a list of addresses or companies, or a rule of an active application. A provider that only
lets people sign in to accounts they already connected is insufficient. If you later close the last
way in, email registration stays off until you turn it back on. The sign-up page then offers only the
providers that let new people in; the sign-in page offers every enabled one.

### What counts

1. **The permanent identifier decides who somebody is.** The address only decides whether they may come in.
2. **Require the proof in the table above.** Missing, false, null, repeated or string verification fields
   never count. Google must also [host the account](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
   on Gmail or Google Workspace. An address verified once by another provider can qualify only for **Anyone**.
3. **A listed address belongs to the first person who comes in with it.** If the address is given to somebody else later,
   that person is refused. Remove the entry and add it again to let them in.
4. **With Google, a company is what Google says about the account, not the text after the `@`.** It has to be the same domain exactly. With an
   added server it is the domain of the confirmed address, because that server answers only for the domains you entered.
   `@gmail.com` is refused as a company, because everybody can have such an address.
5. **An unfinished registration with the same address goes away.** Otherwise somebody could register the address
   in advance and share the account later.

The rules are checked at every sign-in, in any way, and at every request of a session. So removing an entry ends at once
what it gave. Signing the people out and telling the applications follows right after, for up to 1,000 accounts at a time.
With tens of thousands of people that can take a minute. What is done stays done: if the database fails with the same accounts
three times in a row, or Permesi restarts in the middle, the nightly cleanup does the rest.
Changes are recorded in `entry_rule_audit_log`, and those of an application in its history too.

### Personal and company accounts

Which kind an account is depends on what let the person in the first time, and never changes.

| | Personal: an address, or anyone | Company: `@example.com` |
| --- | --- | --- |
| Signs in with | The provider, an own passkey, or a password set later | Only the provider |
| What a passkey is for | Signing in and confirming changes | Only confirming changes |
| Connect another provider | Yes | No |
| Asked again | After the usual lifetime of a session | Also when the time of the company is over |

**Ask the company again after** is that time, 24 hours by default and between 1 hour and 30 days. It counts from the last
sign-in with the provider and covers applications too. When it is over the person clicks the button of the provider once
more, usually without a password. So somebody who left the company, and whom nobody reported, is out by then at the latest.
To end it at once, [suspend the account](account-containment.md).

A shorter time applies at once to everybody who is signed in; a longer one from the next sign-in on.

### Accounts without a password

- Sensitive changes need a passkey instead of a password, also right after signing in with the provider. The first
  passkey can be created within ten minutes after signing in with the provider the account came from, in that same session. Another provider that was connected later can't do it. The owner gets a mail about it.
- **Forgot password** sets a first password for a personal account, if password reset is on.
- Trying a password on such an account gets the same answer as an unknown address.
- The last way to sign in can't be removed: the answer is `409`. A provider that operators turned off doesn't count as one.
- The address follows the one at the provider, as long as there is no password.

## What a person can do

| Action | Needs |
| --- | --- |
| Connect | A session with a password or passkey proof of the last ten minutes, when it starts and again when the provider answers |
| Sign in | The connected account, then the second factor if the account has one. A recovery code needs a sign-in with the password or a passkey |
| Disconnect | A password or passkey proof of the last ten minutes. It works while the provider is turned off |

An account has one connection per provider, and an account at a provider belongs to one account here. The only way in
can't be disconnected.

A sign-in with a provider is a full sign-in for applications, but no proof of the password: changing the password, a
factor, a connection, an application or an operator asks for the password first. So somebody who takes over an account
at a provider cannot take over the account here for good. For the same reason a provider doesn't sign in an account that
still has to set up a required second factor: that takes the password or a passkey. See
[session lifecycle](mfa-lifecycle.md).

A password reset keeps the connection, like passkeys. If somebody else had access to an account, its owner should
also look at **Security** and disconnect a provider and remove passkeys that aren't theirs.

Connecting and disconnecting appear in the [activity](sign-in-activity.md) of the account.

## Provider buttons in an application

An application can add `provider=google` or another enabled provider ID to its
ordinary `/authorize` request. A person without a session goes to the provider
automatically. A person with a session can continue with the displayed account
or sign in through the provider. The application's access and consent rules
apply in either case.

When the provider allows no new people, each person must first connect the
provider to their Permesi account. If a provider cancels or refuses the sign-in,
the person can choose another way to sign in. If a new person needs the human
check, they complete it on Permesi and then resume the same application request.

See [Add a provider button](connect-your-first-app.md#add-a-provider-button).

A provider says who somebody is and not that they signed in just now. An application that asks for
[a new sign-in](step-up.md) therefore gets one only with a passkey, password or second factor of the account here. A wanted
provider can't change that.

## How it works

1. The page asks the server to start. The server stores one row in `provider_exchanges`, sets a cookie for this
   browser (`__Host-permesi_provider`, `HttpOnly`, `Secure`, `SameSite=Lax`) and answers with the provider's address.
2. The provider sends the browser to the return address with a one-time code.
3. The server deletes the row that `state` and the cookie name together, and commits that before it uses the code.
   Every answer therefore works once, in the browser that started it.
4. It exchanges the code outside of any database transaction, using PKCE, and learns which account it is: from the claims of
   an ID token or from the provider's account endpoint. When required it also checks address proof from
   that exchange. It discards the access token after the last request.
5. One transaction locks the account, the connection and the settings, and issues the session or stores the connection. A
   change of the settings, a suspended account or an ended session since step 1 refuses it.
6. The browser goes to `/login` or `/account/security` with `provider=done` or a fixed `provider_error`. These
   pages ask the server who is signed in; the address itself proves nothing. A sign-in to an application
   that waits in the same tab then continues.

The row holds `state`, the cookie and the session only as hashes, next to the provider, the purpose, the times and, for a
connection, the account. The PKCE verifier and the nonce are derived from the cookie's random value, so a copy
of the database cannot complete a sign-in.

**An added server signs, too.** Its tokens count only with a valid signature of a key from its key address, beside everything
below. Permesi keeps the keys for as long as the server allows, between five minutes and an hour, and asks again for an unknown one
at most once a minute. If the key address gives no answer, the known keys stay good for a day.

**Why no signature check for the built-in ones:** the ID token comes directly from the provider's token endpoint over verified TLS.
[OpenID Connect Core 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) allows this
to replace checking the signature, and the keys to check it with would come over the same kind of connection. All other
rules apply: issuer, audience, authorized party, expiry, issue time, nonce and a usable identifier. No ID token
is ever accepted from a browser. Microsoft has an issuer for every tenant; the token must belong to the tenant that its issuer
names, and the tenant is stored with the identifier.

**One provider can't answer for another:** each has its own return address, and a pending round trip belongs to one provider.
Google, Discord and Permesi also name themselves in the return (`iss`, RFC 9207), and Permesi refuses it if they don't. Any
other name is refused for every provider.

### Errors on the page

| `provider_error` | Meaning |
| --- | --- |
| `cancelled` | The person declined at the provider |
| `no_new_people` | This provider accepts no new people. Sign in another way and connect it under Security |
| `unverified_address` | The provider did not confirm a usable address. Verify it and permit sharing, or use another provider |
| `check_needed` | Complete the human check and continue with the same provider account |
| `not_connected` | Nobody can sign in with this account. The answer is the same whether it is not connected, not allowed, suspended, or its address has an account here already. The server's log says which |
| `taken` | It is connected to another account here |
| `reauthenticate` | The password is needed again before connecting |
| `password_needed` | The account must set up its second factor first, with its password or a passkey |
| `failed` | The return doesn't belong to this browser, was used, took too long, or its token is not valid |
| `unavailable` | The provider, OpenBao or the database did not answer, a limit was reached, or the provider refused the client ID, secret or return address. The server's log says which |

For these refusals, look for `Sign-in provider: refused` in the log, which needs the log level `info`. It names nobody.

| The log says | What to do |
| --- | --- |
| `the address already has an account, …` | That person signs in with a passkey or password and connects the provider under Security. Permesi never does it because the address is the same |
| `nobody connected this account …` | See [who may come in](#let-people-in-without-registering) or connect under Security |
| `a usable email with xms_edov=true is required` | Check the [Microsoft registration](#microsoft) and the domain verification |
| `the provider confirmed no usable email address` | Check the address, its verification and the permissions granted to the provider app |
| `an email in the entered domains with email_verified=true is required`, or `xms_edov=true` | The added server confirmed no address, or one outside of its [domains](#add-a-server-of-your-own) |
| `no rule lets this address in` | Check the entry setting or, for Google and added servers, add the address to the list |
| `the signup mode accepts nobody with this address` | Check `--signup-mode` or the allowed domains. Google and added servers also support lists |
| `the domain of the address is refused here` | It is in `--signup-refused-domain` |
| `the account is suspended, …` | Reactivate the account, if that is right |

If the provider itself shows an error about the redirect URI, the return address there differs from the one in the console.

## Settings and limits

| Setting | Default | Meaning |
| --- | --- | --- |
| `--provider-timeout-seconds` / `PERMESI_PROVIDER_TIMEOUT_SECONDS` | `5` (1–10) | How long to wait for the provider |
| `--provider-login-ttl-seconds` / `PERMESI_PROVIDER_LOGIN_TTL_SECONDS` | `600` (60–3600) | How long somebody may take at the provider |
| `--provider-private-addresses` / `PERMESI_PROVIDER_PRIVATE_ADDRESSES` | off | Let an entered server address lead everywhere, also into every private network. Prefer the next one |
| `--provider-private-host` / `PERMESI_PROVIDER_PRIVATE_HOSTS` | none (up to 64) | Exact hosts in a private network that operators may enter, with a port unless it is 443 |
| `--provider-ca-file` / `PERMESI_PROVIDER_CA_FILE` | none | PEM file with more certificate authorities for entered addresses |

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
| `POST /v1/admin/providers/check`, `POST /v1/admin/providers`, `DELETE /v1/admin/providers/{provider}` | The same with a recent password or passkey: check, add and remove a server |
| `GET` and `POST /v1/admin/providers/{provider}/rules`, `DELETE /v1/admin/providers/{provider}/rules/{rule_id}` | Enabled platform operators; a change needs a recent password or passkey |
| `GET` and `POST /v1/applications/{app_id}/rules`, `DELETE /v1/applications/{app_id}/rules/{rule_id}` | The same, for one application |
| `POST /v1/auth/passkey/reauth/start` and `/finish` | The owner of the account, to confirm a change with a passkey |

Operator settings include `entry_modes`. Supplying `listed` or adding an instance or application rule for
a provider without that mode returns HTTP 400 with `provider_confirms_no_addresses`. This code means the
provider cannot vouch for addresses on a list.

## Add a built-in provider

This is for developers. Operators [add a server](#add-a-server-of-your-own) without any code. A provider is one file with facts, one icon and one line. There is no code to write, no page to change and no database change.

1. Check that the provider supports the authorization code flow for a server with a secret and PKCE (`S256`), and tells who signed in with
   either an ID token (OpenID Connect) or an address that returns a permanent `id`. An identifier that can be given to somebody else,
   such as a name or an e-mail address, is not enough.
2. In `services/permesi/src/api/handlers/auth/providers/catalog/` copy the file of a similar provider: `google.rs` for an ID token,
   `github.rs` for an account address, `gitlab.rs` if operators enter the server. Fill in the addresses from the provider's own
   documentation, and link it.
3. Put its icon beside it as an SVG that looks right on white. Only shapes are allowed, and the brand's rules must allow the use.
4. Add its name to the `catalog!` list in `mod.rs`. The order there is the order people see.
5. Add its case to `CASES` in `auth/tests/providers/every.rs`: the same facts once more, written down independently. The tests then
   run it through a complete sign-in and all refusals:

   ```sh
   cargo test --locked -p permesi --all-features --lib -- provider catalog
   ```

6. Try it with a real registration, and add it to the tables above.

Start with `AnswersFor::Nobody`. Choose `Verified` only with documented evidence and identify the exact source
in `Proof`. Reserve `Hosted` for a provider responsible for assigning the address or managing the company.
Test identity alone as well as public signup and refusal cases in `every/entry.rs`.

If a provider needs something these files can't say, extend the shared code in `oidc.rs`, `user_endpoint.rs` or `wire.rs` with an
option that names what it does. Never make a check weaker for all providers to fit one.
