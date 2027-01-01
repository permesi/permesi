# Ask for a new sign-in

Somebody can stay signed in to Permesi for days. Before changing a bank account or deleting a project, your application
may want to know that the right person is there now. It asks with two parameters of an ordinary `/authorize` request.

| Parameter | Meaning |
| --- | --- |
| `prompt=login` | Sign in again now, whatever session there is |
| `max_age=N` | A session is enough if the person proved who they are at most `N` seconds ago. Digits only, at most 10; more than 30 days count as 30 days; `0` means the same as `prompt=login` |

Both work without `openid`, but only an ID token tells you when it happened. `prompt` can be `login consent` to ask for consent, too.
With `prompt=none` nobody is asked: if a new sign-in is needed, the answer is `login_required`. Another value, a repeated
one or `none` together with another gets `invalid_request`.

## Do it safely

1. Start an ordinary sign-in with a new `state`, nonce and PKCE verifier. Send `max_age=0`, also if you send `prompt=login`:
   only `max_age` makes the next check possible in every library. **Store the time of the start next to `state`.**
2. Check the new ID token: the **same `sub`** as before, and `auth_time >= start - max_age - 60`. Compare with the start and not
   with now, because somebody may read the consent page for two minutes. The 60 seconds are for clocks that differ.
3. If `auth_time` is missing or too old, or the person is another one, show an error. Don't start again by yourself.

**Never skip step 2.** The parameters go through the browser, and whoever sits there can remove them before they reach Permesi.
Permesi then sees an ordinary sign-in. Only your check notices.

Ask right before the action and tell people why. Don't ask at every sign-in: people who type their password all day stop
looking where they type it, and people who come from Google or a company may not get through.

This protects against an old session or an old stolen cookie, not against somebody who got in a moment ago.

## What counts

The time is the first thing the person proved **to Permesi** in this sign-in: a password, passkey, authenticator code,
security key or recovery code that the account had before. With a password and a code it is the time of the password.

- **A provider alone doesn't count.** Google says who somebody is, but not that they signed in just now. They need a passkey or
  password of their own here, or a second factor after the provider. Without any of these Permesi offers to create a
  passkey, which works from the next sign-in on. An account of a company without a second factor can only go back.
- **Confirming a password inside Permesi doesn't count.** That is for a sensitive change there and no sign-in.
- **A session from before the upgrade to this version doesn't count,** because its time isn't known. It asks once more.

`auth_time` is in the ID token whenever this time is known, also if you didn't ask. It is missing if it isn't known. If you asked
with `max_age` and got a code, it is there. Access tokens and `/introspect` don't have it.

## What the person sees

The sign-in page names your application and the reason, and has a way back to it. Whoever goes back leaves with
`login_required`; nobody is signed out for that. After the new sign-in the old session of that browser ends, and with it open admin
pages. Other devices stay signed in. Somebody else can sign in, too, so check `sub`.

A sign-in counts for the requests that were waiting for it. Opening the same `/authorize` address later is a new request and
asks again.

![How Permesi checks a demanded sign-in](diagrams/fresh-sign-in.svg)

*Source: [diagrams/fresh-sign-in.d2](diagrams/fresh-sign-in.d2)*

## How it works

Permesi turns the demand into one point in time by the clock of its database, when the request arrives, and never changes it. It
compares that point with the time of the session before it shows consent, when somebody allows, and once more in the
database when the code is stored. A session that doesn't meet it is never bound to the request. If the same session comes back three times,
Permesi shows a page of its own instead of another redirect, so nobody is sent round in a circle.

The counter `permesi_oauth_sign_in_demands_total` shows how often applications ask; see [metrics](metrics.md). The log names the client.

Permesi can't ask for a certain kind of sign-in yet: `acr_values` is refused, and no token says how somebody signed in.

## Older versions

Only a version that knows `prompt=login` and `max_age` writes an `auth_time` you can rely on. An older one writes the time of its
session: confirming a password in the console moves it, and a provider alone is enough. It also exchanges codes of the new version,
and then puts its own, later time into the ID token. Your check in step 2 would accept it.

- **Never run an older server beside the new one.** [The upgrade](../SETUP.md#upgrading-the-database) stops every replica first. Don't
  replace them one by one. Let applications ask only after every replica is new.
- **Going back to the older version takes the protection away.** It refuses both parameters with `invalid_request`, so an
  application that always sends them can't sign anybody in. One that leaves them out to get going again must not trust `auth_time`.
  Turn off in your application whatever needs a new sign-in before you go back. Going back needs the backup from before the
  upgrade, which ends every sign-in since.
- **After you upgrade again,** sessions that the older version issued have no known time and ask once more.
