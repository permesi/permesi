# OpenID Connect conformance

The OpenID Foundation publishes a [conformance suite](https://gitlab.com/openid/conformance-suite) for OpenID Connect servers.
This page says how Permesi does in it. We ran the suite ourselves, on a local test installation. **Permesi is not
certified**, and this page is not a claim that it conforms.

Last run: 1 January 2027, suite 5.3.7, Permesi 0.7.6 with the changes up to commit `ff0a55e8`. All numbers below are from that run.
Two things have changed [since then](#changed-after-the-run), and we haven't measured again.

## Results

| Profile | Result |
| --- | --- |
| Config OP (the published metadata) | passed, 1 of 1 |
| Basic OP (code flow, client with a secret) | **not passed**: 2 passed, 1 warning, 2 need a review by a person, 4 skipped, 26 failed |

The other profiles don't apply. Permesi has no implicit or hybrid flow, no `form_post` responses and no dynamic client
registration. It has no end-session endpoint either, which both the RP-initiated and the back-channel logout profiles require.
Permesi does send [back-channel sign-out messages](ending-access.md#be-told-when-access-ends).

## Why so many fail

Permesi requires [PKCE](oauth-foundation.md#authorization-code--pkce) with S256 from every client. Only one test of the
Basic profile sends it, and that test passes. For 19 of the 26 failures this is the only reason. The other 7 would fail with
PKCE, too; they are in the table below.

We keep the requirement. To see the rest, we ran the same tests again and added PKCE to each request on its way to Permesi.
This second run is for finding problems and doesn't count as a conformance result: 19 passed, 3 warnings, 2 need a review,
4 skipped, 7 failed.

## What is missing

| Difference | Effect in the second run | Plan |
| --- | --- | --- |
| `prompt=login` was refused | 1 failed | changed: [now supported](#changed-after-the-run) |
| `max_age` was refused | 2 failed | changed: [now supported](#changed-after-the-run) |
| `acr_values` is refused | 1 failed | [#114](https://github.com/permesi/permesi/issues/114) |
| `id_token_hint` is refused | 1 failed | open |
| The `claims` parameter was refused | 1 failed | changed: [now ignored](#changed-after-the-run) |
| `client_secret_post` is not supported, only `client_secret_basic` | 1 failed | [#109](https://github.com/permesi/permesi/issues/109) |
| `/authorize` takes `GET`, not `POST` | 1 warning | open |
| UserInfo takes the access token only in the `Authorization` header | 1 warning | stays |
| UserInfo returns only some of the profile claims | 1 warning | stays |

OpenID Connect Core requires `acr_values` without an error, and `POST` at `/authorize`. Permesi refuses `acr_values`
instead of ignoring it, so no application believes that somebody signed in more strongly than they did. `POST` is simply missing.

The two tests that need a review send a redirect address that isn't registered. Permesi didn't redirect and answered
with status 400, but its error page didn't say what was wrong.

The skipped tests are for the scopes `address` and `phone` and for request objects, which Permesi doesn't offer.

## Changed after the run

- **`prompt=login` and `max_age` work.** See [Ask for a new sign-in](step-up.md). We haven't run the suite again yet.
- **`claims` is ignored.** The metadata always said that Permesi doesn't support it. An application that sends it gets the claims of
  its scopes. We expect a warning instead of the failure, because the test asks for `name` without the scope `profile`.
- **Errors say more.** If Permesi can't send an error back to the application, the person sees a page that names the possible reasons:
  an unknown application, an address that isn't registered or a malformed request. It doesn't say which one, and it doesn't show the
  address. Errors that do go back to the application name the refused parameter in `error_description`.

Neither changes the result of the Basic profile, because the missing PKCE stops almost all of its tests first.

## What works

With PKCE, these parts passed: sign-in with and without a nonce, ID token checks, UserInfo with `GET` and `POST`, the `email` scope,
`prompt=none` with and without a session, unknown parameters, language and display hints, refused reuse of a code, which also ends
the access token, and refresh tokens bound to their client.

The [scenario suite](oauth-scenarios.md) tests sign-in with the `openidconnect` library for Rust and with Better Auth.

## How it was run

The suite ran in containers next to the stack of the [scenario runner](oauth-scenarios.md): real services, TLS, a registered
person and Chromium for sign-in and consent. Two confidential clients with one HTTPS redirect address are enough. The
browser built into the suite can't show the Permesi sign-in page, so a script controlled Chromium instead.

Run it again after changes to `/authorize`, `/token`, `/userinfo` or the metadata, and update this page.
