# Human check

Permesi can put a check before the forms that strangers can use to send mail: signing up, resending a
verification link and requesting a password reset, and before a [sign-in provider](sign-in-providers.md)
that is open to anyone creates a new account. Without configuration there is no check. You choose one
of two:

| | Cloudflare Turnstile | Puzzle (proof-of-work) |
| --- | --- | --- |
| What it shows | Cloudflare believes that a person is there | The browser spent some computing time, nothing else |
| Other services | Browser and server contact Cloudflare | None |
| You need | A site key and a secret key from Cloudflare | One number |
| Stops | Most scripts | Nobody; every request costs more |

**Choose Turnstile when scripts really attack your forms.** A puzzle cannot tell a person from a
script, and a rented server or a graphics card solves it many times faster than an old phone. It
makes mass requests slower next to the [rate limits](authentication-operations.md); it does not
replace them. Choose it when no outside service may take part.

Both use the same modes, forms and signup ticket. The same release and the same web build serve all
cases, and nobody loads anything from Cloudflare unless Turnstile is set up and asks.

## Turnstile

[Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) works with **your own** keys. No
keys are built into Permesi, and your site does not have to be hosted at Cloudflare.

| Value | Secret? | Where it goes |
| --- | --- | --- |
| Site key | No, visitors' browsers see it | `PERMESI_TURNSTILE_SITE_KEY` on the API servers |
| Secret key | Yes | OpenBao, KV v2 record `turnstile`, field `secret_key` |

Cloudflare's examples write the site key into the page. Here the web build needs neither key: the API
server sends the site key in the answer that asks for the check, and the page gives it to the widget.
So one web build serves everybody, and there is one place to set the key. A CI variable, such as a
GitHub Actions variable, has no effect by itself. It helps only when your own deployment job passes it to the API
server's environment, and then only for the site key. Never put the secret key there.

### Turn it on

1. In the Cloudflare dashboard, create a Turnstile widget (Managed mode) and add the hostname of your
   web console to it, for example `id.example.com`. Use a separate widget for each environment.
2. The [OpenTofu module](../openbao/contrib/opentofu/README.md) lets Permesi read the record. If you use another mount than `secret/permesi`, allow `read` on `<mount>/data/turnstile`.
3. Store the secret key as the operator who may write to that mount. This asks for the key without
   showing it, and keeps it out of the process list and shell history:

   ```bash
   (read -rs key && printf '%s' "$key" | jq -Rs '{secret_key: .}' \
     | bao kv put -mount=secret/permesi turnstile - >/dev/null)
   ```

4. Let the API servers open HTTPS connections to `challenges.cloudflare.com`.
5. If a proxy or host adds its own `Content-Security-Policy`, allow
   `https://challenges.cloudflare.com` in `script-src` and `frame-src`. The policy inside the web build
   already does.
6. Set the site key on every API replica and restart them:

   ```bash
   PERMESI_TURNSTILE_SITE_KEY=<your site key>
   ```

   With the [Helm chart](https://github.com/permesi/permesi-helm), put it in the values of `permesi`
   and allow the connection of step 4 if you restrict egress:

   ```yaml
   extraEnv:
     - name: PERMESI_TURNSTILE_SITE_KEY
       value: "<your site key>"
   ```

A server with a site key refuses to start when it cannot read the secret, so a half-finished setup
does not go unnoticed. It also refuses the secret key as the site key. Any other wrong secret shows only at the first check, as `challenge_unavailable`.

While replicas restart one after the other, some have the key and some do not. A request that reaches
one without it passes unchecked, and a signup, resend or reset that meets both fails and works when
repeated; signing in is not affected. The same happens while you change the keys. If the check must
not have a gap, stop the old replicas before the new ones start.

**Check that it works:** as an operator open Admin Overview. The Human check card says "Not set up"
until the site key arrives. Choose Always, sign up in a private window, and pass the check. Then
choose the mode you want to keep.

**Turn it off** with Off in the console, which takes effect within seconds. To remove the feature,
unset the site key or the difficulty and restart; then the Turnstile record can go too.

## Puzzle

Set how hard it is on every API replica and restart them. A server refuses to start with this and a
site key together.

```bash
PERMESI_PROOF_OF_WORK_DIFFICULTY=20
```

With the Helm chart, put it under `extraEnv` as above. There is no further secret, no host to allow and
no record to store. To change only the number, replicas may restart one after the other: each puzzle
carries its own difficulty, and every replica of the installation accepts it. **To change from
Turnstile to the puzzle or back, stop the old replicas before the new ones start.** Otherwise a request
can reach a replica with the other check, which refuses it; one with Turnstile sends the solved puzzle
to Cloudflare first.

The number is the binary logarithm of the hashes a browser tries on average, so one more doubles that
work. It can be 16 to 24. The table shows the solver of the web build alone in Chromium on a fast laptop
(AMD Ryzen 9 8945HX), whose processor was then slowed down to stand for weaker devices. No real phone
was measured, so try yours before you go above 20.

| Difficulty | Laptop | 4 times slower | 6 times slower | 20 times slower | One core of the same laptop, without a browser |
| --- | --- | --- | --- | --- | --- |
| 18 | 0.1 s | 0.3 s | 0.4 s | 1.4 s | 0.02 s |
| 20 | 0.3 s | 1.2 s | 1.8 s | 6 s | 0.1 s |
| 22 | 1.1 s | 5 s | 7 s | 23 s | 0.4 s |
| 24 | 4.5 s | 19 s | 29 s | 92 s | 1.4 s |

The times for 18 are measured and the others calculated from them. Start with 20 in automatic mode,
and raise it for a while when requests from many networks keep coming. The last column shows why it is
only a price: a script does not run in a browser.

The page computes in short slices and stays usable. If it takes longer than a moment, it shows how far
it is and can be stopped. A puzzle is valid for ten minutes.

## Choose when visitors are asked

An operator with an active admin elevation chooses under Admin Overview. Every replica follows within
about five seconds.

- **Off**: nobody is asked.
- **Automatic**, the default once configured: only a client network that already sent more than
  `PERMESI_TURNSTILE_AUTOMATIC_AFTER` of these requests in the current rate-limit window is asked. A
  signup counts as two. A network is one IPv4 address, or an IPv6 `/64` and, at ten times the
  number, the `/48` around it. Other networks never cause it. Visitors without a known address, as
  behind a proxy that is not [configured as trusted](authentication-operations.md#transport-trust),
  count as one network.
- **Always**: everybody is asked. Use it while fake signups come from many networks.

| Option | Environment | Default | Range |
| --- | --- | --- | --- |
| `--turnstile-site-key` | `PERMESI_TURNSTILE_SITE_KEY` | unset, so off | |
| `--proof-of-work-difficulty` | `PERMESI_PROOF_OF_WORK_DIFFICULTY` | unset, so off | 16 to 24 |
| `--turnstile-automatic-after`, for both | `PERMESI_TURNSTILE_AUTOMATIC_AFTER` | 6 | 0 to 10000 |
| `--turnstile-timeout-seconds` | `PERMESI_TURNSTILE_TIMEOUT_SECONDS` | 5 | 1 to 10 |

Set the same values on every replica.

## What it does

1. The visitor submits a form. If the server wants a check it answers 403 `challenge_required`, before
   it looks up any account. The answer carries the site key:

   ```json
   {"error": {"code": "challenge_required", "message": "Confirm that you are human to continue."},
    "human_check": {"provider": "turnstile", "site_key": "0x4AAA…"}}
   ```

2. Only then does the page load the widget from Cloudflare. When the visitor passes, the page sends
   the form again with the widget's token.
3. The server verifies the token with Cloudflare. It accepts it only when it was issued for the same
   form, on a host of `--frontend-base-url` or another allowed web origin. A token works once.
4. For signup, the server returns a ticket for that address, valid for ten minutes. It refuses to
   finish a signup without one. The ticket can be sent again in that time; the rate and mail limits
   apply to every use. A stricter mode applies to signups that start after it.

With a puzzle, step 1 brings the puzzle instead of a site key, the page solves it, and step 3 needs
nobody else:

```json
{"error": {"code": "challenge_required", "message": "Confirm that you are human to continue."},
 "human_check": {"provider": "proof_of_work", "puzzle": "AAAA…", "parts": 16, "bits": 16}}
```

For each part the browser looks for a number such that SHA-256 over the text of the puzzle, the part
(one byte) and the number (eight bytes, highest first) starts with `bits` zero bits. Sixteen small
parts take a more even time than one large one. The server signs the puzzle together with the form, the
difficulty and the expiry, so it stores nothing until a correct solution arrives. A wrong one costs it
a few hashes. The ID of a solved puzzle is then stored until it expires, so a solution counts once on
all replicas. If the database cannot tell, the answer is `challenge_unavailable`. SHA-256 was chosen
over a function that needs much memory, because a wrong solution of that would cost the server as much
as its sender.

A sign-in provider says only at the end whether somebody is new. A new person who needs the check comes
back to the sign-in page with `check_needed`, passes the check there and goes to the provider once more.
The server remembers in that round trip that the token was accepted; it still accepts the round trip only
once and from the same browser. People who have an account, or whom an operator listed, never get there.

A refused token answers 403 `challenge_failed`, also with the site key or a new puzzle, and the page offers a new check. If Cloudflare gives
no usable answer in time, the answer is 503 `challenge_unavailable`. Visitors who must be asked cannot
continue during such an outage; choose Off to let everybody through. Signing in to an existing account
never asks for the check, and requests that wait for Cloudflare may use only half of `--public-max-in-flight`; the
rest get the same 503 at once. With that option at 1 there is no half, so keep it higher.

With Turnstile, Permesi does not send the visitor's address to Cloudflare. A visitor who is asked does load the widget
from there, so mention it in your privacy notice. The widget's script then runs in the page that holds
the signup form until the page is reloaded, so using this feature means trusting Cloudflare with it.

## Local development

Create a separate widget with `localhost` or your development hostname and use its keys. Cloudflare's
[test keys](https://developers.cloudflare.com/turnstile/troubleshooting/testing/) show the widget, but
Permesi refuses their tokens on purpose: they name no form and a foreign host.
