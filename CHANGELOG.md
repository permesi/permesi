# Changelog

Releases before 0.7.0 are described on the [releases page](https://github.com/permesi/permesi/releases).

## [0.7.10] - 2027-01-02

**From 0.7.9, the database needs no SQL.** Permesi still needs revision 12: if you come from 0.7.0 to 0.7.8, stop every
replica and run `db/sql/upgrade_permesi.sql` as `openbao_permesi` before starting the new version. Genesis needs SQL only
if you come from 0.7.0 or 0.7.1. [Upgrading the database](SETUP.md#upgrading-the-database) has the steps.

Update Genesis, Permesi and the web app together. No new option has to be set.

What changed

- Permesi and Genesis refuse an answer of OpenBao above 4 MiB, so that a faulty server or proxy can't fill their memory.
  Only a signing key with thousands of versions comes near that. [Old versions can be removed](openbao/README.md#transit-key-retention-optional).
- Failures that were dropped silently now reach the log or the answer: two database writes, and a passkey challenge or
  public profile that can't be written.
- The upgrade guide says when it helps to turn user images off. That step is optional.

For developers: the tests start faster and depend less on the speed of the machine, and large source files can't keep
growing without a recorded reason.

## [0.7.9] - 2027-01-02

**Apply the SQL before starting the new Permesi.** Stop every replica and run `db/sql/upgrade_permesi.sql` as
`openbao_permesi`. Permesi needs revision 12 to start. **You can come from any release since 0.7.0** and skip the ones in
between. Genesis needs SQL only if you come from 0.7.0 or 0.7.1: run `db/sql/upgrade_genesis.sql` as well.
[Upgrading the database](SETUP.md#upgrading-the-database) has the steps, and
[this table](docs/upgrade-by-version.md) says what else your version needs.

Update Genesis, Permesi and the web app together. No new option has to be set. If you use the packages and have a drop-in
for a unit, read [the units for systemd](SETUP.md#the-units-for-systemd) first.

What changed

- **An application can ask for a new sign-in** before something important, with `prompt=login` or `max_age` in its
  `/authorize` request. The sign-in page names the application and the reason, and has a way back. **The application must
  check `auth_time` in the new ID token,** as the [guide](docs/step-up.md) shows. Let it ask only after every replica is
  new. Sessions from before the upgrade ask once more.
- **`auth_time` in the ID token now says when the person proved who they are.** Until now it could be the later time of the
  session. It is missing if Permesi doesn't know it: after a sign-in with a provider alone, and for sessions from before
  the upgrade.
- Who signs in again in a browser ends the session that this browser had, also one of another account. Other browsers
  stay signed in. The old session stayed until its expiry before. Its record under "Sign-in activity" can be missing if
  the other account is busy for more than ten seconds, if many such records wait, or if the server stops at that moment.
- Sign-ins, signups, changes of providers and the daily cleanup could wait for each other until one of them failed. They
  now go in the same order, and the cleanup leaves sign-ins that are in use to its next run. In rare cases, such as deleting
  an account while an application signs it in, one of the two can still fail and has to be repeated.
- Permesi and Genesis can listen on one address, with `PERMESI_LISTEN_ADDR` and `GENESIS_LISTEN_ADDR`.
  [Use loopback](SETUP.md#listen-address) if the proxy runs on the same server.
- The systemd units allow the services only what they need, and wait for the OpenBao Agent. After a wrong setting a
  service ends with the status 2 and stays stopped. After any other failure it starts again for as long as it takes.
- In the examples each OpenBao Agent has a [user of its own](openbao/contrib/opentofu/README.md#move-an-agent-to-a-user-of-its-own),
  and its certificate can [renew itself](openbao/contrib/opentofu/README.md#renew-the-bootstrap-certificate). Agents that
  you set up earlier keep running as they are.
- The guide says how to [revoke the root token](SETUP.md#revoke-the-root-token) of OpenBao and how to get a new one.
- **Permesi and Genesis leave a PostgreSQL server that only reads.** After a cluster changed its leader, they could keep
  connections to the old one, and every change failed until somebody restarted them. Now they close such a connection
  and connect again until they reach a server that takes changes. Meanwhile `/ready` answers `503`, and the log says
  `PostgreSQL takes no changes`. Neither service starts on a standby anymore.
  [PostgreSQL with Patroni](docs/patroni.md#what-ready-shows) has the details.
- **Try an upgrade of the database before you do it.** `try_upgrade_permesi.sql` and `try_upgrade_genesis.sql`
  make the first checks. On a restored copy, `-v offline=yes` makes them do everything, say what changes and how long it
  takes, and undo it. See [SETUP](SETUP.md#try-the-upgrade-first).
- If something else uses the tables, the upgrade now says which process, before it starts to work.
- The upgrade keeps the tables locked for a shorter time. Its final check went through everything that had expired, which
  took 25 seconds with 1 million old sessions and 3 million old tokens; the whole upgrade now takes 2.
- The upgrade ends after 10 minutes and undoes everything. `-v time_limit=30min` sets another limit.

## [0.7.8] - 2027-01-01

**Apply the SQL before starting the new Permesi.** Stop every replica and run `db/sql/upgrade_permesi.sql` as
`openbao_permesi`. Permesi needs revision 11 to start. **You can come from any release since 0.7.0** and skip the ones in
between. Genesis needs SQL only if you come from 0.7.0 or 0.7.1: run `db/sql/upgrade_genesis.sql` as well.
[Upgrading the database](SETUP.md#upgrading-the-database) has the steps, and
[this table](docs/upgrade-by-version.md) says what else your version needs.

Update Genesis, Permesi and the web app together. No new option has to be set.

What changed

- **Sign-in for programs and services.** An application can have machines: programs that get a token for themselves, with
  their own ID and secret and without a person. An operator chooses the permissions of each one in the console, and can
  stop it, or change its secret without an interruption. Permesi uses the client credentials grant of OAuth 2.0, so any
  program that supports it can use it. The [guide](docs/machine-identities.md) shows it with vmagent and Envoy Gateway,
  and how a server gets the secret from OpenBao.
- **If you let machines into an API that also serves people**, check `principal_kind` in the token, as the guide shows.
- New settings, each with a default. Give all replicas the same: `PERMESI_MAX_MACHINES_PER_APPLICATION` (5000),
  `PERMESI_OAUTH_MACHINE_TOKEN_TTL_SECONDS` (300), `PERMESI_OAUTH_MACHINE_TOKEN_RATE_ATTEMPTS` (60),
  `PERMESI_OAUTH_MACHINE_TOKEN_RATE_IP_ATTEMPTS` (1200) and `PERMESI_OIDC_SIGNING_KEY_DELAY_SECONDS` (900).
- A new signing key is published 15 minutes before it signs, because gateways keep the published keys for a while. If you
  change that time and run `openbao/prune_transit_versions.sh`, set `OPENBAO_TRANSIT_SIGNING_DELAY_SECONDS` there as well.
- **A client proves itself in exactly one way.** A public client whose library also sends a `client_assertion`, and a
  client that sends its secret with Basic together with an assertion, worked until now and are refused. A secret in the
  form is answered with `invalid_client`.
- **If a script changes the permissions of a client** (`PUT .../clients/{id}/scopes`), it now has to send the ones it read
  in `expected_scopes`. Otherwise the answer is 409 `scopes_changed`, so that two operators can't undo each other's change.
- If somebody opens a wrong sign-in address, the browser shows a page that says what to compare. The page "Authorization
  unavailable" now arrives as a page too. The application gets the name of the refused parameter in `error_description`.
- `/authorize` ignores the parameter `claims`, as OpenID Connect asks, instead of refusing the request.
- A sign-in to an application could fail with 503 when the same person signed in with a password at that moment. A NUL
  character in `redirect_uri` is answered with 400 instead of 503.
- Genesis refuses an empty `--tls-pem-bundle` at the start and names the setting.
- `db/sql/00_init.sql` is for new installations. It now checks the databases of Permesi and Genesis first. If one is of an
  older or newer release, it stops before it changes anything, and names the upgrade. Until now it upgraded an older one
  without checking whether the services were still connected. If a script of yours runs it at every start, run
  `upgrade_permesi.sql` and `upgrade_genesis.sql` before it when you update.
- The upgrade scripts say whether a database is too old, newer than the script, or unknown. They also stop before they
  change anything when a table is missing that your version had, or when a column of Genesis is missing or different, and
  so does `00_init.sql` for a table. Until now they created a lost table again, empty, and reported success. Tables and
  columns that you added are no problem, but [keep them apart](SETUP.md#upgrading-the-database).
- The guide says how to [log in as the owner](SETUP.md#log-in-as-the-owner) for the upgrade when OpenBao replaced the
  passwords, also without Kubernetes.
- [One order of steps](docs/backup-recovery.md#restoring) now covers every restore, also going back after an upgrade. It
  keeps visitors out until the sign-ins of the backup are ended and what was deleted or blocked since is done again.
  `after_restore.sql` now also ends links for a new password or to confirm an address; people ask for a new mail.
- If somebody wrote a sign-in provider into the database by hand, with an ID that starts with `oidc_`, the upgrade from
  0.7.5 or older stops and names it. [How to keep the row](docs/upgrade-by-version.md#a-sign-in-provider-written-by-hand).
- **The example files for the OpenBao Agent start with OpenBao 2.7.4.** If you copied `contrib/openbao-agent/*.hcl`, write
  `reload = true` without quotes, and remove the line `cache {}`: with it, the Agent can hand out a database login that was
  already revoked. The Helm charts are not affected. [#36](https://github.com/permesi/permesi/issues/36)
- The guide explains the [daily cleanup](SETUP.md#daily-cleanup) before `pg_cron`: nothing requires `pg_cron`, and a table
  says what to use on your own server, on CloudNativePG and on a managed PostgreSQL.
  [#123](https://github.com/permesi/permesi/issues/123)
- A new guide for [PostgreSQL with Patroni](docs/patroni.md): the settings of the cluster, HAProxy, the daily cleanup, and
  what happens when another server takes over. Use HAProxy 3.2 or later and synchronous replication.
- A [note on OpenBao Proxy](openbao/proxy-transition.md) says when to change from the Agent, and how to try it.
- The [results of the OpenID Connect conformance suite](docs/oidc-conformance.md) show what Permesi passes and what not.

## [0.7.7] - 2027-01-01

**Apply the SQL before starting the new Permesi.** Stop every replica and run `db/sql/upgrade_permesi.sql` as
`openbao_permesi` on the database of 0.7.6. Permesi needs revision 10 to start. Genesis needs no SQL.
See [Upgrading the database](SETUP.md#upgrading-the-database).

Update Genesis, Permesi and the web app together. No new option has to be set.

What changed

- **Sign in to Grafana with Permesi.** The new [guide](docs/grafana.md) has the settings, and says what was tried.
- Applications with a client secret may leave out the `nonce`, because some programs send none. Applications without a
  secret still need one, and PKCE with S256 stays required for all. An application that relies on this stops working if you
  go back to 0.7.6.
- Two entries can no longer use the same sign-in server. Entries that already share an address keep working, and you can
  change them or turn them off.
- When a rule changes for tens of thousands of people, their sessions are now removed, and the applications told, in
  portions of 1,000 accounts. Before, this could run out of time and wait for the daily cleanup. Their access itself ends
  at once, as before.
- Names of sign-in servers can no longer use phonetic letters, or Cherokee mixed with Latin ones, to look like another
  provider.
- `openbao/prune_transit_versions.sh` no longer lowers the minimum version of a key. The one of earlier releases can make
  versions valid again that you withdrew. If you run it on a schedule, replace it. If you ever withdrew versions of a key
  and ran it on that key afterwards, `min_decryption_version` must not be lower than the number you set. If it is, follow
  [the steps after a leak](docs/ending-access.md#if-the-signing-key-leaks) again: set both minimums, then sign everybody out. For the key of Genesis
  the script now needs `OPENBAO_TRANSIT_VERSION_IN_USE`, so that it never deletes the version that signs.
- The same script refuses a wrong number in `OPENBAO_TRANSIT_KEEP_VERSIONS` instead of going on with 2. It also refuses an
  RSA key until `OPENBAO_TRANSIT_SIGNING_ONLY=true` confirms that it only signs, because an RSA key may encrypt stored data.
  Set it for `oidc-signing`.
- A new client secret is no longer shown again when you leave the console with its window open and use the Back button of
  the browser.
- A question in the console, such as "Lower a request limit?", no longer opens again after it was answered. It could block
  the page until it was loaded again. [#122](https://github.com/permesi/permesi/issues/122)
- The answers of `/authorize` also send `X-Frame-Options: DENY`, for older browsers.
- A [comparison with RFC 9700](docs/rfc9700.md), the current security advice for OAuth 2.0, shows requirement by
  requirement what Permesi does and what is open. The [first application guide](docs/connect-your-first-app.md) says how to
  build the application safely.

## [0.7.6] - 2026-12-31

**Apply the SQL before starting the new Permesi.** Stop every replica and run `db/sql/upgrade_permesi.sql` as
`openbao_permesi` on the database of 0.7.5. Permesi needs revision 9 to start. Genesis needs no SQL.
See [Upgrading the database](SETUP.md#upgrading-the-database).

Update Genesis, Permesi and the web app together. No new option has to be set.

- Use the SQL files of this release from now on, also `check.sql`. It now checks each database as its owner.
- If you ever ran `separate_owner.sql`, run the one of this release once more. It checks that nobody else holds the role
  that owns the tables.
- If the daily jobs of `pg_cron` end with `connection failed`, set `cron.host` as described in
  [SETUP.md](SETUP.md#pg_cron-setup-one-time).

What changed

- **Sign-in with any OpenID Connect server.** Operators can [add up to 16 servers of their
  own](docs/sign-in-providers.md#add-a-server-of-your-own), such as Keycloak, in the console. Permesi shows every address it
  would use before anything is stored. A server confirms only addresses in the domains entered for it, and removing a domain
  ends at once the access that came through it. Tested with Keycloak; a Microsoft Entra tenant is not tested yet.
  [#95](https://github.com/permesi/permesi/issues/95)
- The sign-in, sign-up and security pages show six providers at first and the others behind **Show all**.
- **Users** shows the sign-in providers linked to each person and their last login. Operators can search by email address
  or name and sort the list. [#106](https://github.com/permesi/permesi/issues/106)
- `scripts/instance` sets up [another instance](docs/second-instance.md) next to the first one from a single file. It
  continues after a stop and changes nothing of the first pair. [#89](https://github.com/permesi/permesi/issues/89)
- The daily cleanup also works [without `pg_cron`](SETUP.md#daily-cleanup-without-pg_cron): a role that can do nothing else runs it from any scheduler,
  and the Helm charts bring an optional CronJob. Schedulers of your own keep working.
- A request that finds every place taken waits up to 200 milliseconds for a free one before it is refused.
  `PERMESI_REQUEST_WAIT_MILLISECONDS` and `GENESIS_REQUEST_WAIT_MILLISECONDS` change that; 0 turns it off.
- `PERMESI_PROVIDER_PRIVATE_HOSTS` names single private hosts for sign-in servers whose address you enter, and
  `PERMESI_PROVIDER_CA_FILE` adds a certificate authority for them.
- The provider and the last login on a person's page have clear names and icons of their own.
  [#105](https://github.com/permesi/permesi/issues/105)
- The log names the deadline when the mail worker gets no database connection in time.
  [#107](https://github.com/permesi/permesi/issues/107)
- Email fields no longer show an example address.

## [0.7.5] - 2026-12-31

**Apply the SQL before starting the new Permesi.** Stop every replica and run `db/sql/upgrade_permesi.sql` as
`openbao_permesi` on the database of 0.7.4. Permesi needs revision 8 to start. Genesis needs no SQL.
See [Upgrading the database](SETUP.md#upgrading-the-database).

Update Genesis, Permesi and the web app together. Set no new option unless you want the puzzle below.

What changed

- **Admin Dashboard** shows the way to a sign-in step by step, traffic, response times and recent events. Every
  enabled operator can read it without elevation. A test on that page asks Genesis for a real token, only when you
  press it. The numbers are those of the replica that answers.
  [#90](https://github.com/permesi/permesi/issues/90)
- Elevated operators can change the public and protocol request limits (64 to 1024 per second) without a restart.
  Every change is kept in the audit history. A small reserve keeps operators able to sign in while a lowered limit
  is reached.
- **Connections**: an application shows who is connected to it, and a person's page shows the applications they are
  connected to. [#98](https://github.com/permesi/permesi/issues/98)
- An application can send people straight to a [sign-in provider](docs/sign-in-providers.md) with the parameter
  `provider`. Somebody who is signed in already chooses how to go on. Use it only after Permesi and the web app
  run 0.7.5. [#97](https://github.com/permesi/permesi/issues/97)
- The [human check](docs/human-check.md) can be a puzzle that the browser solves by itself, without Cloudflare. Set
  `PERMESI_PROOF_OF_WORK_DIFFICULTY`, 20 to begin with. It makes mass requests slower and does not show that a
  person is there. Nothing changes for installations with Turnstile or without a check.
  [#88](https://github.com/permesi/permesi/issues/88)
- The [load guide](docs/load.md) shows what one replica does and how to measure your own.
  [#52](https://github.com/permesi/permesi/issues/52)
- The registration switch and the sign-up page say so when an answer is late or missing.
- The log says when the email outbox ran into its deadline. [#104](https://github.com/permesi/permesi/issues/104)

## [0.7.4] - 2026-12-30

**Apply the SQL before starting the new Permesi.** Stop every replica and run `db/sql/upgrade_permesi.sql` as
`openbao_permesi` on the database of 0.7.3. Permesi needs revision 7 to start. Genesis needs no SQL.
See [Upgrading the database](SETUP.md#upgrading-the-database).

**Coming from before 0.7.3?** Upgrade through the releases in between. Update Genesis first, then the web app,
then Permesi, and reload pages that were already open. Every admission token must now name its purpose.
An older Genesis or a page that still runs the old web app cannot start a sign-in. [#85](https://github.com/permesi/permesi/issues/85)

What changed

- The web app asks Genesis for one admission token per sign-in. It uses the same token for the start and finish
  while it is less than a minute old. Permesi still checks it at both steps. Signup, password reset and password
  changes do the same.
- The hourly cleanup of expired receipts for used admission tokens works again. In 0.7.3 it tried to lock rows
  without the right to update them, so only the optional daily job removed them.
- **Admin Dashboard** checks Genesis, Permesi, the database and OpenBao every 30 seconds. It warns when Permesi
  does not accept the key Genesis signs with, and marks old readings as stale. [#90](https://github.com/permesi/permesi/issues/90)
- Anyone holding an enabled operator's full session cookie can read that status until the session ends. This grants
  no right to change anything. Dashboard settings still require [elevation](docs/operator-designation.md#admin-elevation).
- [Registration with email](docs/registration-security.md#registration-with-email) is on by default. Operators can
  turn it off while a sign-in provider lets new people in. Pending signups then cannot finish and get no further
  confirmation mail. Turning off the last provider does not reopen registration. Existing accounts can still sign
  in and reset their passwords. The sign-up page then offers only providers that let new people in.
  [#101](https://github.com/permesi/permesi/issues/101)
- GitHub, Discord, GitLab, Microsoft and another Permesi can now let in new people with a confirmed address.
  Nothing opens by itself. The default stays **Nobody**. Only Google supports lists of addresses and companies.
  [#103](https://github.com/permesi/permesi/issues/103)
- An idle Genesis asks OpenBao for a signature once a minute instead of every five seconds, and a busy one not at
  all, because real tokens count as a check. That keeps the audit log of OpenBao small. Without traffic, `/ready`
  can take about 75 seconds to notice that OpenBao no longer signs.
  [#100](https://github.com/permesi/permesi/issues/100)

## [0.7.3] - 2026-12-30

**This version needs an SQL upgrade of the Permesi database.** Stop Permesi, apply `db/sql/upgrade_permesi.sql` as
`openbao_permesi`, and only then start the new version. It refuses to start before that. Genesis needs no SQL. See
[Upgrading the database](SETUP.md#upgrading-the-database).

**Before you upgrade:**

- Rename `PERMESI_EMAIL_METRICS_ADDR` to `PERMESI_METRICS_ADDR` if you use it. Permesi does not start with the old name.
- Apply the OpenTofu module, so that credentials last as long as described below.
- With an OpenBao Agent, set the `token_ttl` of its login to at least one hour.
- Allow one more database connection per replica, which it uses for a moment about once a day.
- Update Genesis, Permesi and the web app soon after each other, in any order. The next version will refuse the
  admission tokens of an older web app or Genesis.

What changed:

- Genesis and Permesi no longer restart every four hours. Tokens and database logins from OpenBao now last 2 hours, are
  renewed after about half of that, and are replaced after at most 24 hours while the service runs. The token
  of a direct AppRole login is only renewed. An outage of OpenBao of about an hour ends no service, but nobody can sign
  in meanwhile. OpenBao also gets fewer requests. See the [OpenBao guide](openbao/README.md), which also says
  how to revoke the credentials of one service at once.
- An admission token pays for one mail only. Before, it could be repeated until it expired.
- An admission token is good for one step only: one for signing in cannot send a mail, for example.
  Tokens that name no step, from an older web app, are still accepted in this version.
- Prometheus can read how both services are doing: requests, response times, sign-ins, provider failures, database
  connections, OpenBao, background tasks and mail. It is off by default and has a port of its own. A Grafana dashboard
  and tested alerts come with it. See [Metrics](docs/metrics.md).
- The Permesi database can be upgraded with a login that lasts 15 minutes instead of the password of the owner. This is
  optional and lets the Helm chart run the upgrade as a Job. See
  [Upgrading the database](SETUP.md#upgrading-the-database).
- An upgrade no longer prints warnings about tables that belong to somebody else, such as those of `pg_stat_statements`.
- `/health` of Genesis reports its version, in the same fields as Permesi.
- The log says why a sign-in with a provider was refused, and why no mail can be queued.
- The page of a provider names the signup mode where "Anyone" lets in fewer people than it says, and the limits of
  "Ask the company again after".

## [0.7.2] - 2026-12-29

**This version needs an SQL upgrade of both databases.** Stop Permesi and Genesis, apply
`db/sql/upgrade_permesi.sql` as `openbao_permesi` and `db/sql/upgrade_genesis.sql` as `openbao_genesis`, and only
then start the new version. Neither starts before that. The OpenTofu module did not change. See
[Upgrading the database](SETUP.md#upgrading-the-database).

- **Google can let people in without registering.** Choose on the page of the provider who may do that: nobody, which
  is the default, only addresses and companies you list, or anyone. An application can let in addresses and companies
  of its own, so "only alice@gmail.com may use this application" is one entry. See
  [Let people in without registering](docs/sign-in-providers.md#let-people-in-without-registering).
- "Anyone" is no way around the signup of the server: with signup closed or restricted a new account is refused as in
  the form, it counts against the same limits, and the human check is asked where it is on. People with an account are
  never asked.
- An account can exist without a password. Its owner confirms changes with a passkey and can set a password later.
- People whom a company lets in sign in only with that company's account and are asked again after a set time, 24 hours
  by default. Removing an entry ends what it gave at once.
- An operator can sign one person out everywhere.
- The Genesis database records its schema revision. One command upgrades it and checks the result, and Genesis refuses
  to start on an older schema.
- `/health` of Permesi reports its version, and the web app says when the server is older than itself.
- A release no longer publishes the production web app by itself. `just publish-console` does, after the server was
  upgraded, and refuses when the server is older.

## [0.7.1] - 2026-12-29

**This version needs an SQL upgrade.** Stop Permesi, apply `db/sql/upgrade_permesi.sql` as `openbao_permesi`, and
only then start the new version. It refuses to start before that. Genesis needs nothing. See
[Database configuration](SETUP.md#3-database-configuration-postgres-19).

- `/introspect` works. In 0.7.0 it answered every request with 503. Signing in, `/token` and UserInfo were not
  affected.
- An operator can use a passkey for the admin pages instead of an OpenBao token: enter the token once more, tick
  "Use my passkey from now on" and confirm. The passkey list shows which one opens them and can end it. See
  [Operator designation](docs/operator-designation.md#opening-the-admin-pages-with-a-passkey).
- You get a mail when a passkey starts or stops opening the admin pages, and when a sign-in provider is connected to
  your account or disconnected. This takes one more connection to the mail relay per replica, three in all.
- Signing in with a provider that is not connected to your account yet says so, and how to connect it.
- Recovery codes belong to the account, not to the authenticator app: somebody who only has a security key can make
  them, sees how many are left, and keeps them after removing the app.
- When the server cannot be reached, the web app says so, instead of showing "Page not found" or signing you out. A
  failed sign-out is no longer shown as done.
- The sign-in and sign-up pages keep what you typed when the server answers late that nobody is signed in.
- Adding a passkey, security key or authenticator app, and changing somebody's role, asks for your password when your
  sign-in is older than ten minutes. Before, it ended with an error that did not say what to do.
- A wrong password on the Security page is explained, and the next form starts without the old error.
- A browser offers no second passkey for the same account on a device that already has one.
- Sign-out messages to one application no longer wait for another one that does not answer.
- The OAuth endpoints answer more exactly: 503 instead of a refusal when the database is not available,
  `request_not_supported` and `request_uri_not_supported` for those two parameters, and 403 `insufficient_scope` at
  UserInfo for a token without `openid`.
- The admin overview shows "Unknown" when OpenBao does not say whether it is sealed, instead of "No", and a standby
  node counts as healthy.
- The preview of your public profile shows the same JSON and vCard links as the page.
- Somebody whose username is older than a rule about usernames can save their profile again.
- A certificate that does not belong to its key stops the start. After a rotation with such a pair the service keeps
  the old certificate.
- `PERMESI_AUTH_TRUSTED_PROXIES` refuses a range of every address, such as `0.0.0.0/0`, as Genesis already did: it
  would let every caller choose their own address.
- A service that listens on a Unix socket no longer deletes another file at that path, or the socket of a service that
  still runs.
- Genesis uses a custom AppRole login address as it is written.
- When an image bucket turns out to keep old versions, new uploads stop.
- The Debian and RPM packages create the system user of their service, and the service can read its
  configuration directory. Before, `useradd` was needed by hand.
- They run on older systems too, such as Debian 12 and Red Hat Enterprise Linux 9. The RPM of 0.7.0 refused the
  latter.
- Updating the Debian package no longer stops and disables the service. The package of 0.7.0 still does it once,
  when you update from it: run `systemctl enable --now permesi.service genesis.service` afterwards.
- Both packages have a short description with a contact address, and contain examples for the OpenBao Agent that the services need.
- A release checks its libraries and images for known vulnerabilities before it signs them.

## [0.7.0] - 2026-12-28

0.7.0 is a new starting point. One instance is one space with applications; organizations, projects and
environments are gone.

### Before you install

There is **no upgrade from 0.6**. Accounts, organizations and OAuth clients are not taken over: everybody signs
up again, and every application gets a new client ID.

1. Stop Permesi and Genesis and take a backup. It is the only way back to 0.6. Then end the old database logins
   with `bao lease revoke -prefix database/creds/permesi` and the same for `database/creds/genesis`.
2. As the database administrator run `REVOKE pg_signal_backend FROM openbao_permesi, openbao_genesis;`. Version 0.6
   gave them this right, and the SQL of 0.7.0 stops while they have it. Then replace the `permesi` database by an
   empty one that belongs to `openbao_permesi`. Apply the SQL to it **before the new version starts**, as in
   [Database configuration](https://github.com/permesi/permesi/blob/0.7.0/SETUP.md#3-database-configuration-postgres-19).
   Genesis keeps its database, so the client ID of the web app stays valid.
3. Apply the OpenTofu module of this release. It adds the key that protects the secrets of sign-in providers.
4. Set the names of the instance, which no longer have defaults: `PERMESI_ADMISSION_ISS` and
   `GENESIS_ADMISSION_ISS` (the same value), `PERMESI_OIDC_ISSUER`, `PERMESI_OPAQUE_SERVER_ID` and
   `PERMESI_FRONTEND_BASE_URL`. The web app reads its four settings only from `config.js`.
5. Remove `PERMESI_OAUTH_AUDIENCE`: the server refuses to start with it. Every application has its own audience,
   `<issuer>/apps/<id>`. Remove the `PERMESI_TENANT_*` settings too.
6. Start the new Permesi, Genesis and web app together, sign up and name the first operator.

### New

- **Applications:** platform operators create them and choose for each whether everybody or only assigned people
  can sign in. See [applications](https://github.com/permesi/permesi/blob/0.7.0/docs/applications.md) and
  [connect your first app](https://github.com/permesi/permesi/blob/0.7.0/docs/connect-your-first-app.md).
- **Sign-in providers:** Google, Microsoft, GitHub, GitLab, Discord or another Permesi. People connect one to
  the account they already have; a provider never creates an account. Off until an operator sets it up. See
  [sign-in providers](https://github.com/permesi/permesi/blob/0.7.0/docs/sign-in-providers.md).
- **First operator by link:** `permesi operator-link` prints a one-time link. The person opens it with their
  account and a passkey and needs no OpenBao token. See
  [operators](https://github.com/permesi/permesi/blob/0.7.0/docs/operator-designation.md).
- **Ending access:** token introspection, back-channel logout, signing out everywhere, and signing everybody out
  in an emergency. See [ending access](https://github.com/permesi/permesi/blob/0.7.0/docs/ending-access.md).
- **Accounts:** a new start page, a simpler public profile, and everybody can delete their own account.

### Changed

- Every image, archive, package and the web app carry the licenses of third-party code in
  `THIRD_PARTY_LICENSES.txt`.
- The web image installs the current Alpine fixes when it is built, and finished images are scanned for known
  vulnerabilities.
