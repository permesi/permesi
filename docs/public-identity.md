# Public Identity & Universal Avatars

Permesi is an identity provider first. Every user can register and authenticate without publishing anything publicly, or optionally publish a portable public identity card and universal avatar that any website can consume without registering an OAuth client or managing API keys.

## Four Distinct Identity Layers

Permesi keeps four capabilities strictly separated so publishing an avatar or profile never weakens OAuth consent:

| Layer | Authentication | Purpose | Data Exposed |
| --- | --- | --- | --- |
| **Public identity & avatars** | None (public HTTP GET) | Portable digital identity card (`/{public_id}`, or a claimed username) and Gravatar-alternative avatar delivery (`/a/{public_id}`). | Only attributes the user explicitly enabled for public visibility. Never email, internal user IDs, auth methods, or org memberships. |
| **Sign in with Permesi (OIDC)** | OAuth 2.0 Authorization Code + PKCE (`GET /userinfo`, ID token) | Authenticated sign-in for third-party applications. | Only `sub` plus claims authorized by the user's granted scopes (`profile`, `email`). |
| **Identity brokering** | External upstream provider linked to a Permesi account | Complementary sign-in convenience (e.g., Google, Apple, GitHub). | Managed under account security; never automatically published to the public profile. |
| **Applications** | Platform operator in the console (`/console/applications`) | Managing applications, who can sign in, OAuth clients, and API scopes. | Operators only; invisible to ordinary accounts. |

## Privacy Model & Defaults

Privacy is always the default:

1. **Private account information** (email address, sessions, MFA methods, linked identities, internal `users.id`) is never exposed on public endpoints.
2. **Information shared with authorized applications** is controlled strictly by OAuth consent grants (`GET /userinfo`). Publishing an attribute publicly never grants an OAuth client additional scopes: `profile`, `picture`, and `website` appear in `/userinfo` only when **both** the issued access token carries the `profile` scope **and** the user explicitly published that attribute.
3. **Explicitly published public information** is opt-in through two independent switches:
   - `profile_public` (default `false`): publishes the profile page, `profile.json`, and `vcard` at `/{public_id}`, and at `/{username}` while a username is claimed. A username is not required. Once enabled, each attribute is governed by its own visibility toggle (turning the page on in the console asks once which filled fields others may see, with only `display_name` and `avatar` ticked at first; `headline`, `bio`, `location`, `website`, and `links` default to private).
   - `avatar_public` (default `false`): publishes the user's uploaded avatar at `/a/{public_id}` independently of whether a public profile page is enabled. The console changes it together with the photo on the page: publishing the photo there also turns its address on, and turning the page off turns it off again. Afterwards the owner can let other websites and apps show the photo without a page.

When `profile_public` is disabled or an account is suspended or absent, public profile API endpoints return an identical `404 Not Found` so private accounts cannot be enumerated. When `avatar_public` is disabled or no avatar is uploaded, avatar endpoints never serve uploaded bytes: they return `404` for `?d=404` or a deterministic SVG generated solely from the requested path identifier.

## Universal Avatar Service

The examples on this page use `https://avatars.permesicontent.com` for avatars, the [dedicated avatar origin](#dedicated-avatar-origin) that no other host duplicates, and `https://permesi.com` for `profile.json` and vCard URLs. The latter needs the web image or an edge proxy to forward those paths to the API (see [profile files on the web domain](#profile-files-on-the-web-domain)). Otherwise a static web host answers them with the application shell, so use the API host (`https://auth.permesi.com`) instead. A deployment without a dedicated avatar origin serves avatars next to `profile.json`.

Any application can embed a public Permesi avatar with a standard `<img>` tag:

```html
<img
  src="https://avatars.permesicontent.com/a/11111111-2222-4333-8444-555555555555?s=128&d=initials"
  alt="Alice Example"
  width="128"
  height="128"
/>
```

### Endpoints

- `GET /a/{public_id}` and `GET /a/{public_id}/avatar` — Public avatar by immutable opaque `public_id` (development: `https://avatars.permesicontent.dev/a/{public_id}`). There is no address by username, because a username can change hands and an embedded picture would silently become someone else's. `public_id` is generated separately from internal `users.id` and OIDC `sub` (`CHECK (public_id <> user_id)`).

### Supported Sizes & Quantization

To prevent cache fragmentation and on-demand CPU exhaustion, Permesi pre-renders exactly four square WebP variants on upload and serves only those:

| Requested `?s=` | Served Size |
| --- | --- |
| `<= 64` | `64 × 64` |
| `65..=128` (or omitted) | `128 × 128` |
| `129..=256` | `256 × 256` |
| `>= 257` | `512 × 512` |

Uploaded avatars are validated against strict byte (`--avatar-max-upload-bytes`, default 2 MiB, max 5 MiB) and pixel-dimension (`<= 2048 × 2048`, `<= 20 MiB` decoded RGBA) limits inside a bounded concurrency semaphore to limit what decompression bombs and floods of uploads can use (at most 4 images at a time per process; the encoder itself only ever sees 512 × 512 pixels), center-cropped to a square, resized with Lanczos3, and encoded as lossy WebP (quality 80, transparency kept, up to 1.5 MiB per variant) without EXIF or any other metadata. The browser uploads a cropped PNG and the server makes the WebP files, because not every browser can. There is one format for everyone and no `Accept` negotiation. Public profile and avatar delivery also runs under its own isolated rate/concurrency budget so embedded avatar traffic can never starve interactive login or signup.

### Avatars stored as PNG by earlier versions

Versions before 0.6.12 stored PNG files. `user_avatars.content_type` says which format an avatar has, and Permesi uses it for the object keys and the `Content-Type`. Old avatars keep working under the same URL, are not converted, and their `.png` files are deleted when the owner replaces or removes them.

To upgrade:

1. Apply `db/sql/02_permesi.sql` **before** starting the new version. It allows both formats and leaves stored avatars as they are; the running version keeps working. The new version refuses to start without it.
2. Replace all replicas. Until the last old one is gone, it cannot show avatars uploaded through a new one, and replacing such an avatar through it leaves the four `.webp` files behind in the bucket. If an operator removes such an avatar through it, the files are deleted at once instead of being kept for the retention period. To avoid all of this, turn user images off in the console before the first new replica starts, check that they show as off, and turn them on again when the last old one has stopped.

Going back to an earlier version has the same effects once WebP avatars exist. Turning user images off then hides pictures and stops uploads, but an operator can still remove one, and its files are deleted at once. Don't remove avatars as an operator until the new version runs again.

### Fallback Behavior (`?d=`)

When an avatar is private, deleted, or nonexistent, `?d=` controls the response without revealing account existence:

- `initials` (default): deterministic monochrome/neutral SVG monogram derived solely from the requested handle/ID.
- `identicon`: deterministic symmetric 5×5 geometric SVG derived from SHA-256 of the requested identifier.
- `404`: HTTP `404 Not Found` so callers can render their own fallback UI.

### Caching, ETags & Revocation Limits

- Avatar responses include `Cache-Control: public, max-age=300, stale-while-revalidate=60`, a strong content-hashed `ETag`, `X-Content-Type-Options: nosniff`, `Access-Control-Allow-Origin: *`, and `Cross-Origin-Resource-Policy: cross-origin`.
- Conditional requests with `If-None-Match` return `304 Not Modified`.
- Permesi deliberately **never** sends `Cache-Control: immutable` on public avatars or profiles so disabling `avatar_public` or deleting an avatar takes effect promptly after revalidation (at most 6 minutes at compliant shared caches).
- **Third-party copy caveat:** Once an avatar or profile field is published to the public internet, external CDNs, proxies, search engines, or third-party applications may retain previously downloaded copies outside Permesi's control.

### Turning All User Images Off

An elevated platform operator can stop every user image at once with the **User images** card on the admin overview, or with `PUT /v1/auth/admin/user-images` and `{"enabled": false}`. `GET` on the same path reads the state. Use it when abusive images appear and the accounts behind them are not yet known.

While the switch is off, every replica applies this from the next request that reaches Permesi:

- The public avatar routes answer as if no image existed: the default picture, or `404` with `d=404`, both marked `no-store`. A conditional request for a cached image is not answered with `304`.
- The owner preview and uploads answer `503` with the code `user_images_disabled`. An upload already in progress cannot commit once the change has succeeded.
- `GET /v1/me/public-profile` reports `user_images: "off"`, and the settings page hides the upload control. Removing an avatar still works.

Nothing is deleted, so the same images return when the switch is turned on. Images that browsers and shared caches stored before the change stay visible until they expire, at most 6 minutes at compliant caches; purge a shared cache to remove its copies sooner. If Permesi cannot read the switch, it refuses the request instead of serving the image.

Every change is one row in the append-only table `user_image_switch_events` with the operator and the time, and the newest row is the current state. No row means on. The table is part of `db/sql/02_permesi.sql`; reapply that file before upgrading an existing database, because Permesi checks at startup that it can read the switch. Upgrade every replica before relying on it: an older one ignores it.

### Removing One Account's Image

When one image is the problem, an elevated platform operator opens the account under **Global Users** and uses the **Picture** card, or `POST /v1/auth/admin/users/{id}/avatar`. `GET` on the same path reads the state, including `avatar_version` and, while the image is public, its address.

```json
{ "action": "remove", "avatar_version": "<version from GET>", "reason": "sexual", "block_image": false }
```

1. **Remove** takes the image down and blocks uploads by that account. Every address, a revalidation of a cached copy included, answers from the next request as if there were no image. A request that is still reading the file checks again before it answers; only a response already being sent can finish. The request names the version the operator looked at. The link to view it carries the same version in `v`: it answers with exactly that image, uncached, or with `404` once it was replaced or removed. If the image changed meanwhile, the request answers `409` and changes nothing. With no image, `avatar_version` is null and the action only blocks uploads; if they are blocked already, it answers `409` and keeps the first reason.
2. `{"action": "allow_uploads", "block_id": <id>}` lets the account upload again; the ID is `upload_block_id` from `GET`. If a later decision replaced that block, the request answers `409`, so an old page can never undo a newer removal. The removed image does not return. The removal also turned the owner's public setting off, so a new one is private until the owner's profile is saved with it on. A client that saves the profile without `expected_version` skips that protection: such a save, even one prepared before the removal, can make the next image public.
3. With `"block_image": true`, the exact image is also removed from every other account and refused from everyone. Those accounts, which can include the operator's own, keep the right to upload something else. `GET` lists the blocks in force from this account in `blocked_images`, and `{"action": "unblock_image", "block_id": <id>}` lifts one; copies already removed do not return. A block that a later decision replaced answers `409`, so an old one can never undo a newer one.

`reason` is one of `illegal`, `sexual`, `violent_or_hateful`, `impersonation`, `copyright` or `other`. It is never shown to the owner. Their settings page says when a photo was removed, until they have another one, and whether uploads are blocked. An upload answers `403` with `avatar_uploads_blocked`, or `avatar_image_blocked` for a blocked image. Sign-in, tokens, account status and the rest of the profile are not touched. Operators cannot act on their own account. Repeating a finished request answers `409`; read the state to confirm the first one.

What this does not do:

- It recognizes only identical images. The comparison is a fingerprint: the SHA-256 of the 512px variant encoded as PNG, computed on every upload although WebP is what gets stored. Earlier versions stored that PNG, so images they blocked stay blocked. A cropped, recompressed or edited copy counts as a different image.
- It does not follow a person to a new account.
- It cannot recall copies outside Permesi. Compliant caches drop theirs within 6 minutes; purge a shared cache to remove them sooner.

**Files are kept for 30 days.** Nothing serves a removed image, but its four files stay in the bucket for `--removed-avatar-retention-days` (`PERMESI_REMOVED_AVATAR_RETENTION_DAYS`, 0 to 365) so a mistake or complaint can be reviewed. Afterwards the cleanup worker deletes them; with 0 it does so at its next run. The worker runs only while image storage is configured, so if you turn storage off, the files stay in the bucket until it is configured again or you delete them there. Before switching to another bucket, wait until `avatar_storage_deletions` is empty or delete the removed files in the old bucket yourself: the queue does not remember the bucket, so afterwards the worker looks only in the new one and the old files stay. The setting applies to removals made after it changes. Someone with access to the bucket finds the files under the `storage_key_prefix` of the event. Whether illegal content must be kept, reported or deleted sooner depends on the law where you operate: get legal advice before opening uploads to the public.

Every change is recorded in the append-only table `avatar_moderation_events` with the operator, account, time, reason and image hash; the newest row is the current state, and `remove_copy` rows record images taken from other accounts. A request that changes nothing adds no row. The rows, and blocks on exact images, outlive the account they describe. To lift a block after its account was deleted, find it with `SELECT id, target_id FROM avatar_moderation_events WHERE block_image ORDER BY id DESC` and send `unblock_image` to the same path with that `target_id`. Permesi checks at startup that it can read the table, so reapply `db/sql/02_permesi.sql` before upgrading an existing database, and upgrade every replica before relying on a removal: an older one still accepts uploads.

## Withdraw One Username

An elevated platform operator can take a username away from an account, for example when someone poses as a company, without touching the rest of the account. Open the account under **Global Users** and use the **Username** card, or `POST /v1/auth/admin/users/{id}/username`. `GET` on the same path reads the state, with the `username` and `profile_version` to send back:

```json
{ "username": "alice", "profile_version": 4, "reason": "impersonation", "hold_days": 90, "held_for": "nobody" }
```

1. The username is removed at once. The profile stays published at its public ID, and sign-in, sessions and grants are not touched. Shared caches can show the old page for up to 60 seconds.
2. For `hold_days` (0 to 365) nobody else can claim the name. With `"held_for": "previous_holder"` the same account may claim it again during that time; with `"nobody"` it may not.
3. After the hold, or at once with 0, anyone can claim the name under the ordinary rules, the previous holder included.

`reason` is one of `impersonation`, `trademark`, `offensive`, `policy` or `other`. It is never shown to the owner, whose settings page says which username was withdrawn and when until they have another one. The rename cooldown and the cap on quarantined usernames do not limit an operator. The account may claim a different username right away.

If the username or anything else in the profile changed since it was read, the answer is `409` and nothing changes. A repeated request therefore cannot take a name that was claimed again, or extend a hold. Operators cannot act on their own account. A hold cannot be changed through the API once it is set.

A name the account gave up earlier by renaming stays in its ordinary quarantine, during which that account can take it back. Withdraw it again if that happens.

Every withdrawal is one row in the append-only table `username_withdrawal_events` with the operator, account, username, reason and hold; the rows outlive the account. The hold itself is a row in `username_reservations`. Reapply `db/sql/02_permesi.sql` before upgrading an existing database: Permesi checks at startup that it can use the table.

## Public ID and Username

The public ID works like an IP address and a username like a hostname. Every public identity has one random `public_id` that never changes and is never reused. A username is an optional, memorable alias that leads to the profile of whoever holds it now.

- **Store the ID, not the username.** Websites and applications that save a link, a picture address or an account reference should save the one with the ID. After a username changes hands, everything saved by ID still belongs to the same account.
- **A username opens nothing.** Sign-in uses the account email, and grants and sessions belong to the internal account ID. A new holder of a username receives none of them.
- **Sign-in does not disclose the username.** `/userinfo` has no `preferred_username`, and its `profile` claim is the address by public ID. A published profile still shows the username to anyone, for display. Recognize people by `sub` only.
- **They cannot be confused.** A public ID in its hyphenated form has 36 characters and a username at most 32. Other spellings of an ID, such as one without hyphens, are not accepted.

## Public Profile Page & Machine-Readable API

When a user enables `profile_public`, Permesi serves:

- `/{public_id}` — The profile page, on the web origin.
- `/{username}` — The same page by its alias (`https://permesi.com/alice`), while the account holds that username. The web application renders it, so the web host answers every path with the application shell and the page itself reports a missing or private profile. The machine-readable URLs below extend the same path. The API host serves them next to protocol endpoints such as `/authorize`, so every top-level API path is a reserved username.
- `GET /{public_id}/profile.json` — Also at `/{username}/profile.json`. Versioned (`"version": "1"`) JSON document with CORS `*`, `Cache-Control: public, max-age=60, must-revalidate`, and weak `ETag` (`304 Not Modified` support). `username` is absent when none is claimed, and `profile_url` always uses the ID.
- `GET /{public_id}/vcard` — Also at `/{username}/vcard`. RFC 6350 vCard (`text/vcard; charset=utf-8`) containing only the username and published display name, headline, bio, and website (never private email or phone). It has no photo: contact apps are not known to accept WebP there.

- `GET /{public_id}.keys` and `GET /{public_id}.gpg` — Also at `/{username}.keys` and `/{username}.gpg`. The published SSH and PGP public keys, see [Public keys](#public-keys).

### Example: Fetching `profile.json`

```bash
curl -sS -H "Accept: application/json" https://permesi.com/alice/profile.json
```

```json
{
  "version": "1",
  "public_id": "11111111-2222-4333-8444-555555555555",
  "username": "alice",
  "profile_url": "https://permesi.com/11111111-2222-4333-8444-555555555555",
  "display_name": "Alice Example",
  "avatar_url": "https://avatars.permesicontent.com/a/11111111-2222-4333-8444-555555555555?s=256",
  "headline": "Software engineer",
  "bio": null,
  "location": null,
  "website": "https://alice.example",
  "links": [
    { "label": "GitHub", "url": "https://github.com/your-username" }
  ],
  "updated_at": "2026-10-05T07:04:00Z"
}
```

```js
const response = await fetch('https://permesi.com/alice/profile.json');
if (response.ok) {
  const profile = await response.json();
  console.log(profile.display_name, profile.avatar_url);
}
```

## Public Keys

People can add SSH and PGP public keys under **Account → Public profile** and publish them, one switch per kind. Both switches are off by default, and nothing is served unless the profile page is public too. A missing, private or suspended profile and one without published keys all answer the same `404`.

```bash
curl -fsS https://permesi.com/11111111-2222-4333-8444-555555555555.keys
curl -fsS https://permesi.com/11111111-2222-4333-8444-555555555555.gpg | gpg --import
```

**Use the address by public ID in scripts and on servers.** A username can be given up, withdrawn or taken over by another account after its hold. Whoever then holds it decides what `/{username}.keys` lists, so a server that keeps importing that address would let them in. An address by ID never leads to another account. Importing keys regularly also means trusting the Permesi account behind them: whoever controls that account can add a key.

What is published is written again from the decoded key, never the text that was pasted:

- **SSH:** Ed25519, ECDSA and RSA from 2048 bits, and the two hardware-key types (`sk-`). Each line has the type and the key, without the comment and without `authorized_keys` options, which could run commands. DSA keys and certificates are refused.
- **PGP:** One armored block per key, Ed25519, Ed448, ECDSA, or RSA from 2048 bits. Pictures, signatures by other people, and names or subkeys that the key did not sign itself are left out. The names that remain usually contain an e-mail address, and publishing the key publishes them. Revoked and expired keys are accepted, so that a revocation can be spread.
- **Private keys** are refused with a warning. The page does not even send them, and the server neither stores nor logs the text.

Permesi does not check that people own the keys they publish, and never uses these keys to sign anyone in. An account can have 20 SSH and 5 PGP keys of up to 32 KiB each.

Adding a key or turning a switch on needs a sign-in from the last few minutes, because servers may trust the list; otherwise the API answers `401 reauthentication_required` and the page asks for the password. Removing and hiding always work with a valid session, and caches forget the old answer within a minute. `public_key_audit_log` keeps every change with its IP address for one year.

The web host answers unknown paths with the application, so `https://permesi.com/alice.keys` works only when the web image or the proxy in front forwards these paths to the API, see [profile files on the web domain](#profile-files-on-the-web-domain). They always work on the API host.

## Username Safeguards & Changes

- **Format:** Normalized lowercase ASCII `5–32` characters (`[a-z0-9-]`), starting and ending with an alphanumeric character, with no consecutive hyphens (`--`). Non-ASCII and confusable Unicode characters are rejected. Names of 3 or 4 characters are held back: accounts cannot claim them, but lookups and the database accept them so they can be assigned later.
- **Uniqueness:** Case-insensitive unique across all active public profiles.
- **Reserved handles:** Platform, protocol, security, and brand routes (`admin`, `api`, `auth`, `account`, `console`, `oauth`, `oidc`, `permesi`, `root`, `support`, `security`, `www`, `well-known`, etc.) and likely future pages (`pricing`, `features`, `enterprise`, etc.) are blocked. Profiles share the root namespace with application pages, so add every new top-level page to `RESERVED_USERNAMES` in `services/permesi/src/public_identity/username.rs`; a test checks the list against the web router and static files. Also check that no account already holds the name before publishing the page.
- **Rename & deletion quarantine:** When a user changes their username, the old handle is recorded in `username_reservations` for `--username-quarantine-days` (default 90 days) so another account cannot immediately hijack links or impersonate the previous owner; database-level account deletion applies a 90-day quarantine trigger automatically. Renaming an existing handle also enforces a 24-hour cooldown and a cap of 5 active quarantined handles per account to prevent handle squatting. Claims of the same name are handled one after the other, so two people claiming it at once cannot skip a quarantine.
- **Optimistic concurrency:** Settings saves (`PUT /v1/me/public-profile`) carry `expected_version` so saving an older tab cannot silently overwrite an unpublish made in another tab or session.

## Integrating "Sign in with Permesi" (Upstream OIDC)

Public avatars and profiles require no authentication. When your application also needs verified user sign-in, integrate Permesi as a standard OpenID Connect Authorization Code + PKCE (`S256`) provider:

1. Create an application and OAuth client in the Developer Console (`/console`).
2. Discover endpoints from `https://auth.permesi.com/.well-known/openid-configuration` (development: `https://auth.permesi.dev/.well-known/openid-configuration`).
3. Render the standard **Sign in with Permesi** button using the canonical open-door mark (see [Brand Guidelines](branding.md)).
4. Request `openid` plus `profile` and/or `email` as needed, exchange the authorization code at `POST /token`, and fetch claims from `GET /userinfo`.

See [OAuth/OIDC Foundation](oauth-foundation.md) and [Authorization-Code Token Exchange](oauth-token-exchange.md) for full protocol details.

## Why Email Hashes (Gravatar Compatibility) Are Not Default

Gravatar derives public avatar URLs from `md5(lowercase(email))` or `sha256(lowercase(email))`. Permesi intentionally does **not** expose email-hash lookups by default:

- **Email enumeration & correlation:** Publicly queryable email hashes let any third party test whether a known email address has a Permesi account and correlate users across unrelated sites.
- **Dictionary reversal:** Unsalted MD5/SHA-256 hashes of email addresses are trivially reversible against breach corpuses and corporate address lists.

If optional Gravatar-compatible lookup is evaluated in a future release, it must be strictly opt-in per user, separate from the primary account login email, rate-limited, and never expose whether a non-opted-in email exists.

## Operations, Domains & Storage Configuration

Permesi never hardcodes production domains into application logic. All public URLs derive from validated CLI/environment configuration (`services/permesi/src/cli/commands/mod.rs` and `dispatch/mod.rs`). When `--public-base-url` is omitted, Permesi defaults to the configured OIDC issuer origin (`--oidc-issuer`, which serves `/a/*`, `profile.json`, `vcard`, `.keys`, and `.gpg` directly on split static-frontend deployments), falling back to the frontend origin only when no OIDC issuer is set. When the web image ([profile files on the web domain](#profile-files-on-the-web-domain)), an edge router or a reverse proxy (such as the local dev HAProxy in `config/haproxy/haproxy.cfg`) forwards `/a/*`, `/[^/]+/(profile.json|vcard)` and `/[^/]+\.(keys|gpg)` from the root platform domain to `permesi`, set `--public-base-url` to that root origin. With a [dedicated avatar origin](#dedicated-avatar-origin), only `profile.json`, `vcard`, `.keys` and `.gpg` can be forwarded this way, because the avatar paths are served on the avatar host alone:

| Environment | Platform / Edge-Proxied Base (`--public-base-url`) | Avatars (`--avatar-base-url`) | OIDC Issuer / API | Genesis |
| --- | --- | --- | --- | --- |
| **Production** | `https://permesi.com` | `https://avatars.permesicontent.com` | `https://auth.permesi.com` | `https://genesis.permesi.com` |
| **Development** | `https://permesi.dev` | `https://avatars.permesicontent.dev` | `https://auth.permesi.dev` | `https://genesis.permesi.dev` |

Keep production and development databases, OpenBao keys, and avatar object storage completely isolated.

### Profile Files on the Web Domain

The web image can answer `/{profile}.keys`, `/{profile}.gpg`, `/{profile}/profile.json` and `/{profile}/vcard` itself by asking the API. The same image works for every domain, because the API address is read when the container starts:

| Variable of the web container | Meaning |
| --- | --- |
| `PERMESI_WEB_API_URL` | Address of the API as `https://host` or `https://host:port`. Without it nothing is forwarded and these paths return the application. |
| `PERMESI_WEB_API_CA_FILE` | PEM file with the CAs the API certificate must come from. Default: the public CAs in the image. Set it when the API uses a private CA. |
| `PERMESI_WEB_TRUSTED_PROXIES` | Comma-separated CIDRs of the proxies in front of the web container, which may name the visitor in `X-Real-IP`. Default: none. |

1. Choose an address where the web container reaches the API directly, normally an internal one. Through a public address behind a CDN, the API would see the web container as the visitor. The name must be complete, such as `permesi.default.svc.cluster.local`, because nginx ignores DNS search domains, and the API certificate must contain it.
2. Set `PERMESI_WEB_TRUSTED_PROXIES` to the proxy in front of the web container. That proxy must overwrite `X-Real-IP` with the visitor's address. From anybody else the header is ignored and the address of the connection counts.
3. Add the address of the web container to `PERMESI_AUTH_TRUSTED_PROXIES` of the API. Without steps 2 and 3 the files are served, but bans of a network do not apply to them, or a ban of one visitor could stop everybody.
4. Check it: `curl -i https://permesi.example.com/<public id>.keys` must return `text/plain`, and an unknown profile must return `404`.
5. Only then set `PERMESI_PUBLIC_BASE_URL` of the API to the web origin. Before that, the links that Permesi hands out would lead to the application.

The container does not start when a value is invalid or the rule cannot be written, because these addresses would then quietly return the application with status `200`. It writes the rule to `/tmp`, which must be writable; the rest of the file system can stay read-only. If the API cannot be reached or its certificate is not accepted, only these addresses fail, with a `5xx`.

The API receives the visitor's address, `Accept`, `If-None-Match` and `User-Agent`, and nothing else that the visitor sent: no cookies, no `Authorization`, no country or forwarding headers. Avatars are not forwarded, because uploaded images belong on [their own origin](#dedicated-avatar-origin).

Cloudflare Pages and other static hosts do not run this image. There, or if you prefer it, let the proxy in front send the four paths straight to the API, as `config/haproxy/haproxy.cfg` does.

### Dedicated Avatar Origin

Set `--avatar-base-url` / `PERMESI_AVATAR_BASE_URL` (for example `https://avatars.example.net`) to keep user-uploaded images off the hosts that serve login and the web application. No extra service is needed: the same `permesi` process answers both hosts and picks one of two route lists from the requested host before it matches a path.

| Requested host | Serves |
| --- | --- |
| Avatar origin | `GET` and `HEAD` on `/a/{public_id}` and `/a/{public_id}/avatar`; everything else is `404` |
| Any other host | Every other route, including the owner preview `GET /v1/me/avatar`; both public avatar routes are `404` |

Every generated avatar URL (`profile.json`, vCard, OIDC `picture`, the settings page) then uses this origin, while `profile.json` and vCard URLs stay on `--public-base-url`. Without the setting, one route list serves every host and avatar URLs use `--public-base-url`.

A separate registrable domain protects more than a subdomain: it cannot set cookies for the login domain, browsers treat it as another site, and an abuse report about an image names a domain nobody signs in on. Choose the domain before publishing avatar URLs, because changing it later breaks every embedded image, and never use it for sign-in, email or pages.

Configure the ingress first:

1. Point the domain at the ingress that serves `permesi`, with its own certificate. Its hostname must not serve anything else: startup fails if it matches the OIDC issuer, the frontend or the public base URL, on any port. Permesi does not know the Genesis hostname, so check that one yourself.
2. Forward only `GET` and `HEAD` on the three avatar paths, and refuse hostnames you do not serve. Restrict direct access to the backend to the ingress and health probes.
3. Pass the requested authority upstream unchanged, or set the exact public name and any nondefault port for that virtual host: `Host` for HTTP/1.1, `:authority` for HTTP/2. If the proxy rewrites it, avatar requests reach the main route list and return `404`.
4. If a cache sits in front, key it by the full public URL: scheme, hostname, port, path and query. `s` and `d` change the image.

Then switch over:

1. Set the option on every replica in one deployment. A replica emits the new URLs and stops serving images on the main hosts as soon as it starts, while replicas without the option still serve user images on the main hosts. Stop the old replicas before starting the new ones, or block the three avatar paths on the main hosts at the ingress until the last old replica is gone.
2. Purge cached avatars of the old hosts from any shared cache. Browsers can keep them for up to 6 minutes.
3. Once the new URLs are public, keep the avatar hostname serving them, including during a rollback. Unsetting the option while the hostname still reaches the backend serves every route there unless the ingress restricts the paths.

The requested host selects a route list and proves nothing about the caller, so every route keeps its own checks. `X-Forwarded-Host` and `Forwarded` are ignored. With the option set, a request whose host is missing, repeated or malformed returns `400`, as does the avatar hostname with a trailing dot, and the avatar hostname with the wrong port returns `421`; port 443 can be omitted. Health probes that use the pod address keep working because any other valid host gets the main routes. A CORS preflight for an image path on a main host still gets the main CORS answer, although the image itself is `404`.

Give the origin in lowercase ASCII, with international names as punycode. To turn the split off, unset the variable; an empty value is refused.

In local development the generated `.envrc` sets `https://avatars.permesi.localhost`, plus `PERMESI_HTTPS_PORT` when it is not 443, and both HAProxy configurations forward it.

### Clean-Slate Database Schema

Public identity and universal avatar metadata live in `db/sql/02_permesi.sql` (`user_public_profiles`, `username_reservations`, `user_avatars`, `avatar_storage_deletions`, `user_image_switch_events`, `avatar_moderation_events`, `username_withdrawal_events`, triggers, and least-privilege `permesi_runtime` grants). PostgreSQL stores **only metadata and versioned S3 object key prefixes** (`avatars/{public_id}/{avatar_version}`)—never image binaries:

1. Initialize the database from `db/sql/02_permesi.sql` as `openbao_permesi` (in local dev, `just reset` then `just start` or `just infra && just db-verify`).
2. `permesi` verifies the required S3-only tables, columns, enabled `trg_enqueue_s3_avatar_deletions` trigger, absence of legacy binary tables/columns, and runtime privileges at startup and fails fast if the database does not match.
3. Existing accounts without a `user_public_profiles` row stay private (`state: "uninitialized"`) until the user explicitly opts in.

### S3-Only Object Storage (`s3m-core` & RustFS)

All avatar image binaries (`64.webp`, `128.webp`, `256.webp`, `512.webp`) are stored exclusively in S3-compatible object storage using [`s3m-core`](https://docs.rs/s3m-core) (`default-features = false`, OpenSSL-free `rustls` + `aws-lc-rs`, strict HTTP status validation, redirects disabled):

- **Configuration flags / environment variables:**
  - `--avatar-s3-endpoint` / `PERMESI_AVATAR_S3_ENDPOINT` (HTTPS required; plain `http://` permitted only on loopback with `--avatar-s3-force-path-style=true`)
  - `--avatar-s3-bucket` / `PERMESI_AVATAR_S3_BUCKET` (dedicated **private, unversioned** bucket; dot-free in virtual-hosted mode)
  - `--avatar-s3-region` / `PERMESI_AVATAR_S3_REGION` (default `us-east-1`)
  - `--avatar-s3-credential-source` / `PERMESI_AVATAR_S3_CREDENTIAL_SOURCE` (`options`, the default, uses the next two settings; `openbao` reads the pair from OpenBao)
  - `--avatar-s3-access-key-id` / `PERMESI_AVATAR_S3_ACCESS_KEY_ID`
  - `--avatar-s3-secret-access-key` / `PERMESI_AVATAR_S3_SECRET_ACCESS_KEY`
  - `--avatar-s3-force-path-style` / `PERMESI_AVATAR_S3_FORCE_PATH_STYLE` (default `false`; set `true` for RustFS, MinIO, or loopback endpoints)
  - `--avatar-s3-timeout-seconds` / `PERMESI_AVATAR_S3_TIMEOUT_SECONDS` (default `10`, range `1..=60`)
- **Required bucket policy & permissions:** Keep the bucket private with Block Public Access enabled and bucket versioning **disabled** (Permesi checks bucket versioning asynchronously on worker startup and refuses delete markers so permanent avatar deletion guarantees object removal). Grant the runtime principal least-privilege permissions scoped to `avatars/*`: `s3:PutObject`, `s3:GetObject`, `s3:DeleteObject`, `s3:ListBucket` (so AWS S3 returns explicit `NoSuchKey` rather than `403` for absent objects), and optionally `s3:GetBucketVersioning`.
- **Ambient `AWS_*` guard:** Because `s3m-core`'s `Credentials::new` reads ambient `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, Permesi verifies at startup that the effective credential pair matches the configured `--avatar-s3-*` values and refuses to boot on conflict.
- **Core IAM independence:** Omit all `--avatar-s3-*` variables to run with avatar uploads disabled. Both disabled storage and S3 outages leave authentication, OAuth/OIDC authorization, token issuance, personal account settings, public profile metadata, and the Developer Console fully operational. Avatar routes use a dedicated router concurrency budget and separate S3 read/upload permit pools so slow or failing object storage cannot exhaust management or public-profile budgets.
- **Local development with RustFS:** `just infra` / `just start` automatically starts pinned `ghcr.io/rustfs/rustfs:1.1.0` on `127.0.0.1:9000` with persistent volume `permesi-rustfs-data`, provisions the `permesi-avatars` bucket, and writes `PERMESI_AVATAR_S3_*` into `.envrc`. Use `just rustfs-reset` (or `just reset`) to flush local avatar objects cleanly.

### Bucket Credentials in OpenBao

Use OpenBao instead of environment variables for any deployment that is not local development:

1. Create a private bucket for user content only, such as `permesi-content-dev`, one per environment, and a key limited to reading, writing and deleting objects in that bucket (on R2, **Object Read & Write** scoped to it). Object keys start with `avatars/`, so other kinds of public content can use their own prefix later. Keep private data and backups in other buckets with other keys.
2. Grant the workload `read` on `secret/permesi/data/avatar-s3`. The policy in [`openbao/contrib/opentofu`](../openbao/contrib/opentofu/README.md) includes it, so apply that module if it manages your OpenBao. Otherwise append the line to the existing policy with an operator token:

   ```bash
   { bao policy read permesi; echo 'path "secret/permesi/data/avatar-s3" { capabilities = ["read"] }'; } |
     bao policy write permesi -
   ```

   These steps use the default mount and policy name; with another `--openbao-kv-mount`, change both the policy path and the `-mount` below.
3. Write the KV v2 record `avatar-s3`. The prompts keep both values out of the shell history, the process list and the disk; the braces let you paste the block at once:

   ```bash
   {
     printf 'Access key ID: '; read -r S3_ID
     printf 'Secret access key: '; read -rs S3_SECRET; echo
     S3_ID="$S3_ID" S3_SECRET="$S3_SECRET" \
       jq -n '{access_key_id: env.S3_ID, secret_access_key: env.S3_SECRET}' |
       bao kv put -mount=secret/permesi -cas=0 avatar-s3 - >/dev/null
     unset S3_ID S3_SECRET
   }
   ```

   `-cas=0` refuses to replace an existing record. Confirm the result by length, without printing the values:

   ```bash
   bao kv get -mount=secret/permesi -format=json avatar-s3 | jq -c '.data.data | map_values(length)'
   ```

4. Set the endpoint, bucket and region as usual, plus `PERMESI_AVATAR_S3_CREDENTIAL_SOURCE=openbao`. Leave the two key settings unset; startup refuses both sources at once.

Permesi reads the record once at startup. A missing, unreadable or malformed record stops it with an error that never contains the credentials. Permesi then tries one signed read in the background and logs an error if the bucket refuses it, but keeps serving, because login must not depend on image storage. Look for that error after every key change, and upload an image to confirm write access. To rotate, create a new key, repeat step 3 with `-cas` set to the record's current version (`bao kv metadata get -mount=secret/permesi avatar-s3` shows it), restart every replica, then revoke the old key.

Cloudflare R2 uses the endpoint `https://<account-id>.r2.cloudflarestorage.com`, region `auto` and `--avatar-s3-force-path-style=true`. Buckets created in a specific jurisdiction have their own endpoint, shown in the dashboard. Do not enable its `r2.dev` address, a custom domain, a bucket lock or an expiry rule: images must pass Permesi's privacy check, and deletions must work. R2 has no bucket versioning: the advisory startup check gets an unsupported answer, logged only at debug level, and uploads stay enabled.

### Cross-System Consistency & Failure Recovery

PostgreSQL and S3 do not share a distributed transaction, so Permesi coordinates lifecycle transitions with claim-fenced staging and an asynchronous background cleanup worker:

1. **Staged upload lease:** Before any S3 `PUT`, `PUT /v1/me/avatar` atomically inserts all four versioned keys (`avatars/{public_id}/{avatar_version}/{64,128,256,512}.webp`) into `avatar_storage_deletions` owned by a unique `claim_id = upload_id` with a 5-minute `claim_expires_at` lease.
2. **Upload & atomic metadata switch:** All four variants are uploaded via `PutObjectReader` (`x-amz-content-sha256` + `If-None-Match: *`) within one overall deadline. The commit transaction locks `users -> user_public_profiles -> user_avatars`, atomically deletes the four staged rows **only if all four still hold `claim_id = upload_id` and `claim_expires_at > NOW()`**, switches `user_avatars`, bumps `profile_version`, and enqueues replaced avatar keys with a brief grace window so concurrent readers finish cleanly.
3. **Failure & crash recovery:**
   - Definitive upload failures release staged rows for immediate cleanup; ambiguous timeouts/transport errors leave the 5-minute lease intact so a late PUT cannot land after an early delete.
   - If the upload lease expires and a worker reclaims it before commit, the ownership check aborts the commit so reclaimed objects never become active.
   - Account deletion cascades `user_avatars` and triggers `enqueue_s3_avatar_deletions()` unconditionally.
   - The background cleanup worker claims bounded batches (`LIMIT 8`) with `FOR UPDATE SKIP LOCKED`, skips any prefix referenced by `user_avatars` via indexed equality (`NOT EXISTS`), fences completions and capped exponential backoff on `claim_id`, and treats only explicit S3 `200`/`204` or `NoSuchKey` (never `NoSuchBucket`, codeless `404`, or versioned delete markers) as confirmed removal.
