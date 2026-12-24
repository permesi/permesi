# Public Identity & Universal Avatars

Permesi is an identity provider first. Every user can register and authenticate without publishing anything publicly, or optionally publish a portable public identity card and universal avatar that any website can consume without registering an OAuth client, creating an organization, or managing API keys.

## Four Distinct Identity Layers

Permesi keeps four capabilities strictly separated so publishing an avatar or profile never weakens OAuth consent or organizational isolation:

| Layer | Authentication | Purpose | Data Exposed |
| --- | --- | --- | --- |
| **Public identity & avatars** | None (public HTTP GET) | Portable digital identity card (`/u/{username}`) and Gravatar-alternative avatar delivery (`/u/{username}/avatar`, `/a/{public_id}`). | Only attributes the user explicitly enabled for public visibility. Never email, internal user IDs, auth methods, or org memberships. |
| **Sign in with Permesi (OIDC)** | OAuth 2.0 Authorization Code + PKCE (`GET /userinfo`, ID token) | Authenticated sign-in for third-party applications. | Only `sub` plus claims authorized by the user's granted scopes (`profile`, `email`). |
| **Identity brokering** | External upstream provider linked to a Permesi account | Complementary sign-in convenience (e.g., Google, Apple, GitHub). | Managed under account security; never automatically published to the public profile. |
| **Organizational IAM** | Authenticated org owner/admin in the Developer Console (`/console`) | Managing organizations, projects, environments, applications, OAuth clients, and API scopes. | Isolated by tenant role; invisible to ordinary personal account workflows. |

## Privacy Model & Defaults

Privacy is always the default:

1. **Private account information** (email address, sessions, MFA methods, linked identities, internal `users.id`) is never exposed on public endpoints.
2. **Information shared with authorized applications** is controlled strictly by OAuth consent grants (`GET /userinfo`). Publishing an attribute publicly never grants an OAuth client additional scopes: `preferred_username`, `profile`, `picture`, and `website` appear in `/userinfo` only when **both** the issued access token carries the `profile` scope **and** the user explicitly published that attribute.
3. **Explicitly published public information** is opt-in through two independent switches:
   - `profile_public` (default `false`): publishes `/u/{username}`, `/p/{public_id}`, `profile.json`, and `vcard`. Once enabled, each attribute is governed by its own visibility toggle (in the editor, `display_name` and `avatar` start pre-checked for convenience and can be unchecked before publishing; `headline`, `bio`, `location`, `website`, and `links` default to private).
   - `avatar_public` (default `false`): publishes the user's uploaded PNG avatar at `/u/{username}/avatar` and `/a/{public_id}` independently of whether a public profile page is enabled.

When `profile_public` is disabled or an account is suspended or absent, public profile endpoints return an identical `404 Not Found` so private accounts cannot be enumerated. When `avatar_public` is disabled or no avatar is uploaded, avatar endpoints never serve uploaded bytes: they return `404` for `?d=404` or a deterministic SVG generated solely from the requested path identifier.

## Universal Avatar Service

Any application can embed a public Permesi avatar with a standard `<img>` tag:

```html
<!-- By human-readable username -->
<img
  src="https://permesi.com/u/nico/avatar?s=128"
  alt="Nico"
  width="128"
  height="128"
/>

<!-- By immutable opaque public ID (survives username changes) -->
<img
  src="https://permesi.com/a/11111111-2222-4333-8444-555555555555?s=128&d=initials"
  alt="Nico"
  width="128"
  height="128"
/>
```

### Endpoints

- `GET /u/{username}/avatar` — Public avatar by username (development: `https://permesi.dev/u/{username}/avatar`).
- `GET /a/{public_id}` and `GET /a/{public_id}/avatar` — Public avatar by immutable opaque `public_id`. Recommended for databases and integrations that must survive username renames. `public_id` is generated separately from internal `users.id` and OIDC `sub` (`CHECK (public_id <> user_id)`).

### Supported Sizes & Quantization

To prevent cache fragmentation and on-demand CPU exhaustion, Permesi pre-renders and serves exactly four square PNG variants on upload:

| Requested `?s=` | Served Size |
| --- | --- |
| `<= 64` | `64 × 64` |
| `65..=128` (or omitted) | `128 × 128` |
| `129..=256` | `256 × 256` |
| `>= 257` | `512 × 512` |

Uploaded avatars are validated against strict byte (`--avatar-max-upload-bytes`, default 2 MiB, max 5 MiB) and pixel-dimension (`<= 2048 × 2048`, `<= 20 MiB` decoded RGBA) limits inside a bounded concurrency semaphore to block decompression bombs and memory exhaustion, center-cropped to a square, resized with Lanczos3, and re-encoded into clean RGB/RGBA PNGs (up to 1.5 MiB per variant) that strip all EXIF and ancillary metadata chunks. Public profile and avatar delivery also runs under its own isolated rate/concurrency budget so embedded avatar traffic can never starve interactive login or signup.

### Fallback Behavior (`?d=`)

When an avatar is private, deleted, or nonexistent, `?d=` controls the response without revealing account existence:

- `initials` (default): deterministic monochrome/neutral SVG monogram derived solely from the requested handle/ID.
- `identicon`: deterministic symmetric 5×5 geometric SVG derived from SHA-256 of the requested identifier.
- `404`: HTTP `404 Not Found` so callers can render their own fallback UI.

### Caching, ETags & Revocation Limits

- Avatar responses include `Cache-Control: public, max-age=300, stale-while-revalidate=60`, a strong content-hashed `ETag`, `X-Content-Type-Options: nosniff`, `Access-Control-Allow-Origin: *`, and `Cross-Origin-Resource-Policy: cross-origin`.
- Conditional requests with `If-None-Match` return `304 Not Modified`.
- Permesi deliberately **never** sends `Cache-Control: immutable` on public avatars or profiles so disabling `avatar_public` or deleting an avatar takes effect promptly after revalidation (at most 5 minutes at compliant shared caches).
- **Third-party copy caveat:** Once an avatar or profile field is published to the public internet, external CDNs, proxies, search engines, or third-party applications may retain previously downloaded copies outside Permesi's control.

## Public Profile Page & Machine-Readable API

When a user enables `profile_public`, Permesi serves:

- `GET /u/{username}` and `GET /p/{public_id}` — Clean, accessible HTML identity card with canonical `<link>`, Open Graph, and Twitter Card metadata populated exclusively from published fields, protected by a strict Content Security Policy.
- `GET /u/{username}/profile.json` and `GET /p/{public_id}/profile.json` — Versioned (`"version": "1"`) JSON document with CORS `*`, `Cache-Control: public, max-age=60, must-revalidate`, and weak `ETag` (`304 Not Modified` support).
- `GET /u/{username}/vcard` and `GET /p/{public_id}/vcard` — RFC 6350 vCard (`text/vcard; charset=utf-8`) containing only published display name, headline, bio, website, and avatar URL (never private email or phone).

### Example: Fetching `profile.json`

```bash
curl -sS -H "Accept: application/json" https://permesi.com/u/nico/profile.json
```

```json
{
  "version": "1",
  "public_id": "11111111-2222-4333-8444-555555555555",
  "username": "nico",
  "profile_url": "https://permesi.com/u/nico",
  "display_name": "Nico",
  "avatar_url": "https://permesi.com/a/11111111-2222-4333-8444-555555555555?s=256",
  "headline": "Open-source identity architect",
  "bio": null,
  "location": null,
  "website": "https://nico.example",
  "links": [
    { "label": "GitHub", "url": "https://github.com/nico" }
  ],
  "updated_at": "2026-10-05T07:04:00Z"
}
```

```js
const response = await fetch('https://permesi.com/u/nico/profile.json');
if (response.ok) {
  const profile = await response.json();
  console.log(profile.display_name, profile.avatar_url);
}
```

## Username Safeguards & Changes

- **Format:** Normalized lowercase ASCII `3–32` characters (`[a-z0-9-]`), starting and ending with an alphanumeric character, with no consecutive hyphens (`--`). Non-ASCII and confusable Unicode characters are rejected.
- **Uniqueness:** Case-insensitive unique across all active public profiles.
- **Reserved handles:** Platform, protocol, security, and brand routes (`admin`, `api`, `auth`, `account`, `console`, `oauth`, `oidc`, `permesi`, `root`, `support`, `security`, `www`, `well-known`, etc.) are blocked.
- **Rename & deletion quarantine:** When a user changes their username, the old handle is recorded in `username_reservations` for `--username-quarantine-days` (default 90 days) so another account cannot immediately hijack links or impersonate the previous owner; database-level account deletion applies a 90-day quarantine trigger automatically. Renaming an existing handle also enforces a 24-hour cooldown and a cap of 5 active quarantined handles per account to prevent handle squatting.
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

Permesi never hardcodes production domains into application logic. All public URLs derive from validated CLI/environment configuration (`services/permesi/src/cli/commands/mod.rs` and `dispatch/mod.rs`). When `--public-base-url` is omitted, Permesi defaults to the configured OIDC issuer origin (`--oidc-issuer`, which serves `/a/*`, `/u/*/avatar`, `profile.json`, and `vcard` directly on split static-frontend deployments), falling back to the frontend origin only when no OIDC issuer is set. When an edge router or reverse proxy (such as the local dev HAProxy in `config/haproxy/haproxy.cfg`) forwards `/a/*` and `/(u|p)/[^/]+/(avatar|profile.json|vcard)` from the root platform domain to `permesi`, set `--public-base-url` to that root origin:

| Environment | Platform / Edge-Proxied Base (`--public-base-url`) | OIDC Issuer / API | Genesis |
| --- | --- | --- | --- |
| **Production** | `https://permesi.com` | `https://auth.permesi.com` | `https://genesis.permesi.com` |
| **Development** | `https://permesi.dev` | `https://auth.permesi.dev` | `https://genesis.permesi.dev` |

Keep production and development databases, OpenBao keys, and avatar object storage completely isolated.

### Database Migration & Upgrade Order

Public identity and universal avatars are additive in `db/sql/02_permesi.sql` (`user_public_profiles`, `username_reservations`, `user_avatars`, `user_avatar_blobs`, `avatar_storage_deletions`, triggers, and least-privilege `permesi_runtime` grants). Permesi intentionally never executes DDL from runtime credentials:

1. Before rolling out the new `permesi` binary (or after pulling changes onto a running local dev cluster), reapply `db/sql/02_permesi.sql` as `openbao_permesi` (locally: `just db-bootstrap && just db-verify`).
2. `permesi` checks for the required public-identity tables at startup and fails fast with an actionable remediation message rather than booting into HTTP 500 errors.
3. No backfill is required for existing accounts: `GET /v1/me/public-profile` is read-only and returns `state: "uninitialized"` until a user explicitly creates a public profile or uploads an avatar.

### Storage Backends (`--avatar-storage`)

- **`postgres` (default, self-hosted friendly):** Stores the four pre-rendered PNG variants (`64`, `128`, `256`, `512`) in `user_avatar_blobs` with foreign-key `ON DELETE CASCADE` cleanup and single-query atomic visibility + blob reads. No external object store is required.
- **`s3` (cloud-agnostic S3-compatible):** Uses a pure-Rust AWS Signature Version 4 client (redirects disabled, bounded 1.5 MiB response reads) compatible with MinIO, Cloudflare R2, Garage, Ceph RGW, and Amazon S3 (`--avatar-s3-endpoint`, `--avatar-s3-bucket`, `--avatar-s3-region`, `--avatar-s3-access-key-id`, `--avatar-s3-secret-access-key`, `--avatar-s3-force-path-style`). Non-loopback plain `http://` endpoints are refused.
- **Durable staging & cleanup worker:** Before writing S3 variants, Permesi durably stages their keys in `avatar_storage_deletions`, removes the active keys atomically upon metadata commit, and enqueues replaced or account-deleted keys (including via a `BEFORE DELETE ON user_avatars` database trigger). A bounded background cleanup worker drains aged rows (`> 5 minutes`) from `avatar_storage_deletions` so partial uploads, failed deletes, and account deletions are always reclaimed.
