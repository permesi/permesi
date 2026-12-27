# permesi_web

CSR-only Leptos frontend built with Trunk. Outputs static assets for hosting on Cloudflare Pages.
Tailwind runs via Node at build/dev time only (no Node at runtime).

## Commands

- `just web`: Tailwind build/watch + Trunk dev server (recommended).
- `just web-build`: production build (`apps/web/dist`).
- `just web-css-watch`: Tailwind watch (CSS only).
- `just web-css-build`: Tailwind minified build (CSS only).
- `just web-node-setup`: install Node deps for Tailwind CLI.
- `just web-setup`: install the pinned, checksum-verified official Trunk binary
  and the wasm target. Using the release binary avoids host C compiler
  incompatibilities in Trunk's build-only dependencies.
- `just web-check`: `cargo check -p permesi_web`.
- `podman build -f apps/web/Dockerfile -t web:dev .`: build a container image that serves `dist/` with nginx.

Note: running `trunk serve` directly will skip CSS generation unless you also run `npm run css:watch`.

## Layout

- `src/main.rs`: wasm entrypoint and `mount_to_body`.
- `src/app.rs`: App component, router, and auth provider.
- `src/routes/`: route definitions and pages.
- `src/components/`: layout and reusable UI pieces.
- `src/features/`: domain logic for auth and users.
- `src/lib/`: shared config, API wrapper, and errors.
- `public/`: static files copied to the dist root (reference with `/logo.svg`, `/favicon.ico`, etc.).
- `assets/app.css`: Tailwind v4 entrypoint (`@config`, `@source`, `@import "tailwindcss"`).
- `assets/app.gen.css`: generated Tailwind output (ignored in git).
- `index.html`: Trunk pipeline (copies `public/`, pulls CSS and wasm).

## Routes

Permesi separates two navigation contexts for the same authenticated person without
separate account types or mandatory organization creation:

- **Personal Account** (default post-login experience):
  - `/account` (and legacy `/console/dashboard`): Account overview summarizing identity,
    security & sessions, connected apps, data & privacy, and a quiet Developer console entry.
  - `/account/profile` (and legacy `/console/me`): Personal info with inline editing of
    display name and language/locale via `PATCH /v1/me` (including clearing values and
    dirty-state/unload protection), plus read-only account metadata.
  - `/account/security` (and legacy `/console/me/security`): Password, passkeys,
    two-factor authentication, recovery codes, and active sessions (`GET /v1/me/sessions`,
    marking the current browser session and allowing individual session sign-out).
  - `/account/apps` (and legacy `/console/me/connected-apps`): Connected apps authorized
    via Sign in with Permesi, showing visible plain-English scope descriptions matching
    `/userinfo` claims, collapsible technical identifiers, revocation confirmation, and
    server-gated Developer console links for organization owners/admins.
  - `/account/privacy`: Data & privacy overview separating private account data, data
    shared with approved apps, and live public profile & avatar status (off by default).
  - `/account/public`: Optional **Public profile** editor with live username availability
    checks, client-side square `<canvas>` avatar cropper & upload/delete, per-attribute
    visibility controls (`FieldVisibility`), independent public profile vs. universal
    avatar publication switches, live identity card preview, and copyable share/embed URLs.
- **Developer Console** (progressive disclosure):
  - `/console/orgs*`: Organizations, projects, environments, applications, and OAuth clients/scopes,
    with a one-click return path to the Personal Account.
  - `/console/admin*`, `/console/users*`: Operator-only platform administration.
- **Public & Auth**:
  - `/`: Landing page featuring the canonical open-door `BrandMark` hero lockup, concise tagline,
    and semantic Sign in / Create account links (routes authenticated sessions to `/account`)
  - `/:profile` (a public ID or its username alias): Public identity cards rendering explicitly published attributes
    from the API's `profile.json` with shareable URLs and a private/missing empty state.
  - `/health`: Build version (git commit)
  - `/login`, `/signup`, `/verify-email`
  - any other path: Not Found

Read-only metadata uses aligned icon/label columns and complete wrapping values.
Copy controls follow the final identifier token, including on narrow screens.
Neutral pills distinguish unset values ("Not set"), empty collections ("None")
and unavailable history; effective platform-role defaults remain "user". Locale
has no configured server default and remains unset when absent.

The shared header places the sun/moon button beside the menu on mobile. On
desktop, matching dividers separate the sun/moon button, account email, and
Sign Out at the far right. The button has a 44px target with a 36px hover and
focus circle. The console follows the system color scheme until you
choose light or dark. The choice is saved in this browser and applies across
pages and reloads.

Global Organizations shows current active owner memberships, including multiple
owners, with links to user details; creators are not inferred to be owners.
Administrator user metadata shows Joined, Last Updated and Last Login. Last Login
records only successful completed interactive authentication: "Never" requires
tracking from account creation, while legacy null history is "Not recorded".
Refresh refetches these server-owned values without changing login history.

## Environment management

Projects own independent sibling environments at
`/console/orgs/:slug/projects/:project_slug`. The creation form offers both tiers
even for an empty Project and defaults to `non_production`, matching the API.
Names and slugs identify development, QA, staging, or other environments; tier
classifies their security/operational use without imposing creation order.
Each Project permits zero or one active production environment and any number of
non-production environments. The active list disables Production when it is already
configured, while the backend and PostgreSQL remain authoritative. Soft-deleted
production environments do not occupy that slot. Creation uses the shared
keyboard-accessible dialog and preserves input on API errors.

## OAuth configuration console

Navigate through Organizations → Organization → Project → Environment → Application,
then open **OAuth Configuration**. Environment cards now open their application list;
an application has an Overview and OAuth Configuration navigation. The OAuth summary
links to Clients and Scopes and shows their configured counts.

The nested routes below `/console/orgs/:slug/projects/:project_slug/envs/:env_slug/apps/:app_id`
are the application overview, `/oauth`, `/oauth/clients`, `/oauth/clients/:client_id`,
and `/oauth/scopes`. The parent environment route lists applications and can create
them. Application metadata comes from the existing collection endpoint; no new
backend contract or detail GET is assumed.

Client pages support creation, name changes, exact redirect URI allow-lists, delegated
scope allow-lists, enable/disable, and deletion. Redirect edits are staged until Save;
the API performs URI validation and failed saves retain the draft. Client deletion
requires typing the public client ID. Scope names are immutable; application scope
descriptions can be edited, and deletion requires typing the scope name. Server-defined
OIDC scopes are shown as read-only system entries but can be assigned to client
allow-lists. Assignment limits what a client may request and never grants user authority.

Create Scope uses Resource (the thing protected) and Action (the delegated operation)
with a live `resource:action` preview. Correcting either field clears obsolete validation errors. Actions are free text, so `runs:cancel` and
`deployments:approve` are supported alongside `jobs:read`. The API still receives only
`name` and `description`; derived labels are not additional persisted fields. Scope
cards expose resource/action labels, and client choices group by exact resource while
retaining full OAuth names. Application scope creation and client assignment require exactly one resource and action.
Protocol scopes stay system-managed and are never parsed as resource/action. Already-configured
unsupported names remain visible with removal-only controls; changes require explicit Save.
The reserved `users:`/`platform:` namespaces cannot be used, including `users:invite`.

Organization owners/admins may mutate configuration. The current API omits organization
roles from response DTOs, so the console does not infer them from platform roles or
internal permissions. Management controls explain the required role; the server remains
authoritative and inaccessible-resource errors keep the backend's 404 convention.
Confidential-client detail pages manage secrets through metadata, create, rotate and
revoke APIs. Secrets are shown once with copy/acknowledgement; closing or navigating
clears disclosure. A retiring secret shows its server deadline, and another rotation
waits for expiry or explicit revocation. Public clients have no credential controls.
Pending actions prevent duplicate submission/dismissal. After an ambiguous issuance
failure, metadata refresh and explicit revoke/create recovery preserve the old overlap
deadline; the UI never retries issuance automatically or stores plaintext in browser storage.

Minimal authorization consent is rendered by the backend and login/MFA resume is supported.
Authorization-code token exchange and signed access/ID tokens are implemented by the service;
hashed rotating refresh families require explicit offline consent. Broader grants and
refresh-family management screens remain planned. [Grant administration](https://github.com/permesi/permesi/issues/45)
tracks the policy decision.
Confidential secret management does not implement the OAuth `client_credentials` M2M grant.

`src/features/oauth/client.rs` uses the existing cookie-authenticated HTTP helpers;
PATCH and PUT use the same API base, request timeout and error decoder. Pure DTOs,
paths and edit transitions are exported by `src/lib.rs` so `cargo test -p permesi_web`
runs their regressions natively. `cargo check -p permesi_web --target wasm32-unknown-unknown`
checks the actual browser components; `just web-check` retains its existing native
tooling check, and `just web-build` builds the production WASM and CSS.

`just web-test-browser` builds the console and runs the dependency-free Node/Chromium
smoke test against isolated local API fixtures. It exercises navigation, public IDs,
copy feedback, retained validation drafts, scope assignment, system scope controls,
lifecycle and credential confirmations, one-time secret clearing/copy, rotation overlap,
response-loss recovery, forced closure during pending mutations, disabled buttons,
and a fixed 390px layout. It also captures desktop/mobile/dark screenshots in a
private, randomly named directory under the OS temporary directory and prints its
location. Screenshots are created exclusively with owner-only permissions; existing
files and symlinks are rejected. Browser profiles are private and removed after
the run, and request bodies stay in memory. The shared file-isolation regression
also rejects malformed Chromium discovery ports before any network request.
It uses no dev session or database data; real
tenant enforcement and database invariants stay covered by the backend integration
tests. Node 22 or later and `chromium` in PATH are required. Set
`PERMESI_WEB_TEST_DIST` to select an already built distribution explicitly when
running `node apps/web/tests/oauth_console.mjs` from the repository root.
The test recipe passes its selected build directory explicitly so an older
`dist-build` cannot shadow a fresh `dist`; direct Node runs default to `dist`.
Theme verification emulates `prefers-color-scheme`, checks actual card and
heading colors, and exercises the narrow-screen toggle and persistence on reload.

The same recipe explicitly runs the normally ignored real PostgreSQL browser tests for
authorization consent/redirects and organization deletion with OPAQUE reauthentication.
`just web-test-browser-built dist` runs all three stages against an existing distribution
without rebuilding it; a missing `index.html` or undiscoverable exact backend test fails
before test startup. `Test & Build` uses this helper with the frontend artifact from the
same commit and a private Podman
runtime in a fresh hosted browser job. Its result is required by `CI OK`. The job adapts
native Google Chrome, falling back to Chromium, through a private `chromium` alias,
and uploads no browser profiles, request dumps, credentials or screenshots. The separate
CI lint job checks the browser WASM target with denied Clippy warnings; the browser job
does not suppress or replace native lint checks.
Selection requires headless startup with a host-visible port file and reachable loopback
DevTools endpoint, using an empty private probe profile that is stopped and removed.
An installed browser's successful version command alone cannot satisfy this check.
The console fixture explicitly overrides API/admission origins and fixture client/server
identity, with a browser regression for the admission origin. All three scripts block
non-loopback hostname resolution and request reduced background networking. External
font links remain in `index.html` but cannot resolve in these test browsers. The resolver
rule does not act as an operating-system firewall or block literal external IP addresses;
fixture API/callback URLs are explicitly loopback and these tests claim that narrower boundary.

Application sections use primary tabs with Lucide icons and an underline for the current section. Inside OAuth Configuration, Summary, Clients and Scopes use a smaller segmented navigation; client details keep Clients selected. Both levels retain text labels, keyboard focus styles and independent active states in light and dark themes.

Shared presentation atoms are imported from `crate::components`. `BrandMark`, `BrandWordmark`, `BRAND_TAGLINE`, and `BRAND_PAGE_TITLE` in `src/components/ui/brand.rs` centralize the canonical open-door brand mark independently of Lucide updates, while user actions use semantic Lucide icons (see [Brand & Visual Identity](../../docs/branding.md)). `Icon`, `IconName` and `icon_size` wrap local decorative Lucide SVGs with a 1.5 stroke and inherited colour. Sizes are 16px metadata, 18px controls, 20px headings/navigation and 36px empty states. `EntityHeader` gives resource cards a quiet icon, title and divider; only navigable cards show a chevron. `MetaItem` uses aligned grid columns for icon, visible muted label and wrapping primary value inside a `dl`. Missing values use “Not set” or “None”; identifiers are never truncated. `DateTime` defaults to `Oct 5, 2026 · 07:04 UTC`, retaining exact ISO in `datetime` and `title`; invalid input remains visible unchanged. `CopyValue` copies the complete original value, provides named keyboard-operable controls, reserves feedback space and reports clipboard failures visibly. Repeated attempts cannot retain stale success feedback. OAuth client details retain “Copy”/“Copied.” and one-time secrets retain “Copy Secret”; the secret component is destroyed on dismissal. Whole-card links never contain copy controls. Clickable text and icon controls retain pointer, hover and visible keyboard focus affordances in both themes.

Metadata sections share three CSS subgrid tracks: `1rem max-content minmax(0, 1fr)`, with an explicit 0.5rem row gap. The value starts one small gap after the longest content-sized label, not after a fixed-width spacer. Copy buttons stay inline after the value inside its `dd`, keeping the final identifier chunk and action together when text wraps. There is no independent action column. Page-level grids group sections rather than stretching individual field rows. Profile timestamps consistently use Joined and Last Updated.

Admin inspector child cards use the corresponding organization, project, environment or application icon. When tenant header metadata cannot be loaded or resolved, the header shows a neutral “Unavailable” pill; errors remain owned by the body rather than duplicated in the header. Clipboard failures visibly retain “Select the value to copy it.” A hidden, accessibility-excluded copy of the longest feedback message reserves responsive space so success and failure feedback cannot move surrounding metadata.

The API permits credentialed PUT preflights from its existing configured frontend origins so the redirect and scope replacement editors work across origins. This preserves the origin allow-list and server authorization checks.

Tenant deletion controls load `GET /v1/orgs/{org_slug}/capabilities` before showing a
Danger Zone. Owners/admins may delete children; only owners see organization deletion.
The flags are uncached presentation hints and every mutation still authorizes server-side.
Opening a dialog pins the account and organization UUID; organization DELETE sends
`X-Permesi-Expected-Organization-Id` so slug reuse cannot change the confirmed target.

A `reauthentication_required` response opens password verification in the same Dialog,
using the existing OPAQUE/admission endpoints and shared client helper also used for
passkey removal. Success refreshes session identity, capabilities and projects, preserves
the typed slug, and returns to confirmation with another explicit deletion confirmation required.
The form ignores auto-repeated Enter so a held password-submit key cannot trigger deletion;
a fresh Enter press and the Delete button remain available.
Wrong passwords, unavailable/rate-limited requests, account changes and permission loss
never trigger deletion. Inputs clear after an attempt or dismissal; no password is placed
in storage, URLs or logs. OPAQUE exchanges now use [shared encrypted PostgreSQL state](../../docs/opaque-exchanges.md):
start/finish can reach different replicas, and reauthentication remains bound to the
original session. The Web API/payloads and explicit final deletion confirmation are unchanged.

`just web-test-browser` additionally runs the compiled console against real PostgreSQL,
OPAQUE handlers and signed admission verification through an isolated loopback fixture.
It covers wrong/correct password proofs, explicit final confirmation, new projects, role
loss, account switching and slug reuse. The fixture never changes production TLS policy.

Confirmation dialogs ignore queued close events from an earlier opening if the browser has already reopened the dialog. Pending requests remain visible until they settle; browser regressions cover immediate reopening as well as repeated Escape.

## Signup + Email Verification Flow

```mermaid
sequenceDiagram
  autonumber
  participant User
  participant Web as permesi.dev (CSR)
  participant Genesis as genesis.permesi.dev
  participant API as auth.permesi.dev
  participant DB as Postgres
  participant Outbox as Email outbox worker
  participant Mail as Email provider

  Note over Web,API: Each auth POST includes X-Permesi-Zero-Token minted by Genesis (verified offline).

  Note over Web,API: OPAQUE signup start
  User->>Web: Open signup form
  Web->>Genesis: Mint zero token (signup start)
  Genesis-->>Web: Zero token
  Web->>API: POST /v1/auth/opaque/signup/start (registration_request)
  API->>API: Verify token (PASERK keyset)
  API-->>Web: registration_response

  Note over Web,API: OPAQUE signup finish
  Web->>Genesis: Mint zero token (signup finish)
  Genesis-->>Web: Zero token
  Web->>API: POST /v1/auth/opaque/signup/finish (registration_record)
  API->>API: Verify token (PASERK keyset)
  Note over API,DB: Single transaction
  API->>DB: Insert user (pending_verification) or replace a pending record
  API->>DB: Insert verification token (hashed, TTL)
  API->>DB: Insert email_outbox row
  API-->>Web: 201 generic response + signup-binding cookie

  Outbox->>DB: Poll pending emails
  Outbox->>Mail: Send verification email
  Mail-->>User: Link https://permesi.dev/verify-email#token=...

  Note over Web,API: Email verification
  User->>Web: Open verify link
  Web->>Genesis: Mint zero token (verify)
  Genesis-->>Web: Zero token
  Web->>API: POST /v1/auth/verify-email (with signup-binding cookie)
  API->>API: Verify token (PASERK keyset)
  API->>DB: Check binding, consume token + activate user
  API-->>Web: 204 (409 in a browser that did not sign up)

      opt Resend verification (optional)
      User->>Web: Request new link
      Web->>Genesis: Mint zero token (resend)
      Genesis-->>Web: Zero token
      Web->>API: POST /v1/auth/resend-verification
      API->>API: Verify token (PASERK keyset)
      API->>DB: Enqueue new token/outbox (cooldown)
      API-->>Web: 204
    end
  ```
  
  Legend:
  - `registration_request`: OPAQUE client message (start)
  - `registration_response`: OPAQUE server message (start)
  - `registration_record`: OPAQUE client registration upload (finish)
  
  ## Admin Elevation Flow
  
  Platform operators must elevate their session to access administrative routes. This flow ensures that the infrastructure view requires a short-lived step-up backed by OpenBao.
  
  ```mermaid
  sequenceDiagram
    autonumber
    participant User
    participant Web as permesi.dev (CSR)
    participant API as auth.permesi.dev
    participant OpenBao
  
    User->>Web: Enter OpenBao token at /console/admin/claim
    Web->>API: POST /v1/auth/admin/elevate (openbao_token)
    Note over API,OpenBao: Session elevation check
    API->>OpenBao: GET /v1/auth/token/lookup-self (X-Vault-Token)
    OpenBao-->>API: Valid + operator policy
    API->>API: Record the elevation for this session in PostgreSQL
    API-->>Web: expires_at
  
    Note over Web,API: Authenticated Admin Request
    Web->>API: GET /v1/auth/admin/infra (session cookie)
    API->>API: Check the session's elevation in PostgreSQL
    API-->>Web: Infrastructure status
  ```
  
  1. **OpenBao Step-up**: The operator provides an OpenBao token, which the API validates once and never stores. The token is not kept in the browser either.
  2. **Server-side Elevation**: The API records the elevation against the exact session, so every replica honours it and it ends with the session: logout, a password change, suspension or disabling the operator all end it. The browser receives only the expiry time and holds no admin credential.
  3. **In-Memory Only**: The browser keeps the expiry strictly in memory. Reloading the page or closing the tab clears the elevation prompt state, requiring re-entry of an OpenBao token.
  4. **Chained Bootstrap**: During the initial setup (zero operators), the UI automatically chains the bootstrap and elevation calls. Entering the OpenBao token once creates the first operator and immediately elevates the session.

  Endpoint auth split for admin:
  - `/v1/auth/admin/status`, `/v1/auth/admin/bootstrap`, and `/v1/auth/admin/elevate` use the session cookie (`credentials: include`).
  - OpenBao token is sent in JSON payload for bootstrap/elevate (`{ "openbao_token": "..." }`).
  - `/v1/auth/admin/infra` uses the session cookie too and answers only while that session is elevated.
  
  ## Password Change Flow (OPAQUE)
  
  Users can change their password without the plaintext ever reaching the server. This uses a 4-step OPAQUE handshake that combines re-authentication with a fresh registration.
  
  1. **Secure Re-auth**: The user provides their *current* password. The client and server perform a re-authentication exchange.
  2. **Grant Elevation**: On success, the server grants a short-lived (10 min) elevation to the session, allowing sensitive changes.
  3. **New Registration**: The user provides a *new* password. The client initiates a registration flow.
  4. **Commit Record**: The client seals the new password into a registration record and commits it to the server.
  5. **Revocation**: The server replaces the old record and immediately revokes all active sessions for the user to ensure security.
  
## Current UI state

The health page at `/health` shows frontend build metadata (version and commit)
alongside backend health details so deploys can be verified quickly.
- Home (`/`) is a placeholder ("Home").
- Header shows "Sign In" or "Sign Up" depending on the current route; authenticated sessions see "Sign Out".
- Login performs OPAQUE (`/v1/auth/opaque/login/start` + `/finish`) and fetches a Genesis zero token for each step; permesi sets an HttpOnly session cookie and the frontend reads `/v1/auth/session` to hydrate state.
- Session-authenticated frontend calls rely on the HttpOnly cookie (`credentials: include`); the UI does not use `Authorization: Bearer` for normal session flows.
- Signup performs an OPAQUE registration (`/v1/auth/opaque/signup/start` + `/finish`) with Genesis zero tokens and shows a verify-email prompt.
- Verify email reads the fragment token and POSTs to `/v1/auth/verify-email`; resend is available on the same page (both require zero tokens).
- Auth is UX-only; real access control must be enforced by the API.

## UX behavior and feedback

Forms validate the minimum required fields before submitting. Login checks that email and password are present, while signup also normalizes the email, enforces matching passwords, and requires a 12-character minimum. Errors render as alert banners with safe copy; configuration and crypto failures are mapped to user-facing strings without exposing sensitive details.

Async actions disable the triggering button and show a spinner below the form. Success states render green alerts in place, such as the signup verification prompt or the resend confirmation. The verify-email page reads the token from the URL fragment, clears it immediately to reduce accidental exposure, and offers a resend option with a generic success message to avoid account enumeration.

Session hydration happens on app mount by calling `/v1/auth/session`. Tabs share one session cookie, so a signed-in tab asks again when the user returns to it. If another account has signed in, the page reloads without offering to keep unsaved edits, because they belong to the previous account. Navigation switches between sign-in/sign-up and sign-out based on that session signal, and sign-out clears local state after hitting the API. Route guards are strictly a UX convenience; backend authorization remains the source of truth.

## API base URL configuration

- Build-time: `PERMESI_API_BASE_URL=https://auth.permesi.com trunk build --release`
- Fallback: `PERMESI_API_HOST` is also supported.
- Default: empty base URL (uses relative `/api/...`).
- CI defaults: production releases and ordinary `main` builds use `https://auth.permesi.com`; other CI refs use `https://auth.permesi.dev`. This host is also the backend's OIDC issuer (`PERMESI_OIDC_ISSUER`), so the console session and `/authorize` share one host-only session cookie. The GitHub Actions variable `PERMESI_API_BASE_URL`, if set, overrides both defaults.
- The OPAQUE server identifier defaults to `auth.permesi.com` for production CI builds and `auth.permesi.dev` for development CI builds. If set, the shared `PERMESI_OPAQUE_SERVER_ID` override must match the backend's configured identity in both environments.

## Runtime config (optional)

The UI can override build-time config by loading `public/config.js`, which sets `window.PERMESI_CONFIG`.
This keeps the build static but lets deployers change endpoints and client IDs without rebuilding.
All values are public, so never store secrets in this file.

The container image (`apps/web/Dockerfile`) serves the built assets with nginx using a production cache profile:
`config.js` and `index.html` are `no-store`, while fingerprinted assets (`*.wasm`, `*.js`, `*.css`) are served with
long-lived immutable caching headers. The `security-headers.conf` snippet sets
`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and `Permissions-Policy` on every response; it is
included at server level and re-included in every location that declares its own cache headers, because nginx drops
inherited `add_header` directives from a location that declares any of its own. Static hosts such as Cloudflare Pages
read the same headers from `public/_headers`; change both together.

The image can also serve public keys, `profile.json` and vCard on the web domain by asking the API. Set
`PERMESI_WEB_API_URL` on the container; `profile-proxy.sh` turns it into an nginx rule at startup. See
[profile files on the web domain](../../docs/public-identity.md#profile-files-on-the-web-domain). After changing the
image, run `just web-test-image`.

Release builds also carry a `Content-Security-Policy` in the page, written by the `csp.mjs` Trunk hook. It allows
scripts only from the same host, the one inline script that starts the application, named by its hash, and
`https://challenges.cloudflare.com`, which is also the only host that may be framed. The console loads that script only
when the server asks for the optional [human check](../../docs/human-check.md). Analytics or
other scripts that a host injects into the page are therefore blocked.

## Admission token configuration

- Token host: `PERMESI_TOKEN_BASE_URL=https://genesis.permesi.com`.
- Client ID: `PERMESI_CLIENT_ID=<uuid>` (required to mint `/token`).
- These values are compile-time (`option_env!`). Set them before `trunk build`.
- `PERMESI_CLIENT_ID` is public (embedded in the WASM). Store it as a GitHub Actions **Variable**, not a Secret. Each environment has its own ID, registered only in its own Genesis: `PERMESI_CLIENT_ID` for `permesi.com` (`main` and releases) and `PERMESI_CLIENT_ID_DEV` for `permesi.dev` (`develop`). CI refuses to build these without a valid one; other branches use the all-zeros test ID.
- CI defaults: production releases and ordinary `main` builds use `https://genesis.permesi.com`; other CI refs use `https://genesis.permesi.dev`. The GitHub Actions variable `PERMESI_TOKEN_BASE_URL`, if set, overrides both defaults.

## Styling

Tailwind v4 is built via Node in `apps/web/` (`npm install`, then `npm run css:watch` or `npm run css:build`).
Trunk consumes the generated `apps/web/assets/app.gen.css` (no Node at runtime).
The entry file (`assets/app.css`) declares explicit `@source` globs so `.rs` templates are scanned.
Avoid dynamic Tailwind class construction so content scanning stays deterministic.
PostCSS config (`apps/web/postcss.config.cjs`) is provided for tooling parity.

## Authorization login resume

The existing login/MFA flow accepts an opaque `oauth_request` UUID and nonauthoritative
`oauth_expires` cleanup hint on `/login`. Expiry or navigation outside that flow clears
both; a later console login cannot silently resume an abandoned request. The auth provider
retains no authority in tab-local session storage and returns
to the configured API's `/authorize/resume` after a full session exists (without letting
layout guards hijack the transition to `/account`). Enrollment and
recovery-driven re-enrollment wait for “I've saved my codes - Continue” before navigation;
without a valid pending request, completion goes to the Personal Account overview (`/account`). Scopes, tenant,
redirect, nonce and PKCE state remain in PostgreSQL and are protected by the API's
host-only HttpOnly binding cookie; browser state confers no authority. Deploy the Web
API base URL against the same HTTPS issuer origin. Minimal consent is rendered by
the backend, with read-only registry descriptions and Allow/Cancel. Users can review
and revoke their saved grants under Connected apps; broader administrator grant
management is tracked in [the grant administration issue](https://github.com/permesi/permesi/issues/45).

`just web-test-browser` runs both the compiled console/login-resume fixtures and
a real Chromium consent flow against an isolated PostgreSQL-backed authorization
handler. The latter uses distinct trusted loopback HTTP origins for issuer and client, without any
production TLS override or external client callback, and validates the actual secure
binding cookie, read-only consent, rejected scope injection, single-use form and
exact cross-origin code/state/cancel redirects for IPv4 and IPv6 loopback clients.
