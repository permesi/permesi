# Permesi Brand & Visual Identity

**Tagline:** `Your identity, everywhere.` (Browser `<title>` / metadata: `Permesi — Your identity, everywhere.`)

Permesi is consolidated under a single brand across personal identity, universal avatars, Sign in with Permesi, and the Developer Console:

- **`permesi.com`** — Production platform and brand.
- **`permesi.dev`** — Development and integration testing environment.

Do not introduce alternative product names (such as Sign.io) or external branding dependencies.

## Canonical Open-Door Brand Mark

The Permesi logo is a minimalist, monochromatic open-door outline derived from the historical Lucide `door-open` icon (`v0.456.0`), maintained independently as a version-controlled SVG asset so upstream icon library updates never alter the Permesi brand.

```svg
<svg xmlns="http://www.w3.org/2000/svg"
     viewBox="0 0 24 24"
     fill="none"
     stroke="currentColor"
     stroke-width="2"
     stroke-linecap="round"
     stroke-linejoin="round">
  <path d="M13 4h3a2 2 0 0 1 2 2v14"/>
  <path d="M2 20h3"/>
  <path d="M13 20h9"/>
  <path d="M10 12v.01"/>
  <path d="M13 4.562v16.157a1 1 0 0 1-1.242.97L5 20V5.562a2 2 0 0 1 1.515-1.94l4-1A2 2 0 0 1 13 4.561Z"/>
</svg>
```

### Geometry & Usage Rules

- Preserve the exact path coordinates, orientation (open door leaf on the left, door frame on the right), rounded stroke caps/joins, and asymmetric perspective.
- Never mirror, rotate, simplify, redraw, or swap the logo for a newer Lucide `door-open` glyph.
- Render monochromatically using `currentColor` on light and dark surfaces without decorative gradients or drop shadows.
- For favicons and app icons on small grids, place the canonical geometry on a high-contrast dark (`#0f172a`) or white (`#ffffff`) rounded container to maintain crisp legibility at 16px and 32px.

## Centralized Components & Assets

### Web Frontend (`apps/web/src/components/ui/brand.rs`)

- `BRAND_TAGLINE` — Concise tagline constant (`"Your identity, everywhere."`) displayed under the wordmark and in public card footers without repeating the brand name.
- `BRAND_PAGE_TITLE` — Full document `<title>` constant (`"Permesi — Your identity, everywhere."`) for standalone browser tabs and metadata.
- `<BrandMark />` — Standalone open-door SVG mark with configurable pixel size and accessible label/decorative mode.
- `<BrandWordmark />` — Horizontal lockup pairing `<BrandMark />` with the `Permesi` wordmark for standalone surfaces without `AppShell`.

#### Visual Hierarchy & Restraint

- Use `<BrandMark />` for brand identity (navigation header, landing hero, standalone cards/consent pages) and semantic Lucide icons (`log-in`, `user-round-plus`, `globe`, etc.) for user actions and empty-state illustrations.
- Do not repeat `<BrandWordmark />` inside cards already framed by `AppShell` (such as `/login`, `/signup`, or authenticated `/404`).
- On Permesi's own landing page, use **Sign in** and **Create account** with semantic Lucide icons (`log-in`, `user-round-plus`). Reserve the branded **Sign in with Permesi** button for third-party application integrations and developer documentation.

### Third-Party "Sign in with Permesi" Button

Third-party applications integrating Permesi as an OIDC identity provider should render a monochromatic button combining the canonical open-door SVG mark with the label **Sign in with Permesi**:

```html
<a
  href="/auth/permesi"
  style="display:inline-flex;align-items:center;gap:10px;padding:10px 16px;border-radius:12px;background:#111827;color:#ffffff;font:600 14px/1 system-ui,sans-serif;text-decoration:none"
>
  <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24"
       fill="none" stroke="currentColor" stroke-width="2"
       stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M13 4h3a2 2 0 0 1 2 2v14"/>
    <path d="M2 20h3"/>
    <path d="M13 20h9"/>
    <path d="M10 12v.01"/>
    <path d="M13 4.562v16.157a1 1 0 0 1-1.242.97L5 20V5.562a2 2 0 0 1 1.515-1.94l4-1A2 2 0 0 1 13 4.561Z"/>
  </svg>
  <span>Sign in with Permesi</span>
</a>
```

### Backend Server-Rendered Pages

- `services/permesi/src/api/handlers/authorize.rs` defines `BRAND_MARK_SVG` with the exact canonical SVG paths and shares it across OAuth consent pages, unavailable notices, and server-rendered public profile cards (`/u/{username}`).

### Static & Documentation Assets

| Asset | Purpose |
| --- | --- |
| `apps/web/public/logo.svg` | Canonical standalone SVG mark (`currentColor`). |
| `apps/web/public/favicon.svg` | Adaptive light/dark SVG browser favicon (`prefers-color-scheme`). |
| `apps/web/public/favicon.ico` | Multi-resolution (`16×16`, `32×32`) ICO fallback favicon. |
| `apps/web/public/icons/apple-touch-icon.png` | `180×180` iOS / Safari touch icon. |
| `apps/web/public/icons/icon-192.png` / `icon-512.png` | Web App Manifest (`manifest.webmanifest`) icons. |
| `apps/web/public/og-image.png` | `1200×630` Open Graph / Twitter social sharing card. |
| `docs/redoc/logo.svg` | API documentation header mark. |

## Upstream License & Attribution

The canonical Permesi open-door mark geometry originates from the `door-open.svg` icon in [Lucide Icons v0.456.0](https://github.com/lucide-icons/lucide/blob/0.456.0/icons/door-open.svg), licensed under the **ISC License**:

> Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
>
> Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.
