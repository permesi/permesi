# Permesi Documentation

This directory holds the engineering, security, protocol, and operational documentation for Permesi.

## Getting Started

- [Project Overview & Quick Start](../README.md) — Local development stack (`just start`), remote VM workflow, workspace layout, and common commands.
- [Setup & Deployment Guide](../SETUP.md) — Fresh-install order, PostgreSQL and OpenBao provisioning, Helm rehearsal, and first operator bootstrap.
- [Connect Your First App](connect-your-first-app.md) — Creating an application in the console and entering its values in software that supports OpenID Connect.
- [Grafana](grafana.md) — Sign-in to Grafana with roles by e-mail address, an own certificate authority, refresh tokens and what signing out ends.
- [Contributing Guide](../CONTRIBUTING.md) — Development workflow, required checks (`just test`, native/WASM Clippy, OpenAPI drift), commit rules, and release process.
- [Controlled beta tracker](https://github.com/permesi/permesi/issues/22) — Beta goals, acceptance checks, and progress. Browse [open issues](https://github.com/permesi/permesi/issues) for the backlog.

## Architecture & Data Model

- [System Architecture](architecture.md) — Split-trust design (`genesis` edge mint + `permesi` core authority), local PASERK verification, cryptography, multi-replica state, and authority boundaries.
- [Applications](applications.md) — Who can sign in, pausing and deleting, people, API, listings and size limits, console, and the audit log.
- [Ending access](ending-access.md) — For application developers: how long a token counts, asking Permesi whether it still does, what ends it, and being told when it does.
- [Deadlines for Changes to Applications](mutation-deadlines.md) — Configurable handler/lock deadlines and cancellation-safe PostgreSQL transaction startup.
- [A Second Instance on the Same Servers](second-instance.md) — Another Permesi and Genesis on one PostgreSQL cluster and one OpenBao, with its own database names, OpenBao namespace and state, and what the two still share.
- [What an Upgrade Needs From Your Version](upgrade-by-version.md) — What to do besides the [steps of every upgrade](../SETUP.md#upgrading-the-database), for each release since 0.7.0.
- [Backup and Recovery](backup-recovery.md) — What to back up from PostgreSQL and OpenBao, how to restore both on new servers, what to watch, and `just rehearse-recovery`, which proves it.
- [PostgreSQL with Patroni](patroni.md) — Settings of the cluster, HAProxy, the daily cleanup, what happens when the leader changes, and upgrades.
- [Database Ownership & Runtime Authority](database-hardening.md) — Non-superuser service ownership, explicit least-privilege runtime grants, retained authorization history, and rollout requirements.

## Authentication & Identity Lifecycle

- [Public Identity & Universal Avatars](public-identity.md) — Optional public profiles by permanent public ID with an optional username alias (`profile.json`, `vcard`), universal Gravatar-alternative avatars (`/a/{public_id}`), privacy-by-default rules, OIDC `/userinfo` alignment, and PostgreSQL/S3 storage.
- [Brand & Visual Identity](branding.md) — Canonical open-door brand mark geometry, `Permesi — One door to your apps.` messaging, reusable brand components, favicons/social assets, and Lucide `0.456.0` ISC attribution.
- [Shared OPAQUE Exchanges](opaque-exchanges.md) — Cross-replica password login and reauthentication backed by AEAD-sealed PostgreSQL state (`opaque_exchanges`).
- [Shared WebAuthn Ceremonies](webauthn-exchanges.md) — Cross-replica passkey registration/discoverable login and hardware security-key MFA backed by sealed PostgreSQL state (`webauthn_exchanges`).
- [Password & MFA Session Lifecycle](mfa-lifecycle.md) — Atomic session/proof/refresh revocation on password rotation and recovery, factor completion guards, 10-minute recency checks, and primary-login MFA challenge lockouts.
- [Deleting an Account](account-deletion.md) — Who can delete one, what goes, what stays without a name, and for how long.
- [Registration & Verification Security](registration-security.md) — Public/restricted/closed signup admission, reserved-domain denial, atomic pending-only verification, and the sealed durable outbox with verified-TLS SMTP delivery.
- [Sign-in Providers](sign-in-providers.md) — Letting people sign in with an account at Google, Microsoft, GitHub, GitLab, Discord, another Permesi or any OpenID Connect server: setup, rules, errors, what is checked, and how to add a provider
- [Human Check](human-check.md) — Choosing Cloudflare Turnstile or a puzzle in the browser for signup, resend and password reset, and when visitors are asked
- [Authentication Admission & Operations](authentication-operations.md) — Cluster-wide pending-state quotas, per-subject HMAC caps, transport/proxy IP trust, 429/503 responses, outcome tracing, private email delivery metrics, and XChaCha20-Poly1305 key lifetime policy.
- [Metrics](metrics.md) — What Permesi and Genesis report to Prometheus, how to turn it on, and why the port must stay private.
- [Load](load.md) — How many sign-ins and token exchanges one replica does, how to measure it again, and why ten database connections are the default.
- [Sign-in Activity](sign-in-activity.md) — What is recorded for logins, application sign-ins, password resets and revoked access, how growth is bounded, and the 90-day retention of records and IP addresses.
- [Authentication Key Material in Memory](key-material-lifetimes.md) — Ownership, lifetime and wiping of the OPAQUE seed, MFA pepper and TOTP keys in the running process, with proposed hardening.

## OAuth 2.0 & OpenID Connect

- [OAuth/OIDC Foundation](oauth-foundation.md) — Client registrations, exact redirect and `<resource>:<action>` scope policies, Authorization Code + S256 PKCE, OIDC discovery/JWKS, confidential-client credentials, and implemented vs. planned scope.
- [Authorization-Code Token Exchange](oauth-token-exchange.md) — Transactional `POST /token`, RS256 access (`at+jwt`) and ID tokens, `GET`/`POST /userinfo`, OpenBao signing and JWKS refresh, and token rate-limit configuration.
- [Ask for a New Sign-in](step-up.md) — For application developers: `prompt=login` and `max_age`, what counts as a sign-in, and what the application has to check.
- [Machines](machine-identities.md) — A program that writes to your API through a gateway without a person: agent, Envoy Gateway, tenants and how fast access ends.
- [OpenID Connect Conformance](oidc-conformance.md) — Results of the OpenID Foundation's suite, why Permesi doesn't pass the Basic profile, and what is missing.
- [Permesi and RFC 9700](rfc9700.md) — The requirements of the OAuth 2.0 security best practice one by one, whether Permesi meets them, and the tests that show it.
- [Refresh-Token Families & Revocation](oauth-refresh-tokens.md) — Hashed rotating refresh families, reuse-triggered family revocation, `POST /revoke`, absolute/idle lifetimes, and offline JWT revocation boundaries.

## Platform Administration & Governance

- [Account Suspension & Containment](account-containment.md) — Operator account suspension and reactivation, atomic authority retirement, database-clock proof cutoffs, and append-only lifecycle auditing.
- [Platform-Operator Designation](operator-designation.md) — Two-operator request/approval lifecycle, sole-bootstrap exception, immediate disable, and session-bound admin elevation with revision checks.


## Testing, Scenarios & CI

- [Isolated OAuth & HA Scenarios](oauth-scenarios.md) — Disposable multi-replica (`3`–`5`) integration runner (`permesi-oauth-scenario`), 41-case coverage matrix, rolling restarts, replica outages, interoperability fixtures (`openidconnect-rs` and Better Auth), and process recovery.
- [CI, Module Boundaries & Build Provenance](ci-and-testing.md) — Frontend/test module organization, CI job/matrix/cache structure, fixture phase profiling (`just test-fixture-profile`), cached build identity (`just test-build-identity`), and hosted timing reports (`just ci-timings`).

## Component Guides & API Contracts

- [Permesi Service](../services/permesi/README.md) — Core IAM/OIDC CLI flags, OpenBao modes, API conventions, creating an application, and Schemathesis setup.
- [Genesis Service](../services/genesis/README.md) — Edge admission mint CLI flags, `/token` and `/paserk.json` routes, header capture, and daily partition rollover.
- [Web Console](../apps/web/README.md) — Leptos CSR frontend layout, routes, OAuth UI conventions, Tailwind build, and Chromium browser tests.
- [SQL Schemas & Bootstrap](../db/sql/README.md) — Canonical PostgreSQL 19 scripts, bootstrap order, and grant verification queries.
- [OpenBao Operations](../openbao/README.md) — Local dev/persistent OpenBao setup, OpenTofu-provisioned resources, AppRole/Agent/Kubernetes auth, and transit key pruning.
- [OpenBao OpenTofu Module](../openbao/contrib/opentofu/README.md) — Production OpenBao provisioning, encrypted state, PKI/Agent templates, and systemd unit examples.
- [GitHub Actions Workflows](../.github/workflows/README.md) — CI/CD workflow architecture, runner selection, composite actions, and release recovery.
- [Better Auth Interoperability Fixture](../tools/better_auth_interop/README.md) — Isolated Node 24 / Better Auth OIDC test fixture.
- **OpenAPI Specifications**: [permesi.json](openapi/permesi.json) · [genesis.json](openapi/genesis.json) · [Published API Docs (Redoc)](https://permesi.github.io/permesi/)
- **Architecture Diagrams**: Editable [D2](https://d2lang.com/) sources paired with maintained SVG illustrations live in [diagrams/](diagrams/) (use `d2` as a starting point when updating illustrations).
