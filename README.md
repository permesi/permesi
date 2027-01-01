# Permesi

**Permesi — One door to your apps.**

Open-source, privacy-first digital identity platform combining a first-class OpenID Connect (OIDC) identity provider, optional public profiles, and a universal avatar service.

Permesi is a prototype. APIs, configuration, and database schemas can change
as the design evolves. Use the local stack or a disposable deployment for testing.

[![Test & Build](https://github.com/permesi/permesi/actions/workflows/build.yml/badge.svg)](https://github.com/permesi/permesi/actions/workflows/build.yml)
[![Security Audit](https://github.com/permesi/permesi/actions/workflows/security-audit.yml/badge.svg)](https://github.com/permesi/permesi/actions/workflows/security-audit.yml)
[![codecov](https://codecov.io/gh/permesi/permesi/graph/badge.svg?token=ODC4S2YHPF)](https://codecov.io/gh/permesi/permesi)
[![Latest Release](https://img.shields.io/github/v/release/permesi/permesi)](https://github.com/permesi/permesi/releases)
[![API Docs](https://img.shields.io/badge/API-Docs-blue)](https://permesi.github.io/permesi/)
[![License](https://img.shields.io/github/license/permesi/permesi)](LICENSE)

![Permesi — Admission at the edge. Identity in the core.](docs/diagrams/permesi-overview.svg)

> **Documentation:** Browse the full **[Documentation Index](docs/README.md)** for system architecture, authentication, OAuth 2.0 / OIDC, database hardening, governance, and CI guides. For a fresh deployment rehearsal, see [SETUP.md](SETUP.md).

## Architecture

Permesi uses a **split-trust architecture** backed by **PostgreSQL 19** and **OpenBao 2.7** to isolate public edge traffic from core identity logic while keeping all service replicas stateless.

- **`genesis` (Edge Admission Mint):** Accepts public admission requests, persists short-term audit metadata in partitioned PostgreSQL tables, signs short-lived PASETO `v4.public` (Ed25519) admission/zero tokens via OpenBao Transit, and publishes its PASERK public keyset for inspection at `GET /paserk.json`.
- **`permesi` (Core IAM & OIDC Authority):** Verifies Genesis tokens **locally** using approved keys and the withdrawal floor from the core OpenBao KV record `admission-authority`, and manages OPAQUE password auth, discoverable passkeys/MFA, applications, and OAuth 2.0 / OIDC protocol flows using shared PostgreSQL state across replicas.
- **`apps/web` (Web Console):** Static client-side-rendered (CSR) Leptos WebAssembly admin console built with Trunk and Tailwind CSS.

See [System Architecture](docs/architecture.md) for trust boundaries, cryptography, multi-replica authentication flows, and authority separation.

## Capabilities

### Implemented

- **Public Identity & Universal Avatars:** Optional, privacy-by-default public identity cards (`/{public_id}` with an optional `/{username}` alias, `profile.json`, RFC 6350 `vcard`) and unauthenticated Gravatar-alternative avatar delivery (`/a/{public_id}?s=64|128|256|512&d=initials|identicon|404`) with bounded revalidated caching, EXIF stripping, username rename quarantine, and self-hosted PostgreSQL or S3-compatible SigV4 object storage ([public identity guide](docs/public-identity.md), [brand & visual identity](docs/branding.md)).
- **Authentication & Registration:** Client-side OPAQUE signup/login/reauthentication and discoverable WebAuthn passkeys backed by AEAD-sealed shared PostgreSQL exchanges ([OPAQUE](docs/opaque-exchanges.md), [WebAuthn](docs/webauthn-exchanges.md)), TOTP/security-key/recovery MFA with recency checks and terminal challenge lockouts ([MFA lifecycle](docs/mfa-lifecycle.md)), signup admission modes and TLS SMTP/outbox delivery ([registration security](docs/registration-security.md)), shared IP/account/pending-state quotas ([authentication operations](docs/authentication-operations.md)), and sign-in with Google, Microsoft, GitHub, GitLab, Discord, another Permesi or any OpenID Connect server for accounts that connected one ([sign-in providers](docs/sign-in-providers.md)).
- **Applications:** Managed by platform operators, each with an access rule (everyone, or only assigned people, with individual exceptions), its own token audience, several OAuth clients and its own scopes ([applications](docs/applications.md)).
- **OAuth 2.0 & OIDC:** Application-owned public/confidential clients, exact redirect allow-lists, `<resource>:<action>` API scopes and immutable OIDC scopes, confidential-client Argon2id secret rotation, Authorization Code + S256 PKCE with consent per application, transactional `POST /token` with OpenBao-signed RS256 access (`at+jwt`) and ID tokens, `/.well-known/jwks.json` with OIDC and RFC 8414 discovery, rotating refresh-token families with reuse revocation, `POST /revoke`, `POST /introspect`, `GET`/`POST /userinfo`, back-channel logout messages, and user Connected apps grant revocation ([ending access](docs/ending-access.md), [OAuth foundation](docs/oauth-foundation.md), [token exchange](docs/oauth-token-exchange.md), [refresh tokens](docs/oauth-refresh-tokens.md)).
- **Platform Governance & Security:** Auditable account suspension/reactivation ([account containment](docs/account-containment.md)), a one-time link for the first operator and a two-operator designation lifecycle ([operator designation](docs/operator-designation.md)), account deletion by its owner ([account deletion](docs/account-deletion.md)), and non-superuser PostgreSQL ownership with least-privilege runtime grants ([database hardening](docs/database-hardening.md)).

### Planned

The [controlled beta tracker](https://github.com/permesi/permesi/issues/22) defines what needs to pass before inviting
beta users. Browse [open issues](https://github.com/permesi/permesi/issues) for stabilization work and future designs.

## Workspace Layout

This repository is a Rust workspace (2024 edition) with a single shared version across crates:

- `services/permesi`: Core IAM / OIDC service ([README](services/permesi/README.md))
- `services/genesis`: Edge admission token mint ([README](services/genesis/README.md))
- `apps/web`: Leptos CSR web console ([README](apps/web/README.md))
- `crates/admission_token`: Shared PASETO / PASERK admission token contract and sign/verify helpers
- `crates/openbao_client`: Shared OpenBao HTTP/Unix/Kubernetes client and lease renewal
- `crates/service_utils`: Shared error envelopes, request IDs, shutdown draining, and transaction startup helpers
- `crates/test_support`: Disposable PostgreSQL 19 and OpenBao 2.7 integration test fixtures
- `tools/oauth_scenario`: Standalone multi-replica OAuth/HA integration runner ([docs](docs/oauth-scenarios.md))

SQL schemas and bootstrap scripts live in `db/sql/` ([README](db/sql/README.md)); OpenBao OpenTofu provisioning lives in `openbao/contrib/opentofu/` ([README](openbao/contrib/opentofu/README.md)); OpenAPI contracts live in `docs/openapi/`.

## Quick Start (Full Local Stack)

### Prerequisites

- Install Git, `zsh`, rootless Podman, `jq`, `curl`, and a C compiler and linker from your host package manager. `tmux` is an optional fallback for Herdr.
- [Install mise](https://mise.jdx.dev/installing-mise.html) and [activate it in your shell](https://mise.jdx.dev/getting-started.html#_4-activate-mise) if you haven't already. The repo's [`mise.toml`](mise.toml) supplies Rust, Node.js, `cargo-watch`, `just`, `rg`, Herdr, OpenTofu, OpenBao, `mkcert`, and the other project CLI tools.

Mise keeps installed tools in your user directory. Inside the checkout, the project's version wins for any tool also defined in `~/.config/mise/config.toml`. Other global tools are still available. Run `mise config ls` from the checkout to see which configs apply. For a one-off check without shell activation, use `mise exec -- just doctor`.

```bash
# 1. Clone the repository
git clone https://github.com/permesi/permesi.git
cd permesi

# 2. Install the project tools and prepare Rust's WebAssembly target and Trunk
mise trust
mise install
just web-setup

# 3. Check the host: tools, ports, name resolution, network, and OpenBao state
just doctor

# 4. Allow binding to privileged port 443 on Linux for local HAProxy,
#    or skip this step by setting: export PERMESI_HTTPS_PORT=8443
just haproxy-sysctl

# 5. Start the local stack (Postgres, OpenBao, Mailpit, RustFS, Jaeger, HAProxy) and generate .envrc
just start

# 6. (Optional) Launch Firefox Developer Edition with an isolated profile trusting local mkcert
just firefox
```

On a fresh start, `just start` creates or replaces `.envrc` in the checkout with the local service settings, OpenBao credentials, and `PERMESI_OPERATOR_TOKEN`. Keep this file private. The service recipes load it automatically.

**Local endpoints** (use `PERMESI_HTTPS_PORT` for the HTTPS endpoints if you configured a port other than `443`):

- **Web Console:** `https://permesi.localhost`
- **Permesi API:** `https://auth.permesi.localhost/health`
- **Genesis API:** `https://genesis.permesi.localhost/health`
- **Mailpit UI:** `http://127.0.0.1:8025`
- **RustFS S3 API (avatars):** `http://127.0.0.1:9000` (bucket `permesi-avatars`, loopback-only)
- **Jaeger Tracing UI:** `http://localhost:16686`
- **OpenBao UI:** `http://localhost:8200`

### Register and claim the first platform operator

`just start` launches a private, capture-only Mailpit container and configures Permesi to send development mail to it over loopback SMTP (`127.0.0.1:1025`). Run `just status` to check that Mailpit and the services are ready.

The startup check recognizes both ways Podman reports the default Mailpit entrypoint with no arguments. Reusing a container also requires it to belong to this checkout and match the capture-only settings.

1. Open `/signup` on the web console and select **Create account** with a synthetic address such as `operator@example.test`. The default Mailpit setup accepts signup addresses only at the exact domains `example.test` and `permesi.test`. Other domains return `403 Registration not available`.
2. Open Mailpit and find the verification message for that address. You can also open the message with `just signup-verify-url operator@example.test`. Follow the link in the same browser profile that started signup and select **Verify email**.
3. Sign in to the web console with the verified account and select **Set up administration** on the account page. It appears while the server has no operator and opens `/console/admin/claim`.
4. Copy the value of `PERMESI_OPERATOR_TOKEN` from your local `.envrc` into **OpenBao token** and select **Bootstrap operator**. If the token has expired, mint a fresh one with `just operator-token` in a private terminal. When the claim succeeds, select **Go Admin**.

Bootstrap is available until the first platform operator is assigned. On later visits, use **Elevate** with a valid operator token to start a temporary admin session. See [Initial Platform Bootstrap](SETUP.md#7-initial-platform-bootstrap) for deployed environments.

### Local Development Notes

- `just doctor` and `just status` show a green ✓ for passing checks and a red ✗ for failures in color terminals. Set `NO_COLOR=1` for plain output.
- **Transport:** `just start` runs HAProxy with mkcert TLS termination and forwards to `genesis` (`:8000`) and `permesi` (`:8001`) over OpenBao-issued TLS (matching production/Kubernetes) and to the local Trunk `web` dev server (`:8081`) over HTTP. `just start-socket` is an opt-in same-host alternative using Unix domain sockets under `.tmp/` (not portable across pods/hosts).
- **Multiplexer:** `just start` opens panes in a `permesi-dev` Herdr workspace and falls back to a `tmux` session named `permesi`. Override with `PERMESI_MUX=herdr|tmux|none` (`none` starts only infra and prints service commands) or `PERMESI_NO_ATTACH=1`. Re-attach with `just attach`, inspect output with `just logs [genesis|permesi|web]`, or start infra alone with `just infra` followed by `just genesis`, `just permesi`, and `just web` in your own terminals.
- Trunk reloads the console after a successful rebuild or when its live-reload WebSocket reconnects. The local proxy gives that WebSocket a one-hour idle timeout. With the dev stack running, check that it stays open past the HTTP idle timeout with `NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem" node scripts/test-dev-websocket.mjs`. Pass the console HTTPS origin as the first argument if using a custom port.
- **Host binding & ports:** `PERMESI_BIND_ADDR` (default `127.0.0.1`) controls where infra containers publish ports. **Do not set `PERMESI_BIND_ADDR=0.0.0.0` on an untrusted network:** local PostgreSQL runs with `POSTGRES_HOST_AUTH_METHOD=trust` (passwordless `postgres` superuser) and `openbao/keys.json` holds the OpenBao root token; use the SSH tunnel in [Remote VM Development](#remote-vm-development) instead. `PERMESI_HTTPS_PORT` (default `443`) controls the browser-facing HAProxy port and is propagated into `.envrc`, CORS, and passkey origins. On shared or cloud hosts, keep the host firewall closed to everything except SSH, because the dev `genesis`, `permesi`, and `trunk` processes bind all interfaces so HAProxy can reach them via `host.containers.internal`.
- **Isolated browser helper:** `just firefox-install` installs Firefox Developer Edition under `~/.local/opt`. `just firefox` launches an isolated `dev` profile, imports the laptop's mkcert public CA into it, and opens tabs for the console, API health, Jaeger, OpenBao, and Mailpit. On Fedora Atomic, run `sudo rpm-ostree install nss-tools` and reboot to make `certutil` available for the CA import. Set `TRUST_MKCERT_CA=0` to skip the import and `PERMESI_HTTPS_PORT=443` if the stack uses port `443` instead of `8443`.
- **Database connection:** Run `PGSERVICEFILE="$PWD/.pg_service.conf" psql service=permesi-dev` from the repo root.
- **Local database bootstrap:** `just postgres` creates two distinct dev-only owner passwords for a fresh cluster in the checkout's mode-0600 `db/data/19.pgpass`. Keep that file with the cluster: `just db-bootstrap` and `just openbao-tofu-apply` reuse it, and a cluster without its owner file is not adopted or reset. The dev bootstrap explicitly seeds the test client used by the local web and `just genesis-token`; the canonical SQL does not seed it. This does not change the local container's trust authentication or provide production credentials.
- **Container network & cleanup:** Dev containers run on the dedicated `permesi-net` (`172.31.20.0/24`) network (override with `PERMESI_NET` / `PERMESI_SUBNET`). Integration tests use isolated `permesi-test-*` networks; `just test-clean` (also invoked by `just stop`) removes **every** `permesi-test-*` container and network owned by your Podman user, so do not run it while tests in any Permesi checkout are active.

### Common Development Recipes

| Recipe | Purpose |
| --- | --- |
| `just status` | Read-only health check across containers, PostgreSQL 19, OpenBao, Mailpit, RustFS, and both services |
| `just rustfs` / `just rustfs-reset` | Start local RustFS avatar object storage or wipe its `permesi-rustfs-data` volume |
| `just signup-verify-url recipient` | Open the newest verification email for a synthetic development address (for example `person@example.test`) in the local, private Mailpit UI. It reads no outbox database and prints no verification link |
| `just operator-token` | Mint a fresh OpenBao token with the `permesi-operators` policy |
| `just db-bootstrap` / `just db-verify` | Reapply canonical SQL bootstrap, which refuses a database with an older schema, and verify constraints |
| `just db-upgrade` | Upgrade both databases to the schema of this checkout; stop the services first |
| `just dev-tls-certs` | Refresh 24-hour local OpenBao backend TLS certificates without restarting services |
| `just openapi` / `just openapi-check` | Regenerate `docs/openapi/*.json` or verify byte-for-byte parity |
| `just stop` / `just reset` | Stop the dev stack or wipe local OpenBao data, `db/data/19`, and the RustFS avatar volume |

### Remote VM Development

You can run the full stack on a remote Linux VM while using your laptop's browser at `https://permesi.localhost:8443`. The laptop only needs a checkout of this repo, `mkcert`, and SSH; the laptop's mkcert CA private key never leaves the laptop.

On the VM (once):

```bash
# Install zsh, rootless podman, jq, and curl from OS packages; install remaining tools via mise
mise trust && mise install
loginctl enable-linger "$USER"
git clone https://github.com/permesi/permesi.git ~/permesi
cd ~/permesi && just doctor
```

On the laptop:

```bash
export PERMESI_HTTPS_PORT=8443     # set the same port on the VM (e.g. ~/.zshenv)
scripts/dev-remote --start user@vm    # push leaf cert + public CA, forward ports, start session
scripts/dev-remote --stop user@vm     # close the SSH tunnel; remote services keep running
```

`just remote-start <vm> [remote-repo-path]` wraps this flow (defaulting to port `8443` and `~/permesi`). Disable automatic IDE port forwarding (such as `"remote.autoForwardPorts": false` in VS Code) so CORS and passkey origins stay on the exact forwarded port.

The Jaeger, OpenBao and Mailpit pages are forwarded too, on your laptop's loopback only. Open captured mail at `http://localhost:8025`. If your laptop already uses one of these ports, the script says so and leaves that page out; `scripts/dev-remote --no-ui` leaves out all three.

## OpenBao Dependency

OpenBao is required in production for both `genesis` and `permesi` (dynamic database credentials, Transit signing/encryption, KV v2 OPAQUE seed and MFA pepper, and internal PKI). Running without OpenBao is not supported.

Supported connectivity modes (`PERMESI_OPENBAO_URL` / `GENESIS_OPENBAO_URL`):

1. **Agent Mode (recommended):** Unix socket path (`/run/openbao/proxy.sock` or `unix:///run/openbao/proxy.sock`) to an OpenBao Agent `api_proxy` configured with `use_auto_auth_token = true`. No AppRole credentials are required. *(Note: OpenBao 2.7 logs that `api_proxy` is migrating from `bao agent` to `bao proxy`; review sidecar config when upgrading.)*
2. **TCP AppRole Mode:** `https://...` with `--openbao-role-id` and `--openbao-secret-id` (or single-use `--openbao-wrapped-token`).
3. **Native Kubernetes Mode (opt-in):** `--openbao-auth-method kubernetes` with `--openbao-kubernetes-role` and a projected ServiceAccount token.

See [openbao/README.md](openbao/README.md#production-readiness-checklist) and [SETUP.md](SETUP.md) for OpenTofu provisioning, production HA readiness, and lease renewal behavior.

## Build, Testing & Containers

### Building

```bash
cargo build -p permesi
cargo build -p genesis
cargo build -p permesi --features telemetry   # enables OTLP trace export (default off)
```

OTLP trace export is behind the default-off `telemetry` Cargo feature; container images, release artifacts, and `just` dev recipes enable it. When enabled, traces export only if `OTEL_EXPORTER_OTLP_ENDPOINT` is set (local dev points to Jaeger at `http://localhost:4317`).

For the web console:

```bash
just web         # Tailwind watch + Trunk dev server
just web-build   # Production static bundle in apps/web/dist
```

The web build names no server. Each instance puts its addresses and client ID into [`config.js`](apps/web/README.md#settings-of-an-instance). All of them are public; never store secrets there.

### Testing

- **Full local validation:** `just test` (formatting, native & WASM Clippy, release web build, and workspace tests).
- **Browser tests:** `just web-test-browser` builds the console and runs the Chromium fixture suite plus real PostgreSQL authorization, OPAQUE deletion, applications and operator link browser tests (`just web-test-browser-built` reuses an existing build).
- **Isolated multi-replica OAuth & HA scenarios:** On a clean checkout, install the Better Auth fixture's dependencies (Node 24 or later) once with `just oauth-scenario-better-auth-setup` before running the default `full` or `interop` suites. Then run `just oauth-scenario` to launch disposable PostgreSQL 19, OpenBao 2.7, Genesis, 3–5 Permesi replicas, the compiled Web console, and Chromium (`--suite smoke`, `--suite ha`, `--suite token`, `--suite refresh`, `--suite interop --access-token-ttl-seconds 10`, or `--replicas 5 --suite full`). See [docs/oauth-scenarios.md](docs/oauth-scenarios.md).

### Containers & Fresh Database Bootstrap

- **Images:** `just image-permesi`, `just image-genesis`, or `just images` compile static `x86_64-unknown-linux-musl` binaries into `dist-bin/` and package them with Podman (`podman build -f apps/web/Dockerfile -t web:dev .` builds the nginx web image). Dockerfiles copy `dist-bin/<service>` rather than compiling Rust.
- **Database bootstrap:** `db/sql/` is the canonical schema source for both local dev and bare-metal/Kubernetes deployments. Run `db/sql/00_init.sql` unchanged, using the fresh-cluster invocation in [SETUP.md](SETUP.md#3-database-configuration-postgres-19). It needs two explicit, distinct, nonempty owner passwords and loads neither a default credential nor a test client, and nothing in the production bootstrap seeds one automatically. Seeding the test client is an explicit, separate step reserved for disposable development or test databases. [docs/database-hardening.md](docs/database-hardening.md) covers the ownership, reapply and grant notes. Register scheduled maintenance via `db/sql/cron_jobs.sql`.

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) — Development workflow, test gates, commit rules, and release process.
- [AGENTS.md](AGENTS.md) — Mandatory coding, documentation, and security invariants.
- [AI_POLICY.md](AI_POLICY.md) — Policy on AI-assisted contributions and human accountability.
- [Security Policy](.github/SECURITY.md) — Private vulnerability reporting procedure.
