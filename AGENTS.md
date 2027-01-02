# AGENTS.md

These guidelines are mandatory for contributors and for any AI coding agent operating in this repository. The goal is to land changes safely, keep security invariants intact, and keep the workspace consistent over time.

## Agent Contract (Read First)
- Follow this file strictly. If a request conflicts with these rules, explain the conflict and propose a compliant alternative.
- Keep diffs minimal: do not refactor, rename, reorder, or “clean up” unrelated code.
- Do not change authentication, authorization, token semantics, or trust boundaries unless explicitly requested.
- Do not weaken validation, scope checks, rate/risk controls, TLS verification, or logging hygiene.
- If you are unsure about an invariant, prefer asking for context or leaving behavior unchanged with a clear note.
- Do not hardcode configuration values. All runtime config for `permesi` and `genesis` must be defined in
  `services/permesi/src/cli/commands/mod.rs` or `services/genesis/src/cli/commands/mod.rs`, validated by clap,
  and then filtered/validated again in the corresponding `services/*/src/cli/dispatch/mod.rs`.

## Project Structure & Module Organization
- Workspace members:
  - `services/permesi`: core IAM/OIDC
  - `services/genesis`: edge admission mint
  - `crates/admission_token`: shared contract + helpers
  - `crates/openbao_client`: shared OpenBao connectivity
  - `crates/service_utils`: shared service utilities
  - `crates/test_support`: local integration fixtures
  - `apps/web`: Leptos CSR frontend
  - `tools/oauth_scenario`: isolated OAuth integration runner
- Workspace releases use a single shared version via `[workspace.package]`; tags apply to the full workspace state.
- API artifacts live in `docs/openapi/*.json`; diagrams sit in `docs/diagrams/` (D2 sources with rendered SVGs).
- Each service keeps code under `src/` with `bin/` entrypoints, `cli/` utilities, and `openbao/` helpers.
- SQL/schema assets live in `db/sql/`.
- Frontend assets live under `apps/web` with `Trunk.toml` and `public/`; build output is static `dist/` (Cloudflare Pages).

## Documentation Requirements
Documentation is mandatory. Code that changes behavior or flow without corresponding documentation updates is incomplete.

Style:
- Prefer D2 source with a rendered SVG for diagrams under `docs/diagrams/`. Use Mermaid when D2 is impractical.
- Use concise paragraphs for explanations and numbered steps for procedures.
- Do not use checklist-style labels repeated on every item (for example, repeated "Purpose / Context / Rationale / Security / ...").

Module-level docs (`//!`):
- Document every externally reachable Rust library module, including the crate root.
- Must describe the end-to-end flow and responsibilities.
- Must explain why the design exists (trade-offs, constraints, invariants).
- Must highlight security/trust boundaries where relevant.
- For protocol or multi-step flows, include a short "Flow Overview" section.

Item-level docs (`///`):
- Document externally reachable Rust library items. Open with a short summary sentence.
- Concise by default (1–5 lines).
- Focus on non-obvious behavior, invariants, and side effects.
- Expand only when the item is security-critical, protocol-related, or correctness-sensitive.
- Avoid duplication: do not restate module-level rationale on every struct or function.
- When you add or substantially change a function, add a short `///` doc comment describing intent, key invariants, and any authorization or data-exposure behavior.

Detailed item docs are required for:
- Cryptography and token handling
- Authentication/authorization transitions and role/scope decisions
- Protocol state machines or multi-step flows
- Parsing/validation/fallback precedence and unsafe assumptions

Authorization helper rule:
- Functions like `can_*`, `is_*`, `*_allowed`, `*_authorized` are access-control decisions.
- They must be side-effect free.
- Their docs must state what they authorize and which roles/scopes/claims are required.
- Never trust client-provided roles/permissions; enforce scope server-side based on verified tokens and server data.

## Build, Test, and Development Commands
- Build: `cargo build -p permesi` / `cargo build -p genesis`
- Telemetry: OTLP trace export is behind the default-off `telemetry` Cargo feature. Container images, release artifacts, and the `just` dev recipes build with `--features telemetry`; keep both the default and `--all-features` builds compiling and tested.
- Frontend: `just web` / `just web-build` / `just web-check`
- Dev: `just start` (starts infra + services in a `permesi-dev` Herdr workspace, falling back to a `tmux` session named `permesi`; `PERMESI_MUX` forces a choice; backends run over HTTPS/TLS, matching production/k8s). `just infra` starts only the infra for running services in your own terminals, `just attach` reattaches, and `just logs <service>` reads a pane without attaching. Use `just start-socket` for the opt-in same-host Unix-socket flow. Run `just doctor` on a new host; for a stack on a remote VM, `scripts/dev-remote --start <vm>` (run on the laptop) pushes a laptop-issued TLS cert, forwards `PERMESI_HTTPS_PORT` and starts the session.
- Just entrypoint is `.justfile`; recipe modules are split under `.justfiles/*.just` and imported from `.justfile`.
- Local mail: `just mailpit` starts the private capture-only sink (never part of a production package); `just signup-verify-url <recipient>` opens the newest verification message for an exact synthetic recipient in its UI and does not print the link. Delivery and link rules are in `docs/registration-security.md`.
- Tests: `cargo test --locked --workspace` and `cargo test --locked --workspace --all-features`.
  Use the fixture setup in [CI and testing](docs/ci-and-testing.md) for suites that depend on services.
- Lint/format gates (run after any change):
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --all-targets --all-features -- -D warnings`
  - `cargo clippy --locked -p permesi_web --target wasm32-unknown-unknown --all-targets --all-features -- -D warnings` (install the target with `just web-setup`)

OpenAPI regeneration:
- `just openapi` regenerates both service artifacts; use `just openapi-permesi` or `just openapi-genesis` for one service.

Container builds (local):
- `just image-permesi` / `just image-genesis` (or `just images`) build the musl binaries into `dist-bin/`, then the images with podman; the service Dockerfiles copy `dist-bin/<service>` and do not compile.

## Database Inspection (psql)
- Connect: `podman exec -it postgres-permesi psql -U postgres -d permesi`
- List tables: `\dt`
- List enums: `\dT+`
- Describe table: `\d users`

## Coding Style & Naming Conventions
- Rust 2024 edition; defaults to `rustfmt`.
- Use native `async fn` in traits (stable since Rust 1.75); do not add or use the `async-trait` crate. When dynamic dispatch would make a native async trait object-unsafe, prefer a concrete type or enum when practical.
- Clippy is strict (`all` and `pedantic` are denied). Follow the workspace prohibitions on production `unwrap`, `expect`, and explicit panics. Use `?` and typed errors.
- Do not add `#[allow(...)]` in production code; only acceptable inside test modules when needed.
- Prefer safe Rust. When `unsafe` is necessary, explain why and put a `// SAFETY:` comment by each block or impl stating how its safety requirements are met. Document caller obligations in a `# Safety` section on unsafe functions and traits.
- File/module names `snake_case`; types `UpperCamelCase`; constants `SCREAMING_SNAKE_CASE`.
- Keep functions small; prefer explicit structs over loose maps; use builder-style constructors for configs where appropriate.
- Give each public API item one canonical path. Prefer a named enum when a public `bool` parameter would hide a mode or policy choice.
- Keep production modules and test suites focused on one responsibility. Routes compose views; ceremony, persistence and authorization logic stay in their existing owning layers. Split mixed responsibilities when touching large modules, preserving behavior and visibility boundaries.
- Use file size as a review signal for mixed responsibilities. `python3 scripts/check-file-sizes.py` refuses new Rust files over 500 lines of code (inline tests at the end not counted) or 800 lines of tests, and growth of the listed ones by more than five percent. Split by subject, never only to get below a number; a file with one subject may be long, with the reason in `scripts/file-sizes.txt`. Extract a crate only when it has an independent purpose and a clear dependency boundary. Avoid unnecessary wrappers or tiny files, and do not suppress complexity or line-count lints to accommodate growing components.
- Move code and change behavior in separate commits.
- When security rules must exist twice, for example in SQL and Rust, add a test that fails when they differ.
- Group imports from the same crate/namespace (e.g., `use std::{...};`) rather than many single-line imports.

## Frontend UX Conventions
- Clickable text or icon-only controls must include `cursor-pointer` and a visible hover state so users get a clear affordance.

## Testing Guidelines
- Keep unit tests next to the code in `#[cfg(test)]` modules. Use integration or browser tests for behavior that depends on the real entry point or crosses a service boundary.
- Name tests `<unit>_<behavior>` (e.g., `admission_token_rejects_expired()`).
- Cover edge cases around token validation (`exp`, `aud`, `iss`), PASERK keyset loading, and rate/risk controls.
- Add a regression test with every bug fix. Verify that it fails on the old behavior and passes with the fix. Assert an observable outcome or invariant independently of the implementation.
- For durable workflows, exercise retry, restart recovery, and concurrent ownership where they can affect committed state.
- For security-sensitive changes, cover relevant malformed, missing, expired, replayed, mismatched, unauthorized and cross-application inputs. Assert the actual rejection and unchanged protected state; a skipped dependency, empty test filter or setup failure does not establish security coverage.

## OpenBao Bootstrap (OpenTofu)
- OpenBao bootstrap (policies, AppRole roles, transit keys, database engine) lives in `openbao/contrib/opentofu`, applied with OpenTofu (`tofu`, see `openbao/contrib/opentofu/README.md`).
- OpenTofu state (`.terraform/`, `terraform.tfstate*`, `terraform.tfvars`; OpenTofu keeps these names) is local-only, encrypted with an OpenBao Transit key, and must remain untracked. The provider lock file `.terraform.lock.hcl` is tracked; init with `-lockfile=readonly`.
- Run `just openbao-tofu-test` after changing the module, and `just openbao-tofu-test-live` when the change affects what gets provisioned.

## OpenBao Connectivity & Authentication
- `--openbao-url` (or `PERMESI_OPENBAO_URL` / `GENESIS_OPENBAO_URL`) selects the transport:
  - **TCP Mode**: Starts with `http://` or `https://`. Plain `http://` is refused unless the host is loopback or `--openbao-allow-insecure-http` is set. TCP defaults to AppRole. Use `--openbao-role-id` with either `--openbao-secret-id` or `--openbao-wrapped-token`.
  - **Agent Mode**: Starts with `/` or `unix://`. Points to an OpenBao Agent `api_proxy` socket. No role/secret IDs required; the app delegates authentication and renewals to the Agent (which must be configured with `use_auto_auth_token = true`).
- Native Kubernetes login uses an HTTPS OpenBao origin, `--openbao-auth-method kubernetes`, a configured `--openbao-kubernetes-role`, and a projected service-account token. Omit AppRole inputs. See the [OpenBao guide](openbao/README.md#native-kubernetes-authentication).
- Wrapped tokens provided via `--openbao-wrapped-token` are unwrapped into a `secret_id` before login (TCP mode only).

## Commit & Pull Request Guidelines
- Use short, plain imperative commit subjects. Never use conventional prefixes such as `feat:`, `chore:`, `fix:`, `docs:` or scoped variants.
- PRs should state problem, approach, and impact; link issues when available.
- Include evidence of validation (commands run, screenshots/logs for CLI output if relevant) and note OpenAPI or SQL updates.
- Report passed, failed, skipped, and blocked checks separately. For CI changes, confirm the required checks still run on pull requests.
- For read-only audits, run builds and fixtures in a disposable checkout at the audited commit.
- Keep diffs minimal; update docs when behavior or endpoints change.
- During prototyping, document the current requirements and behavior in the relevant guide. Maintainers will add the changelog when preparing 0.7.0.

## Security & Configuration Tips
- Never commit secrets or tokens; keep PASERK/telemetry credentials in env vars or your secret manager.
- Do not log secrets, tokens, passwords, or verification links.
- Prefer `rustls` defaults; do not disable TLS verification.
- Admission token verification is offline—do not add cross-service calls on the hot path without discussion.
- Container runtime policy: use `podman`, not `docker`, for local images/containers.

## Security Engineering / Daybreak

This repository and its associated owned development/test infrastructure are authorized targets for defensive security analysis. When available on the approved Codex identity and product surface, Daybreak Blue may be enabled for security development, review, testing and defensive analysis. Make full use of that capability: authentication, authorization, tokens, cryptography, protocols and attack-resistant behavior are legitimate engineering subjects. Verify availability rather than claiming unconfirmed access; Daybreak does not replace existing tool permissions or environment controls. Authorization is limited to Permesi and its owned/test infrastructure, never unrelated third-party systems without explicit authorization.

For a security-sensitive change, evaluate relevant security properties as well as functional behavior. Select checks based on the changed code, not a mechanical checklist. Consider authentication and session management; authorization, scopes versus internal permissions, RBAC, application and instance isolation, privilege escalation, confused deputies and IDOR/BOLA; OAuth 2.x/OIDC flows, issuance, client authentication, JWT validation and algorithm handling, refresh-token lifecycle, PKCE, state, nonce and exact redirect validation. Where applicable, examine input validation, injection, SSRF, CSRF, XSS, secrets/credentials, cryptographic usage, sensitive-data exposure, credential/token logging, replay, security-state races, dependency advisories and unsafe or fail-open defaults.

Trace authentication and authorization end-to-end through surrounding callers, middleware, persistence and failure paths. Identify the trust boundary, attacker-controlled input, trusted identity/principal and actual server-side authorization decision. Test whether validation can be bypassed or state replayed, forged, substituted or confused between users, clients, organizations or environments. Check that failures close the boundary and that logs, errors, URLs, persistence and telemetry do not expose sensitive values. Construct realistic abuse cases when useful, and use the negative-test guidance above to seek bypasses rather than only confirm happy paths.

Prefer established protocol/library primitives and verify assumptions against their actual behavior and relevant specifications. Prefer systemic fixes: resolve a shared weakness in the responsible abstraction, middleware, validation, authorization boundary, API type, protocol or reusable component rather than patching each caller. Keep the fix focused and preserve secure defaults and the existing validation rules. Follow the Agent Contract: report and propose fixes that would change authentication, authorization, token or trust-boundary semantics beyond the requested scope. Report significant security issues discovered outside the immediate diff clearly; avoid unrelated large refactors unless necessary to resolve the vulnerability within the authorized task.
