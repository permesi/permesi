# Permesi Roadmap

Permesi is prototyping on the `0.6.x` line. The next milestone is a small beta
that another person can install, use, and recover. Evaluate `0.7.0` after the
beta rehearsal. Setup and operating instructions live in the
[documentation index](docs/README.md).

## Before inviting beta users

- [ ] **Repeat a fresh installation.** Align the Helm guide with the current
  PostgreSQL bootstrap. Have someone else follow the [setup guide](SETUP.md) on
  an empty environment with external PostgreSQL and OpenBao. Use matching
  application images, SQL, and chart revisions. Record how to reach readiness
  and claim the first operator. Choose one OpenBao authentication mode for
  the beta, and qualify any other mode before offering it.
- [ ] **Exercise the core identity flows.** Verify signup, sign-in, password
  recovery, and one OIDC client using authorization code with S256 PKCE,
  refresh, and revocation. Use a disposable mailbox on a real SMTP relay if
  the beta will send external email. List the browsers that passed the
  flows offered in the beta.
- [ ] **Set the tenant self-service scope.** If beta users can create or edit
  tenant resources, confirm that a concurrent role revocation prevents stale
  authority from committing a mutation. Cover organization, project,
  environment, and application writes that rely on the affected authority.
  Keep unqualified flows out of the beta scope.
- [ ] **Rehearse recovery and verify alerts.** Restore PostgreSQL and OpenBao
  together into a fresh environment, then confirm sign-in and mail delivery
  with the restored keys and data. Separate PostgreSQL and OpenBao restores
  have passed. Verify that the operator sees outbox backlog and credential
  renewal failures and can confirm recovery.
- [ ] **Qualify the exact beta candidate.** Require green hosted CI and
  containment checks for the candidate commit and matching Helm revision.
  Verify that the selected ingress limits unfinished HTTP/2 headers or
  prevents untrusted HTTP/2 from reaching the backend listeners. Record the
  revisions, supported configuration, and results used to make the beta decision.

## Stabilization follow-ups

- [ ] Give MFA security-key enrollment and passkey enrollment distinct
  OpenAPI operation IDs. Both finish routes currently use `register_finish`.
  Keep the HTTP paths and regenerate the contract. Verify operation IDs are
  unique before publishing generated clients.
- [ ] Verify the timeout response on admitted `/token` and `/revoke`
  requests if the outer HTTP deadline expires first. A full admission budget
  rejects immediately. If an admitted request receives a generic `503`,
  preserve the OAuth error envelope and `Cache-Control: no-store` on that path.
- [ ] Add a session-cookie security scheme to cookie-authorized OpenAPI operations.
- [ ] Paginate `GET /v1/users` and measure session-authentication database
  checkouts and writes. Review the lifetime of secrets in memory and verify
  which Genesis token indexes are unused before removing any.
- [ ] Run browser upgrade qualification when a supported upgrade path is
  offered. Qualify native Kubernetes authentication on a live cluster if it
  enters scope. Track OpenBao's move from Agent to Proxy for `api_proxy`.
- [ ] Verify passkey activation in Firefox and Safari before listing them as
  supported. Extend MFA, account-switching, and network-fault scenarios
  according to beta feedback.
- [ ] Profile the slowest CI groups. Evaluate signed build manifests and
  cross-branch reuse of exact-commit results. Track upstream replacements for
  `paste` and `astral-tokio-tar` and adoption of stable `opaque-ke` 5.0 when
  available.

## Later feature work

- **OAuth and OIDC.** Token introspection and immediate JWT revocation,
  machine-to-machine grants, device authorization, tenant-admin grant
  management and consent history, and formal conformance testing.
- **Tenant operations.** Hierarchical lock fairness under load, mutation UX
  after ambiguous results, PostgreSQL row-level security, and an audit viewer.
- **Authentication operations.** Signup abuse controls, retention and incident
  policy, fleet-scale benchmarks and dashboards, and exchange-key rotation
  independent of the OPAQUE seed.

## Completed on sandbox

- [x] Redact dependency diagnostics in login, renewal, database credential,
  and Genesis Transit paths. Bound shutdown by remaining lease validity.
  Regression coverage was added in `23df575` and `301ddf0`.
- [x] Publish OIDC keys for a full JWKS cache window before using them and
  reserve database capacity during slow token signing when the pool has
  multiple connections. Read signing metadata before opening the transaction
  and keep signing and redemption atomic. The [slow-signing regression](services/permesi/src/api/handlers/authorize/tests/token.rs)
  checks that another database query can complete and a code remains usable
  after signing fails. Rotation and pool changes are in `00f7745` and `8d84bed`.
- [x] Build durable signup verification and the TLS SMTP outbox, including
  outage and restart coverage. [Registration and mail](docs/registration-security.md)
- [x] Implement OPAQUE, WebAuthn and MFA, tenant resource lifecycle, and
  operator governance with least-privilege database roles.
  [Architecture](docs/architecture.md)
- [x] Implement OAuth client and scope management, code exchange, refresh
  rotation, revocation, and UserInfo. [OAuth foundation](docs/oauth-foundation.md)
- [x] Exercise multi-replica OAuth and browser flows and enforce native,
  WASM, and OpenAPI gates. [OAuth scenarios](docs/oauth-scenarios.md) ·
  [CI and testing](docs/ci-and-testing.md)
