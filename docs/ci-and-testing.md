# CI, Module Boundaries & Build Provenance

This guide covers code-organization conventions, CI test/artifact structure, test-fixture profiling, cached build-identity verification, and hosted timing analysis. For workflow definitions and composite actions, see [.github/workflows/README.md](../.github/workflows/README.md).

## Module Organization Conventions

Module size is treated as a review signal rather than a rigid line-count quota; cohesive responsibilities and clear ownership determine where to split files:

- **Frontend (`apps/web`):** Routes compose focused section components rather than mixing ceremony, reactive state, and presentation logic.
  - The security settings page composes separate password, authenticator (TOTP), recovery-code, hardware-key, and passkey sections, each owning its reactive state and sharing credential timestamp formatting.
  - Security-setting password proofs reuse the shared OPAQUE `reauthenticate` helper so admission-protected reauthentication and mutation ordering remain consistent across flows.
  - Passkey registration preparation, synchronous browser mediation inside click handlers, asynchronous completion, and credential-row confirmation are separated into focused functions.
  - Login separates password and passkey modules while sharing a single post-authentication session-application transition.
- **Scenario runner (`tools/oauth_scenario`):** Assertions are grouped by responsibility (provisioning/discovery, authorization validation, redemption, client credentials, and application lifecycle) while preserving stable case IDs.
- **Backend tests (`services/permesi`):** Large handler test suites (such as passkey self-service regressions) live in dedicated test submodules alongside their handlers.

## CI Test Structure & Caching

`just test-email-mailpit all` emits a bounded `mailpit_teardown` receipt per case, even when the fixture returns a test failure. The receipt uses the fixture UUID to identify its network (`ps-<run_id>`) and containers (`ps-<run_id>-{postgres,openbao,mailpit}`). Teardown evidence is separate from the case verdict: require successful cleanup, resolved creation, complete volume attribution, and confirmed absence by ID and name for each attempted object and by name for each attributed volume. Missing evidence, an unattempted fixture, or an engine error does not establish teardown. The receipt does not remove volumes or change cleanup. The native Mailpit flow starts its three containers with `--image-volume=ignore`, so image `VOLUME` declarations (such as PostgreSQL's) create no anonymous volumes; the containers keep their normal writable layer and the existing cleanup is unchanged.

The reusable native test workflow (`test.yml`) and primary pipeline (`build.yml`) separate compilation, unit/integration execution, and scenario runs so failures are localized and retries avoid redundant work:

- **Unit-test matrix:** Splits Permesi (`-p permesi`) from other workspace crates (`--workspace --exclude permesi`, which automatically covers new workspace members). Each group runs default library/binary tests followed by its complete `--all-features` suite (including standalone integration targets and doctests).
  - The two groups and the integration tests run side by side, each on its own runner VM (a VM takes one job of this repository at a time); eight Rust test threads bound PostgreSQL/OpenBao container pressure on its 12 vCPUs.
  - `fail-fast: false` ensures both groups report results, and a failed group can be retried independently.
- **Separate compilation & execution timings:** Each test configuration runs an explicit `--no-run --timings` build step before test execution and uploads Cargo HTML timing reports even when tests fail.
- **Opt-in dependency caching vs. release builds:** `build.yml` calls `test.yml` with `cache: true`, which enables toolchain-, environment-, and lockfile-aware Cargo caches on hosted runners; PR jobs restore without saving. Our own runners build without a cache, apart from the frontend build: in 16 runs, unpacking one took 20 to 65 seconds and saved 10 to 30, and a transfer that stood still held jobs for ten minutes. A transfer is now given up after two. The reusable `test.yml` `cache` input defaults to `false`. `release.yml` does not re-run `test.yml`; instead, its guard requires a passing exact-SHA `CI OK` check and then builds all release binaries, packages, frontend assets, and container images from source with no build cache.
- **Same-run scenario artifacts:** One `Build scenario binaries` job compiles `permesi`, `genesis`, and `permesi-oauth-scenario` from the workflow checkout, strips debug sections from staged copies, and archives them with executable modes preserved. Both the three- and five-replica scenario matrix jobs download that exact SHA-named archive from the same run.
- Both OAuth jobs install the Better Auth fixture with `npm ci` and audit its locked dependencies. Remote npm caching is disabled for this small fixture because transferring a self-hosted runner's whole npm cache can exhaust the scenario timeout.
- **Coverage in parts:** `coverage.yml` measures three parts side by side on hosted runners: `units` (libraries and binaries), `mail` (the three mail targets) and `integration` (every other integration target). `scripts/workspace-parts.py` takes the targets from `cargo metadata`, so a new one is in exactly one part without an edit. The `Coverage` job fails unless every part passed, joins the three reports by adding up their counts, and uploads the result once to each service.
  - A push to `develop` takes the joined report of the same commit from a successful `sandbox` push of this repository. If there is none, or anything about it fails, all parts run. Pull requests and forks cannot make such a push.
- **Cleanup and time limits:** A container engine that could not be removed after the tests leaves a warning on the job and does not change its result. Every job of the build, test and coverage workflows has a time limit, so one that hangs does not hold a runner for hours.
- **Branch concurrency:** New pushes to `sandbox` or `develop` cancel superseded runs of the same workflow and branch; `main` and other refs use run-specific groups so release evidence is never canceled by development pushes.
- **Browser & WASM gates:** Native lint checks `permesi_web` for `wasm32-unknown-unknown` with denied Clippy warnings (`just clippy`). The required `Browser tests` job reuses the commit's compiled frontend artifact via `just web-test-browser-built` on a fresh hosted runner. It also builds the web image and checks with `just web-test-image` which addresses it forwards to the API and what it sends there.
- **Upgrade from every release:** The integration tests install the schema of each release in `services/permesi/tests/integration_server/upgrade/releases.txt`, fill it, upgrade it and compare rows and definitions. They need the tags of these releases: `scripts/fetch-upgrade-releases` fetches them. A fork often has no tags; name the address of this repository in `UPGRADE_RELEASES_REMOTE` then.
- **Upgrade and recovery:** On `sandbox`, the job that builds the candidate images also runs `scripts/rehearse-upgrade-and-restore.py` with them: accounts made on the last release must still sign in by password and passkey after the upgrade, and after PostgreSQL and OpenBao were restored on empty servers. A release as fourth argument starts from that one instead. See [backup and recovery](backup-recovery.md).

## Email Qualification

Mail delivery is qualified against owned fixtures only: a private Mailpit capture, disposable PostgreSQL and OpenBao, and controlled SMTP peers. Nothing contacts a real provider. The Mailpit, reliability and fresh-deploy recipes count the cases they execute and fail on a missing runtime, a skip or a filtered case, so an empty run is never a pass. Delivery behavior is described in [registration security](registration-security.md#email-delivery).

- `just test-email-mailpit signup|resend|reset|all`: real signup, resend and reset against an owned Mailpit.
- `just test-email-dev-stack [dev|reset|oidc-prefixed]`: the development startup in an isolated snapshot, with the captured link clicked in the original browser.
- `just test-email-reliability`: outage, restart, replica and recovery cases. During an outage the fixture holds a bound loopback socket, so connections get a real refusal and parallel suites cannot take the port. Recovery adds a listener next to that socket.
- `just test-email-fresh-deploy`: fresh-schema restart and invalid-input cases. The restart case
  observes a live outbox lease before enabling the silent relay's accept loop. It waits for the
  relay connection and a still-live lease before reapplying SQL.
- `just test-email-load compare`: idle versus relay-outage load on the same candidate.

Those three recipes are thin wrappers over `scripts/email-qualification.py`, which builds this checkout's own Genesis and scenario runner and accepts only the exact case names of the `mailpit_auth`, `email_reliability` and `email_fresh_deploy` test targets. The other two take separate paths: `test-email-dev-stack` runs `scripts/test-email-dev-stack`, and CI checks its output against an exact browser receipt with `verify-browser`; `test-email-load compare` runs `scripts/test-email-load`, which runs paired idle and relay-outage workloads, writes a redacted report and log to a new private directory, and fails unless the report names the candidate under test and every gate passed. The hosted workflows run these parts of it, and the definitions in `.github/workflows` are the reference for what each job does:

- The `Test` workflow's `Format` job runs `scripts/test-email-qualification.py`, the checker's own unit tests.
- Its `Integration Tests` job runs the `Required mail qualification` step (`email-qualification.py run required`) and uploads a redacted counts-only receipt. The step after it runs every other integration target of the workspace.
- Its `Mail browser` job installs ripgrep for the development stack's OpenBao readiness probe, builds the candidate frontend for the fixture origins, then runs `just test-email-dev-stack oidc-prefixed` and `just test-email-dev-stack reset` on a hosted runner. Each log is checked against an exact receipt (one passed case, no external attempts) and the redacted receipts are uploaded. If startup fails, the job prints the innermost recognized failing Just recipe and keeps the raw service output private. Each browser runs in a private PID and network namespace. Its exit also terminates the loopback relay and its children.
- The `mail` part of the `Coverage` workflow runs them under `cargo llvm-cov`, then `email-qualification.py verify-log required` checks that the same run executed the required mail targets.

The operator-run `just test-email-fresh-package` gate builds the candidate images in a dedicated rootless Podman store. Its STARTTLS checks give each invalid relay certificate a fresh signup and require two distinct TLS failures for that job while the relay is running. The capture must stay empty. After the valid relay returns, the gate checks the original message and redeems its link. The evidence records case verdicts and cleanup while keeping delivery logs private.

Load qualification compares the source identity before building and after the workload. A
`git:` identity requires a clean worktree at that commit. For a dirty checkout or a
source-only archive, compute `PERMESI_EMAIL_LOAD_CANDIDATE` with
`python3 -B scripts/email-qualification.py load-id snapshot-sha256`. The snapshot covers
each input path, executable bit, size and content digest. Keep the Cargo target and load
report outside the source directory when qualifying an archive.

A green job means its counted cases ran in that run. The recipes above run only against fixtures, so they say nothing about a real relay or inbox.

## OpenBao Agent Lease Tests

The existing Packages job also runs `scripts/test-packaged-agents` inside
its Debian 13 container. It starts both installed HCL examples unchanged
with OpenBao 2.7.4, a loopback server and disposable PKI. It requires an
authenticated lookup as the service user, the expected socket and bundle
permissions, and a trusted certificate with a matching private key.
Each Agent runs as its own user from the package, and nobody else can read its
key. The installed script then renews the pair, finishes an interrupted
replacement and refuses files that the Agent cannot use.

The `openbao_agent_lease` target of each service runs the real binary with PostgreSQL, OpenBao
2.7.4 and an OpenBao Agent whose token lives for 80 seconds. It lets the Agent log in again and
restarts only the Agent, and requires the same process to keep running and to move to a lease of
the Agent's new token. The Agent logs in with AppRole; Genesis also
covers certificate and Kubernetes logins, the latter with a stubbed `TokenReview`.

```sh
cargo test --locked -p genesis -p permesi --test openbao_agent_lease
```

For a second CI pass with OpenBao Proxy, run the same target in a separate step:

```sh
OPENBAO_LEASE_HELPER=proxy cargo test --locked -p genesis -p permesi --test openbao_agent_lease
```

Unset or `agent` selects Agent. Require four Genesis and two Permesi passes per run.
Both runs use a Unix-to-TCP relay, not the helper's own Unix listener. Only the
cert restart case enables caching. A late login near expiry can pass via a
controlled service exit and restart; a pass alone does not prove zero downtime.

The `rotate_live` target of `service_utils` replaces credentials while workers use the database
without a pause, with limits of seconds, and fails if a single statement does. It covers a database
login at its maximum age, a Kubernetes login that OpenBao no longer renews, and the restart that
remains when no new login succeeds.

```sh
cargo test --locked -p service_utils --test rotate_live
```

## Keycloak Test

`just test-keycloak` starts Keycloak over HTTPS with an authority made for this run, and signs people in
through it as an added [server](sign-in-providers.md). It covers the check and the first rules, an unverified and
a foreign address, a new signing key, a person who was disabled there and a wrong secret. It takes about
two minutes, because an unknown key is asked for once a minute. The recipe and the `Keycloak` job of the `Test`
workflow fail unless exactly this one test ran. The name of the server leads to loopback without the
address check here; that check has tests of its own in `outbound.rs`.

The image is pinned by version and digest in `crates/test_support/src/keycloak.rs`.

## Fixture Runtime Profiling

Integration tests spin up disposable PostgreSQL 19 and OpenBao 2.7.4 containers using `crates/test_support`. To profile fixture startup and teardown phases before tuning concurrency or container setup:

```sh
# Run 3 rounds (default) of 4 concurrent PostgreSQL 19 + OpenBao 2.7.4 pairs
just test-fixture-profile

# Run 1 to 10 rounds
just test-fixture-profile 5
```

Each pair measures container start/port discovery, PostgreSQL TCP readiness, canonical SQL bootstrap, OpenBao auth/transit setup, and explicit container removal separately:

- Stdout emits structured JSON with per-phase millisecond durations; build output goes to stderr.
- Container images should be pulled beforehand so engine initialization is outside the measured interval.
- Any startup, setup, or removal failure exits non-zero; an incomplete run never emits a valid profile.
- Both fixture helpers probe published loopback ports immediately after container readiness while retaining 60 bounded retries, PostgreSQL TCP readiness permits (max 4 concurrent startups, 30 s deadline), and OpenBao HTTP health checks.

What keeps the fixtures fast, measured with eight test threads:

- All files of a container go in one transfer per directory (`upload.rs`). Podman mounts the container and starts a process for each transfer; one for each of 21 SQL files doubled the time to start a database.
- Each dropped container is removed on a thread of its own. testcontainers has one worker for the whole process, and all tests queued for it.
- PostgreSQL runs without `fsync`, because no fixture outlives its machine.
- The development profile optimizes the crates that hash passwords and compute on curves. Without that, four tests of the password life cycle used 20 seconds of processor time instead of two.

Every test still has a container of its own.

A test that holds a lock and looks for the request that waits for it must not depend on how fast the machine is:

- Transactions in tests get the longest deadline the product accepts, ten seconds (`PATIENT_TIMEOUT_MS`), not its default of one. A test about a deadline sets its own and checks it with `test_support::deadline`, which reads the length of the wait from PostgreSQL.
- Looking for the waiting request may take 30 seconds (`OBSERVED_WITHIN`). It ends as soon as the request is there, and a loop without a limit would hang the job.

A test must not look for a free port, release it and use it later, and a service that stops must not leave its port to others. Connections and containers get their ports from the same range and take it meanwhile.

- A listener inside the test process that comes and goes uses `test_support::relay::OfflineRelay`.
- A process or container that listens itself, or an address where nobody may answer, uses `test_support::port::Held` for as long as the port matters. PostgreSQL and OpenBao containers do this on their own, so they return on the same port after a stop.

The error of a fixture that did not become ready carries the state of its container, its port and the end of its log. A PostgreSQL container that never answered is replaced once, before the test uses it. Search the log of a run for `fixture replaced:` to count that.

## Cached Build Identity and Commit Verification

Both `services/permesi` and `services/genesis` share `services/build_identity.rs` in their build scripts to embed the build commit hash into `--version` and `/health`:

- **Precedence:** Explicit `BUILD_GIT_COMMIT_HASH` environment variable → Git commit discovered with the workspace's `git2` dependency → `unknown`. The shared build script generates Git metadata for the services and frontend separately from `built`'s Cargo metadata. Container builds can discover the commit without calling the Git executable.
- **Cache invalidation:** Build scripts explicitly track `BUILD_GIT_COMMIT_HASH` addition, change, and removal as well as Git `HEAD`, loose/packed refs, and linked worktree markers.

Service TLS configuration passes the process's installed crypto provider to
`rustls` explicitly, with the services' AWS-LC provider as the default.

Verify build-script invalidation locally (requires Python 3.11+, Git, and an already-fetched Cargo dependency graph):

```sh
just test-build-identity
```

`just test-build-identity` compiles disposable crates using the real service build scripts across Git-less builds (`BUILD_GIT_COMMIT_HASH` unset/A/B/empty/unknown/unset without cleaning target), loose refs, packed-ref updates, detached `HEAD`, and linked worktrees. Subprocesses run with a sanitized environment that strips caller Git redirection variables and isolates global/system Git configuration.

### Scenario Runner Commit Enforcement

`permesi-oauth-scenario` accepts `--expected-commit <40-hex-sha>` (or `PERMESI_SCENARIO_EXPECTED_COMMIT`):

```sh
target/debug/permesi-oauth-scenario \
  --expected-commit "$(git rev-parse HEAD)" \
  --replicas 5 \
  --suite ha
```

CI sets this to `github.sha` for both scenario suites and harness subprocesses. Before starting any container or service, the runner verifies that its own embedded identity and both service `--version` outputs match the expected commit and workspace version. Mismatched, shortened, or `unknown` identities fail closed and mark every selected repetition blocked without starting infrastructure.

Self-reported commit labels detect accidental stale or mixed build artifacts; they are not cryptographic attestation of untrusted executables and rely on same-run artifact custody. Release artifact verification uses signed checksums, Sigstore Cosign, and GitHub build-provenance attestations as documented in [CONTRIBUTING.md](../CONTRIBUTING.md#releasing).

## Hosted Timing Reports

To inspect GitHub Actions queue delays, runner assignments, and per-step durations without downloading logs or artifacts, use `just ci-timings` (requires Python 3.11+ and authenticated `gh` with Actions read access):

```sh
just ci-timings <run-id>

# Compare two runs and save JSON output
python3 scripts/ci-timings.py <run-id-a> <run-id-b> > .tmp/ci-comparison.json

# Run the timing helper's unit tests
python3 scripts/test-ci-timings.py
```

Key options and behavior:

- `--attempt <n>` selects a specific run attempt; by default every attempt is reported separately.
- `--repo owner/repository` targets a different GitHub repository.
- Paginates every jobs page and uses execution timestamps to exclude carried-over jobs from partial retries.
- Records runner name, labels, release delay (from attempt start, including job dependencies), assignment delay (job creation to first executing step), execution duration, and per-step durations.
- Preserves workflow/attempt status and conclusion (including failed or in-progress runs with `null` durations).

Interpretation notes:

- Runner names identify execution slots, not necessarily distinct physical hosts, so they cannot by themselves justify increasing fixture concurrency.
- Parallel job durations cannot be summed to represent workflow wall time.
- Compare the explicit `--no-run --timings` compilation steps and test-execution steps separately; single-run observations are not controlled hardware benchmarks.

## Slowest CI Groups

Measured in December 2026 from the 12 most recent successful `Test & Build` runs (`51437078912` to `51811993349`). A run takes a median of 27.5 minutes, and `CI OK` reports after 26.9.

| Job | Runner | Median | Longest | Slowest step |
| --- | --- | --- | --- | --- |
| Coverage | hosted | 24.3 min | 26.2 min | `cargo llvm-cov`, 21.0 min |
| Integration Tests | self-hosted | 16.3 min | 18.0 min | integration suites, 8.8 min; mail qualification, 6.1 min |
| Unit Tests (Permesi) | self-hosted | 14.7 min | 16.1 min | all-features run, 8.7 min; default run, 3.0 min |
| Containment, shared profile | see workflow | 13.9 min | 16.0 min | containment profile, 13.8 min |
| Mail browser | hosted | 8.7 min | 14.5 min | frontend build, 3.1 min |

Coverage decides how long a run takes: it ends about eight minutes after the next slowest test job. Waiting for a runner is minor; the longest median wait among these jobs is 2.5 minutes, for Integration Tests.

Of the 60 most recent runs, 36 succeeded, 15 were cancelled and 8 failed. Five runs succeeded only after being run again. On their first attempt, two had failed in `cargo llvm-cov`, two while installing the browser, and one in the unit tests of the other workspace components. A rerun that succeeds points to flakiness but does not prove its cause.

These numbers are from before January 2027. By then `cargo llvm-cov` took 29 minutes and each run of the Permesi library tests more than eight, to a good part because every database fixture copied 21 files one by one. Since then the fixtures start faster (see [Fixture Runtime Profiling](#fixture-runtime-profiling)), Coverage runs in three parts, and Integration Tests runs the mail targets once instead of twice. Measure again with `just ci-timings` before changing more.
