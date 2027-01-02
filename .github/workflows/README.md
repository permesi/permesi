# GitHub Actions Workflows

This directory contains the CI/CD workflows for the Permesi workspace.

Remote actions, including steps in local composite actions, are pinned to full
commit hashes. The adjacent comments record the tags resolved when pinning;
Dependabot maintains the pins. `python3 scripts/check-action-pins.py` rejects
mutable remote references in the required format job. Resolve updates against the
upstream repository and retain the full hash when accepting an action update.

## Release publication recovery

The release is one run of `release.yml`, and nothing is published before every build job has
succeeded. If a job fails before the GitHub release job, fix the cause and use "Re-run failed
jobs" (a draft left by a failed run is replaced). Once the release is published the tag exists
and the release is public: transient failures of the later steps (image tags,
Helm, the docs) are repaired with "Re-run failed jobs", which is safe to repeat
because every step is idempotent. A failure that needs a code change is released as the next
version. `main` allows only the operator to push, so `just release` fast-forwards it after the
run succeeds; if that push is interrupted, run `git push origin <released-sha>:main`.

The shared latest-release action lists the repository's `X.Y.Z` tags and takes the highest by
version order; a GitHub API error fails the step instead of looking like "no releases".

## Runner Configuration (`CI_RUNNER`)

Most workflows are configured to use a flexible runner selection logic:

```yaml
runs-on: ${{ vars.CI_RUNNER || 'self-hosted' }}
```

Native scenario producers run on Linux and require GNU binutils (`objcopy`) in
addition to the Rust toolchain. Missing tooling fails the producer and required
aggregate check.

### How to use:

1.  **Default (Self-Hosted):** By default (when the variable is unset), workflows will attempt to run on a **self-hosted** runner. This is preferred for performance and cost.
2.  **Fallback (GitHub-Hosted):** To use GitHub's infrastructure for the configurable jobs, set the repository variable `CI_RUNNER` to `ubuntu-24.04`, the image used for hosted rootless Podman fixtures.
    *   Navigate to: `Settings` > `Secrets and variables` > `Actions` > `Variables`.
    *   Create or update `CI_RUNNER`.
3.  **Exceptions:**
    *   `test.yml` pull-request jobs run on GitHub-hosted runners. Native mail tests and the mail browser use `ubuntu-24.04`.
    *   `coverage.yml` runs the full instrumented workspace on `ubuntu-24.04`, in three parts side by side.
    *   `build.yml` browser tests use `ubuntu-24.04` for a fresh browser host. A job-local `chromium` alias prefers native Google Chrome and falls back to Chromium; the step probes headless startup and prints the selected version.
    *   `release.yml`: This workflow is hardcoded to use `ubuntu-latest` for production releases to ensure a clean, standardized environment for final artifacts and deployments.
    *   `schemathesis.yml`: This workflow is hardcoded to use `ubuntu-latest` so API contract checks always run on GitHub-hosted runners.

Verify runner usage with `just ci-timings <run-id>`. This read-only metadata report
records actual job assignments and step durations, separating retry attempts and
retaining incomplete/failed status. Runner names do not establish independent
physical hosts. See [hosted timing reports](../../docs/ci-and-testing.md#hosted-timing-reports)
before interpreting queue or wall-time differences as a speedup.

## Workflow Overview

- **`test.yml`**: Handles formatting, strict native and browser-target WASM Clippy, dependency auditing for the web app, and
  unit/integration tests. The Keycloak job signs in through a real server, whose image comes from quay.io.
  The OpenTofu Module job runs the offline OpenBao module checks
  (`tofu fmt`, `validate` and `test` against mocked providers) with the provider lock
  file read-only, so a provider build that does not match the committed checksums fails. A separate hosted OpenAPI drift job generates both service
  contracts and compares them byte-for-byte with the committed artifacts; failure
  blocks the reusable test workflow and `CI OK`. Web auditing includes development/build dependencies so
  source-map and stylesheet-tooling advisories are covered. The unit matrix has two
  retry groups: Permesi (`-p permesi`) and Other workspace components
  (`--workspace --exclude permesi`), which automatically includes new workspace members.
  Each runs default library/binary tests followed by its complete all-feature suite,
  including integration targets and doctests. The two groups run side by side on separate runner VMs, with eight test threads each;
  `fail-fast: false` preserves the other group's result after a failure. A failed group
  can be rerun without repeating the successful group. Each configuration has a separate
  `--no-run --timings` compilation step and group-specific HTML timing artifacts, uploaded
  even on test failure. A fully green run repeats job setup and may compile shared
  dependencies again; this split makes no measured speedup claim.
  Cached build-identity regressions run once in the Permesi group and compile both
  actual service build scripts in disposable Git-less/Git/worktree crates after the
  native suites; no live services are required for this check.
  On hosted runners, development lint/check/native-test jobs use toolchain/environment/lockfile-aware
  dependency caches; PR jobs restore but do not save those caches. Our own runners compile without
  them, which takes no longer than unpacking. The reusable
  `cache` input defaults to false, preserving release callers' fresh native test
  builds; `build.yml` opts in. The separate
  default integration job runs the three mail targets counted, then every other standalone `tests/`
  target, as `scripts/workspace-parts.py` lists them, and
  continues across test binaries with `--no-fail-fast`, preserving Permesi results
  when a Genesis dependency fails. The integration job caps Rust test threads
  at four so concurrent fixtures do not saturate the shared self-hosted machine;
  each test keeps its own race assertions. The shared PostgreSQL fixture also limits
  simultaneous startup through TCP readiness and allows 30 seconds for a starting
  container to accept connections. The lint job installs `wasm32-unknown-unknown` and
  checks `permesi_web` with the same denied warnings as the native workspace. Locally,
  `just clippy` runs both targets after `just web-setup` installs the browser target.
  The three parts of Coverage together still run the full default workspace. Unit tests and coverage explicitly
  install Node 26 LTS for the Better Auth fixture command's private-storage ownership
  regression; it validates the real command builder without installing npm dependencies.
  The format job also runs the container-runtime setup, isolation and cleanup
  regressions with hermetic fake engines, without changing the host's container engine.
- **`security-audit.yml`**: Audits the locked Rust dependency graph for vulnerabilities, unsound
  advisories, and yanked crates when Cargo dependency files change, on manual runs, and weekly so
  newly published RustSec advisories are detected without duplicating the normal test workflow.
  It also checks that `THIRD_PARTY_LICENSES.txt`, which every image, archive, package and the web app
  carry, matches the locked dependencies; `just licenses` rewrites it. Weekly and on manual runs
  `scripts/scan-images` looks for known vulnerabilities in the images of the latest release. The same
  script scans the candidate images on `sandbox` and fails on high and critical ones that have a fix.
  `release.yml` calls the library checks of this workflow and scans its own images before it signs anything.
- **`build.yml`**: Compiles the Rust services and builds the Leptos frontend. The frontend build clears the
  `apps/web/dist` output and runs a full `cargo clean -p permesi_web` so self-hosted runners do not
  reuse stale build artifacts when deploying Cloudflare Pages. On the `develop` branch it also packages and
  pushes `ghcr.io/permesi/permesi:develop`, `ghcr.io/permesi/genesis:develop`, and `ghcr.io/permesi/web:develop`,
  then starts `release-qualify.yml` against those three digests as a run of its own (`Qualify published images`),
  so a failure there is visible without changing the result of `Test & Build`. It uses the charts that
  sandbox CI qualified the same commit with, because permesi-helm's `main` gets them only before a release.
  The `Packages` job builds the Debian and RPM packages (`scripts/build-packages`) and installs, updates and
  removes them on clean Debian, Ubuntu, Fedora and Rocky Linux 9 and 10 systems (`scripts/test-packages`).
  On `sandbox`, CI publishes a Pages preview and keeps candidate OCI images as workflow artifacts.
  GHCR and external coverage uploads remain disabled.
  Frontend deployments from ordinary CI are previews only: `main` still builds and tests the frontend,
  but only `publish-console.yml` publishes the signed release build to the production `main` Pages branch.
  The preview publisher rejects `main`, including explicit branch
  overrides, so a later CI run cannot overwrite the tested production frontend. The regression suite
  `python3 scripts/test-frontend-preview.py` executes that branch resolver and checks that rejected
  publication targets do not reach the deployment environment.
  The `permesi` and `genesis` images do not compile Rust. `Build` uploads its musl binaries as the
  `image-binaries` artifact, built with the run's toolchain in a checkout, so they report the real commit;
  `Package GHCR` downloads that artifact into `dist-bin/` and the Dockerfiles copy it. The release builds
  its images the same way from the `dist-binaries-x86_64-unknown-linux-musl` archives, so the containers,
  tarballs and packages of a release hold the same compiled bytes.
  Its required `Browser tests` job downloads the same run's `frontend-dist` artifact and invokes
  `just web-test-browser-built` without rebuilding WASM or running npm installation. It runs the console
  fixture suite and explicitly executes the ignored real PostgreSQL browser tests for
  authorization consent/redirects, application deletion with OPAQUE reauthentication and the
  applications console, in which an operator creates an application and adds a person, and
  somebody without operator rights sees and changes nothing.
  The hosted job runs Node 26 LTS, pinned Just 1.60.0, and zsh. The container action requires a
  private Podman API and owns dependency cleanup. The thirty-minute job timeout bounds setup and execution. Backend
  test names are checked by exact discovery before execution, so a renamed or missing test fails the job.
  The browser action tests its selection policy, then requires an empty private profile with a
  host-visible DevTools port file and reachable loopback endpoint. A version-capable binary that
  cannot launch headless is rejected; another installed candidate is tried before setup fails.
  Probes contain no authentication data and their processes/profiles are retired before tests.
  Fixtures override API and admission origins to loopback. Browser resolver rules block
  non-loopback hostname lookups; a separate flag requests reduced background service traffic.
  Browser profiles, credentials, request dumps and screenshots are not uploaded. `CI OK` depends on this job
  alongside tests, service/frontend builds and OAuth scenarios, so failure, cancellation or skipping
  the browser gate cannot produce a successful aggregate check.
  OAuth scenarios run as a required three/five-replica matrix with fail-fast disabled.
  Each matrix member installs prebuilt Just 1.60.0 with the existing pinned installer
  and source-build fallback disabled, and installs zsh through apt with sudo only when
  missing. These tools run the documented Better Auth setup recipe in the recovery
  regressions. Runners need Debian/Ubuntu package access and noninteractive sudo when
  zsh is absent; the consumer job does not need Rust/Cargo to install Just.
  Each member installs the Better Auth fixture's locked npm dependencies,
  checks its syntax with `npm run check`, and gates execution on
  `npm audit --audit-level=high` before starting scenarios.
  A required `Build scenario binaries` job checks out the exact workflow SHA and builds
  the services and runner once. Both matrix members download its SHA-named artifact from
  their own workflow run; a tar archive preserves executable modes. Packaging strips
  only debugging sections from staged copies to reduce transfer size. The scenario
  job sets `PERMESI_SCENARIO_EXPECTED_COMMIT` to the workflow SHA for both full suites
  and harness subprocesses; runner and service identities must match exactly before
  infrastructure startup. Self-reported labels do not replace same-run artifact trust.
  Executable code and build identity remain intact. Source is never
  replaced by an artifact from another branch or workflow. The two topologies run side by side
  on separate runner VMs. Each matrix member runs all current full-suite cases,
  recovery unit tests and harness checks, including rolling
  replacements, backend loss and SIGKILL recovery of a replacement process. Sanitized
  report artifact names include the replica count. Harness failures identify the
  source line and exception class without printing captured subprocess output. This covers one-host process/state
  availability and does not establish multi-host load or network-failure behavior.
  New `sandbox`/`develop` runs cancel superseded runs on the same branch. Other refs,
  including `main`, use independent run-specific groups; these
  runs cannot be cancelled by development pushes. Different branches still run their
  own checks, even for an identical SHA. `CI_RUNNER` selection and the aggregate failure
  policy are unchanged. See [CI, module boundaries, and build provenance](../../docs/ci-and-testing.md).
- **`schemathesis.yml`**: Runs OpenAPI contract checks with Schemathesis as a post-deploy verification.
  It runs manually via `workflow_dispatch` and is intended to be triggered after deployment settles.
  It waits for each service `/health` endpoint (up to 10 minutes for genesis), verifies the deployed
  commit hash matches the selected workflow ref SHA (`github.sha`), and then runs GET-only checks.
  Base URLs are resolved from the selected run branch
  (`main` -> `*.permesi.com`, `develop` -> `*.permesi.dev`). Other refs are rejected.
  Commit metadata parsing in the `/health` verification step requires `python3` on the runner.
- **`coverage.yml`**: Measures coverage in three parts, joins their reports and uploads the result. `develop` takes the report of the same commit from a successful `sandbox` push. See [CI and testing](../../docs/ci-and-testing.md#ci-test-structure--caching).
- **`frontend.yml`**: Handles integrity checks (signing) and deployment of the web frontend to Cloudflare Pages.
- **`release-qualify.yml`**: Runs the chart repository's containment suite against image digests already pushed to GHCR. `release.yml` calls it after its images exist by digest and before the tag, so the digests that ship are the digests that were qualified; it can also be started by hand (`gh workflow run release-qualify.yml -f app_sha=... -f permesi_digest=sha256:... -f genesis_digest=... -f web_digest=...`) to try it against other published images such as `:develop`. `scripts/release-image-archive.py` follows each published digest through its index to the linux/amd64 image manifest, checks every manifest, config and layer against the digest that names it, and writes OCI archives under the candidate name the suite's loader already verifies. Both profiles then run from one chart revision (permesi-helm `main` by default, resolved once to a SHA), and each job finally requires that the fixture recorded exactly those platform digests, the same application commit and a passing outcome. The workflow has read-only permissions and receives no secrets. The index must hold exactly one linux/amd64 image besides its attestation; publishing another platform stops the release until the qualification covers it. `release.yml` signs and attests the images only after this passes, and dispatches the chart bump only if permesi-helm `main` is still the qualified revision. After a failure, fix the cause and dispatch the release again: a re-run of the failed jobs keeps the chart revision resolved the first time.
- **`release.yml`**: The release pipeline, one manual run on `develop` (started by `just release`). Its guard checks the branch, that the workspace version is new and above the latest tag, that both OpenAPI specs carry it, that `main` is an ancestor, that the `CI OK` check passed on the exact commit and (`scripts/release-chart-guard.py`) that `permesi/permesi-helm`'s `main` contains the chart revision sandbox containment recorded for that commit. It then builds from source with no build cache the musl archives, Debian packages and RPM packages for x86_64 and aarch64 (native runners; the packages hold the same static binaries and are installed on clean systems), the signed production web build and the three images (pushed to GHCR only as `:sha-<commit>`, with `github.sha` injected so `/health` and CLI build metadata carry the commit), qualifies those digests with both containment profiles (`release-qualify.yml`), then keylessly signs each qualified image digest and pushes its OCI build-provenance attestation, checks the exact release file set, attests the build provenance of the release files and publishes the GitHub release, which creates the tag. Afterwards it tags the tested image digests with the version (and `latest` for the highest release), dispatches Helm with the digests, publishes the API docs. `just release` then fast-forwards `main`, which only the operator may push to. Each production step runs only while the version is the highest release tag.
- **`publish-console.yml`**: Publishes the web console of the highest release on `permesi.com`. Start it with `just publish-console` after the production API runs that release; `release.yml` does not do it, because a console that is ahead of its API asks for things the API doesn't have yet. It runs only on `main` and builds nothing: it downloads the web build from the GitHub release, verifies that `release.yml` built it from the tagged commit, writes `config.js` and deploys. `scripts/check-api-version` stops it when `https://auth.permesi.com/health` reports an older version or none; if the API gives no usable answer, it only warns.
- **`dispatch-helm-release.yml`**: Manual (or `workflow_call`) entry point that sends the `repository_dispatch` event to `permesi/permesi-helm` through the same `.github/actions/dispatch-helm` composite action the release uses; the payload carries the image digests so Helm can pin exact artifacts.

## Production and development domains

| Environment | Frontend | Cloudflare Pages target | Permesi API | Genesis |
| --- | --- | --- | --- | --- |
| Production | `permesi.com` | `permesi.pages.dev` (`main`) | `auth.permesi.com` | `genesis.permesi.com` |
| Development | `permesi.dev` | `develop.permesi.pages.dev` | `auth.permesi.dev` | `genesis.permesi.dev` |

Every successful `develop` build publishes the development console at once, so upgrade the development
API soon after. Until then the console can be ahead of it; it only notices when the version numbers differ.

`www.permesi.com` is the marketing site. It is built from the separate
`permesi/permesi.com` repository and is not deployed by these workflows.
The Permesi host is also the OIDC issuer: set `PERMESI_OIDC_ISSUER` to
`https://auth.permesi.com` (or `https://auth.permesi.dev`) so discovery, `/authorize`
and the console share one host-only session cookie. `PERMESI_OPAQUE_SERVER_ID` is that host
name (`auth.permesi.com` / `auth.permesi.dev`); if the site names another one, every password
login is rejected.

The web build knows none of these names. The step that deploys to Pages writes them into
`config.js`: `publish-console.yml` those of production, `frontend.yml` those of development for
`develop` and for previews of every other branch, such as `sandbox.permesi.pages.dev`.
`config.js` is therefore not in the signed `SHA256SUMS`. The published web image and archive
contain an empty one, which each instance replaces.

1. Provision the two backend environments with separate data stores and credentials.
   Configure their ingress hostnames and TLS, primary frontend URL
   (`PERMESI_FRONTEND_BASE_URL`), and exact allowed browser origin
   (`PERMESI_CORS_ALLOWED_ORIGINS`). On each backend, verify its issuer settings,
   OIDC redirect registrations, passkey RP ID and allowed origins before cutover.
   An existing passkey registered under the old RP ID does not move to a new RP ID.
2. Check the GitHub Actions variables. Each environment has its own public Genesis client
   ID, registered only in that environment's Genesis: `PERMESI_CLIENT_ID` for production
   and `PERMESI_CLIENT_ID_DEV` for development (`develop`). A deployment fails if its ID is
   missing, not a UUID or all zeros, and a release also fails if both variables hold the
   same ID. Previews of other branches, `sandbox` included, use the all-zeros ID: no deployed
   Genesis knows it, so nobody can sign in there. Don't change a live backend's OPAQUE
   identity solely because its DNS name is changing.
3. In the `permesi` Pages project, attach both apex domains as custom domains.
   Point the `permesi.com` apex at `permesi.pages.dev` and the `permesi.dev` apex
   at the `develop.permesi.pages.dev` branch alias using a proxied Cloudflare DNS
   record. Confirm `main` is the Pages production branch.
4. Verify login and session persistence from each custom domain, then run
   Schemathesis on the branch whose exact commit is deployed to that backend.
   A normal `develop` push publishes candidate images but does not deploy the
   development backends; apply the development Helm configuration separately.

## Hardening

Remote actions in workflows and composite actions are pinned to full commit SHAs
(enforced by `python3 scripts/check-action-pins.py`), with inline comments
recording the corresponding version tag. `.github/dependabot.yml` proposes weekly
grouped pull requests into `sandbox` (never `main`, which only holds releases)
for GitHub Actions, Docker base images (digest-pinned), and authentication parent
libraries (`opaque-ke`, `webauthn-rs`, `webauthn-rs-proto`, `openidconnect`).
No checkout keeps the GitHub token (`persist-credentials: false`), reusable
workflows are read-only by default, build/test/lint/release Cargo commands use
`--locked` (`coverage.yml` runs `cargo llvm-cov` without `--locked`), and the
release workflow uses no build cache.

## Required Secrets

- **`PERMESI_HELM_APP_PRIVATE_KEY`**: GitHub App private key PEM used to mint a short-lived installation token in `.github/actions/dispatch-helm` (from `release.yml` and `dispatch-helm-release.yml`).

## Required Variables

- **`PERMESI_HELM_APP_ID`**: Numeric GitHub App ID used by `.github/actions/dispatch-helm`.

## Composite Actions

### `ensure-musl-toolchain`

Native Linux builds reuse an installed `musl-gcc` without invoking sudo. When the
compiler is missing, Debian package installation requires root or an existing
noninteractive sudo policy; the action never prompts or changes that policy.
Prefer provisioning `musl-dev` and `musl-tools` in the runner image/bootstrap so
the build user does not need installation privileges. A missing or broken
toolchain fails with provisioning guidance. A C/header/static-link probe verifies
the compiler before Cargo, and both development and fresh release builds use the
same action with a five-minute setup limit. Test its decisions without host
package changes using `python3 .github/actions/ensure-musl-toolchain/test_runtime.py`.
The format job runs these regressions and the metadata helper's tests.

### `ensure-browser-runtime`

Browser jobs use `./.github/actions/ensure-browser-runtime` to select native Google
Chrome or fall back to Chromium. A private empty profile must publish a valid
DevTools port and answer a direct loopback readiness request before setup exports
the job-local alias. Failed probes print startup diagnostics and retire their
processes and profiles before the next candidate is tried. Test selection,
fallback, port validation and cleanup locally with
`python3 .github/actions/ensure-browser-runtime/test_runtime.py`.

### `ensure-container-runtime`

Container jobs use `./.github/actions/ensure-container-runtime` to verify the API
used by testcontainers before exporting `DOCKER_HOST` and `CONTAINER_TOOL`.
GitHub-hosted jobs use the system Docker API by default. Unit, integration and
coverage jobs that run the mail scenarios request the private Podman API. Their
fixture uses the Podman CLI on the same socket as testcontainers. Self-hosted
runners also use Podman, installing it when missing and configuring a private `XDG_RUNTIME_DIR`.

Each job that requests Podman starts its own service with no inactivity timeout on
a private Unix socket under `/run/user/<uid>` (or the `/tmp` fallback). Runtime,
runroot, and libpod temporary state stay there so rootless networking can access
them under the host's AppArmor policy. Image storage and network configuration
live in a separate private directory under `RUNNER_TEMP`. Each job owns its pause
process, so stale host state and another job's cleanup cannot affect it.
`CONTAINER_HOST` routes Podman CLI steps to the same engine tests use through
`DOCKER_HOST`. Required images use fully qualified names, with bounded pull retries
before setup exports a usable runtime.

On GitHub-hosted Podman jobs, setup creates and tears down a rootless network
namespace before exporting the socket. Ubuntu 26.04's AppArmor profile can deny
Podman permission to stop its network helper even when the API is healthy. The
24.04 runner completes teardown with its standard host policy.
[Runner image issue](https://github.com/actions/runner-images/issues/15182)

Setup probes the exact API endpoint; local `podman info` alone cannot establish
socket readiness. Hard links to the runner user's existing bus and systemd socket
keep DNS available when Netavark remounts `/run` inside its network namespace.
The host bus address is also exported for clients that use it.

The Node 24 action registers a post hook that removes its containers, networks,
volumes, and images through explicitly scoped engine commands, stops its recorded
API process, and deletes its directories from the job's user namespace. Podman
keeps a `conmon` process for five minutes after every exec session of the API, which
then runs `podman container cleanup` and would create the store again. The hook ends
those that wait and lets a cleanup that has begun finish before it deletes anything.
A process that is still there after about 15 seconds is stopped, with a warning. One that does not
end even then, or a directory that cannot be deleted, fails the job. Deleting
in that namespace also removes files of subordinate UIDs, which ordinary runner cleanup cannot.
Setup never migrates shared Podman state or removes another job's service or
socket, and cleanup never runs `podman system reset`. Runner maintenance handles
shared migrations while jobs are stopped and orphaned resources after a runner
crash or host reboot, when action post hooks cannot execute.

Python 3 is required on runners for the action's readiness, concurrent isolation,
and hosted-runtime regressions. Run them locally with
`python3 .github/actions/ensure-container-runtime/test_runtime.py`.

If a future workflow needs containers, add this action as a step instead of copying the setup
script.

### `rust-toolchain`

Installs a Rust toolchain with `rustup` (preinstalled on GitHub-hosted runners, installed
when missing) and makes it the default, with optional targets and components, so no
third-party toolchain action runs in these workflows. It validates the toolchain name
before use.

### `release-is-latest`

Answers whether a tag is the highest `X.Y.Z` release tag right now. Every production step in
`release.yml` (the `latest` image tag, Helm, the docs) and `publish-console.yml` call it right before
acting, so a re-run of an older release never rolls production back. Any GitHub API error fails
the step instead of changing the answer.

### `dispatch-helm`

Validates a release's version, source commit and image digests, mints a GitHub App token and sends
the `permesi-release` repository dispatch to `permesi/permesi-helm`. Used by `release.yml`'s Helm
job and by `dispatch-helm-release.yml`.

The automatic release always supplies all three lowercase `sha256:<64 hex>`
digests and sets `tag_only: 'false'`. The manual and reusable dispatch workflow
accepts the same full-digest inputs by default. A legacy tag-only release requires
the caller to explicitly select the boolean `tag_only` input and leave **all three**
digest inputs empty. Empty inputs alone never authorize tag-only dispatch; partial
digest sets and tag-only acknowledgement combined with any digest fail before a
GitHub App token is minted. The generated payload always includes a JSON boolean
`client_payload.tag_only`, the normalized image tags and exact service repositories.

For an intentional legacy release, run
`gh workflow run dispatch-helm-release.yml -f version=vX.Y.Z -f source_sha=<40-hex-commit> -f tag_only=true`
or select the tag-only checkbox in the manual workflow UI. Reusable workflow callers
must pass `tag_only: true` explicitly; omitting it with empty digests is rejected.

Run the local sender/receiver regression matrix with
`python3 scripts/test-dispatch-helm.py --receiver ../permesi-helm/scripts/ci/release-event.sh -v`
(Bash, jq and PyYAML required). It executes the action's real validation and JSON
generation blocks, captures curl locally without any dispatch, then runs the
supplied Helm receiver against valid and malformed payloads, including injection inputs.

Sandbox CI also qualifies the exact application OCI artifact against the selected
Helm sandbox commit. Both containment profiles use its immutable artifact ID,
archive checksum and manifest digests. A repository-scoped success status links
to the tested pair after both profiles pass. The release dispatch uses its
existing event. Sandbox runs use disposable clusters and GitHub Actions artifact
storage. Builds, scenarios, browser tests and this qualification start alongside the
tests rather than after them; `CI OK` still needs every job, the publishing jobs
wait for the tests, and `containment / record` writes the status only when `CI OK`,
coverage and both profiles passed. As soon as the candidate images exist, CI resolves the Helm sandbox head, checks
out that commit and uses its source and
profile actions for every qualification step.
