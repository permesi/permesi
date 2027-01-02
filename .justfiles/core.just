default: fmt clippy test
  @just --list

# Create the dedicated dev network (PERMESI_NET / PERMESI_SUBNET). An existing network
# must already carry the expected subnet, and a range that another podman network or
# a host route uses is reported instead of silently landing on a different subnet.
[doc("Create the dedicated permesi-net podman network (PERMESI_NET / PERMESI_SUBNET)")]
setup-network:
  #!/usr/bin/env zsh
  set -euo pipefail
  if podman network exists {{net}}; then
    current="$(podman network inspect {{net}} --format '{{{{range .Subnets}}{{{{.Subnet}} {{{{end}}')"
    current="${current% }"
    if [[ " ${current} " != *" {{subnet}} "* ]]; then
      echo "❌ podman network {{net}} uses ${current:-no subnet}, expected {{subnet}}." >&2
      echo "   Remove it (podman network rm {{net}}) or set PERMESI_SUBNET to match." >&2
      exit 1
    fi
    # Networks created before the stack label existed are accepted, with a hint.
    if [[ "$(podman network inspect {{net}} --format '{{{{index .Labels "io.permesi.stack"}}')" != "dev" ]]; then
      echo "⚠️  podman network {{net}} lacks the {{stack_label}} label (created by an older setup)." >&2
      echo "   Recreate it while the stack is stopped: just stop && podman network rm {{net}}" >&2
    fi
    exit 0
  fi
  if ! err="$(podman network create --subnet {{subnet}} --label {{stack_label}} {{net}} 2>&1 >/dev/null)"; then
    echo "❌ Could not create podman network {{net}} with subnet {{subnet}}:" >&2
    echo "   ${err}" >&2
    echo "   Pick a free range, for example: export PERMESI_SUBNET=172.31.21.0/24" >&2
    exit 1
  fi

fmt:
  cargo fmt --all -- --check

[doc("Check online that installed stable is current and matches the active compiler; install nothing")]
rust-check:
  #!/usr/bin/env bash
  set -euo pipefail
  status=0
  report="$(rustup check --no-self-update)" || status=$?
  if [[ "${status}" != 0 && "${status}" != 100 ]]; then
    echo "Could not check Rust updates; check your connection and run just rust-check again." >&2
    exit 1
  fi
  stable_status="$(printf '%s\n' "${report}" | awk '$1 ~ /^stable-/ { print; exit }')"
  printf '%s\n' "${stable_status}"
  case "$(printf '%s' "${stable_status}" | tr '[:upper:]' '[:lower:]')" in
    *" - up to date"*) ;;
    *)
      echo "Stable Rust is missing or outdated. Run: rustup update stable" >&2
      exit 1
      ;;
  esac
  stable="$(rustup run stable rustc --version)"
  active="$(rustc --version)"
  if [[ "${active}" != "${stable}" ]]; then
    echo "Active compiler: ${active}; expected stable: ${stable}." >&2
    echo "Check PATH, RUSTUP_TOOLCHAIN and rustup overrides; select the updated stable toolchain." >&2
    exit 1
  fi
  echo "Rust toolchain matches current stable: ${active}"

clippy: rust-check
  cargo clippy --locked --all-targets --all-features -- -D warnings
  cargo clippy --locked -p permesi_web --target wasm32-unknown-unknown --all-targets --all-features -- -D warnings

# Local test suite: formatting, clippy, the release web build and every workspace test. The
# mail tests need this checkout's own scenario runner, so the cargo command runs through the
# helper that builds it and then replaces itself with exactly this argv (no shell, same exit status).
test: fmt clippy web-build
  python3 "{{root}}/scripts/email-qualification.py" exec -- cargo test --workspace

verify-release: fmt clippy test web-build

[doc("Test the alert rules, and check that alerts and dashboard ask only for metrics that exist")]
metrics-check:
  python3 "{{root}}/scripts/check-metrics-files.py"

# Same candidate prerequisites as `test`, since coverage executes the mail tests too.
coverage:
  python3 "{{root}}/scripts/email-qualification.py" exec -- cargo llvm-cov --all-features --workspace

[doc("Measure fresh PostgreSQL/OpenBao fixture phases with four concurrent workers (1..10 rounds)")]
test-fixture-profile rounds="3":
  cargo run --locked -p test_support --example fixture_profile -- {{quote(rounds)}}

[doc("Verify cached service build identity in Git-less crates, Git checkouts and worktrees")]
test-build-identity:
  python3 "{{root}}/scripts/test-build-identity.py"

[doc("Report job/step timings and runner assignments for every attempt of a GitHub run")]
ci-timings run_id:
  python3 "{{root}}/scripts/ci-timings.py" {{quote(run_id)}}

build: rust-check
  cargo build --workspace

build-permesi: rust-check
  cargo build -p permesi

build-genesis: rust-check
  cargo build -p genesis

update:
  cargo update

[doc("Rewrite THIRD_PARTY_LICENSES.txt after a change of the dependencies")]
licenses:
  ./scripts/licenses

[doc("Look for known vulnerabilities in container images: archives or references")]
scan-images *images:
  ./scripts/scan-images {{images}}

clean:
  cargo clean --target-dir "{{root}}/target"

# Resolve workspace version (expects a single shared version).
_workspace-version:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! command -v jq >/dev/null 2>&1; then
        echo "❌ jq is required to resolve workspace versions." >&2
        exit 1
    fi
    versions="$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[].version' | sort -u)"
    if [[ -z "${versions}" ]]; then
        echo "❌ Failed to resolve workspace versions." >&2
        exit 1
    fi
    if [[ "$(printf '%s\n' "${versions}" | wc -l | tr -d ' ')" -ne 1 ]]; then
        echo "❌ Expected a single workspace version, found:" >&2
        printf '%s\n' "${versions}" >&2
        exit 1
    fi
    printf '%s\n' "${versions}"

# Get current version
version:
    @just --quiet _workspace-version

# Prepare a signed patch candidate
bump: (_bump-version "patch")

# Prepare a signed minor candidate
bump-minor: (_bump-version "minor")

# Prepare a signed major candidate
bump-major: (_bump-version "major")

_bump-version kind:
    #!/usr/bin/env bash
    set -euo pipefail

    fail() { printf '%s\n' "$*" >&2; exit 1; }
    [[ "$(git symbolic-ref --quiet --short HEAD)" == sandbox ]] ||
        fail "Prepare the version bump on sandbox."
    just check-clean

    checkout={{quote(root)}}
    start="$(git rev-parse HEAD)"
    scratch="$(mktemp -d)"
    candidate_checkout="$scratch/candidate"
    cleanup() {
        cd "$checkout"
        if [[ -d "$candidate_checkout" ]]; then
            git worktree remove --force "$candidate_checkout"
        fi
        if [[ -d "$scratch" ]]; then rmdir "$scratch"; fi
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    git worktree add --quiet --detach "$candidate_checkout" "$start"
    cd "$candidate_checkout"

    version_files=(Cargo.toml Cargo.lock docs/openapi/permesi.json docs/openapi/genesis.json)
    previous="$(just version)"
    cargo set-version --workspace --bump {{quote(kind)}}
    version="$(just version)"
    [[ "$version" != "$previous" && "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
        fail "Expected a new stable workspace version."
    just check-tag-not-exists "$version"
    latest="$(git tag --list | awk '/^[0-9]+\.[0-9]+\.[0-9]+$/' | sort -V | tail -n 1)"
    if [[ -n "$latest" && "$(printf '%s\n' "$latest" "$version" | sort -V | tail -n 1)" != "$version" ]]; then
        fail "Version $version is below the latest stable tag $latest."
    fi
    if git ls-files --error-unmatch -- CHANGELOG.md >/dev/null 2>&1; then
        bash scripts/release-changelog.sh release "$version"
        bash scripts/release-changelog.sh notes "$version" >/dev/null
        version_files+=(CHANGELOG.md)
    fi
    # The upgrade tests start from this version as soon as it has a tag.
    releases=services/permesi/tests/integration_server/upgrade/releases.txt
    revision="$(sed -nE 's/^const SCHEMA_REVISION: i32 = ([0-9]+);$/\1/p' services/permesi/src/api/mod.rs)"
    [[ "$revision" =~ ^[0-9]+$ ]] || fail "The service names no schema revision."
    printf '%s %s\n' "$version" "$revision" >> "$releases"
    version_files+=("$releases")
    just openapi
    just openapi-check
    for spec in docs/openapi/permesi.json docs/openapi/genesis.json; do
        jq -e --arg version "$version" '.info.version == $version' "$spec" >/dev/null ||
            fail "$spec does not match the workspace version."
    done
    exclusions=()
    for file in "${version_files[@]}"; do
        exclusions+=(":(exclude,literal)$file")
    done
    unexpected="$(git status --porcelain -- . "${exclusions[@]}")"
    [[ -z "$unexpected" ]] || fail "The bump touched unexpected files. Inspect git status."
    git diff --check
    # Stage the content itself and keep the resulting tree: neither cached file timestamps nor
    # a commit hook may then drop, add or change anything unnoticed.
    for file in "${version_files[@]}"; do
        blob="$(git hash-object -w -- "$file")"
        git update-index --cacheinfo "100644,$blob,$file"
    done
    expected_tree="$(git write-tree)"
    git commit -S -m "Bump version to $version"
    candidate="$(git rev-parse HEAD)"
    [[ "$(git rev-parse "$candidate^{tree}")" == "$expected_tree" ]] ||
        fail "The bump commit does not contain exactly the new version files."
    [[ "$(git rev-list --parents -n 1 "$candidate")" == "$candidate $start" ]] ||
        fail "The bump commit does not directly follow $start."
    # Clean up first, so that moving sandbox is the last step that can fail.
    cleanup
    [[ "$(git symbolic-ref --quiet --short HEAD)" == sandbox && "$(git rev-parse HEAD)" == "$start" ]] ||
        fail "Checkout changed during the bump."
    just check-clean
    git merge --ff-only "$candidate"
    printf 'Prepared %s at %s. Push the candidate to sandbox for CI.\n' "$version" "$candidate"

# Check if working directory is clean
check-clean:
    #!/usr/bin/env bash
    if [[ -n $(git status --porcelain) ]]; then
        echo "❌ Working directory is not clean. Commit or stash your changes first."
        git status --short
        exit 1
    fi
    echo "✅ Working directory is clean"

# Check if tag already exists for a given version
check-tag-not-exists version:
    #!/usr/bin/env bash
    set -euo pipefail
    version="{{version}}"

    git fetch --tags --quiet

    if git rev-parse -q --verify "refs/tags/${version}" >/dev/null 2>&1; then
        echo "❌ Tag ${version} already exists!"
        exit 1
    fi

    echo "✅ No tag exists for version ${version}"

# Releases run .github/workflows/release.yml on develop: it checks that the commit passed
# Test & Build and that the version (Cargo.toml, Cargo.lock and both OpenAPI specs'
# info.version) is new, then builds and publishes everything. `main` only allows the
# operator to push, and a protected branch refuses an update while a `CI OK` check of the
# same commit is still pending (develop's own Test & Build), so once the run has succeeded
# this recipe waits for that run and then fast-forwards `main` to the released commit. The
# operator bumps the version beforehand, as the last commit of the work.

# Reuse or start the Release workflow, then fast-forward main.
release run_id="":
    bash "{{root}}/scripts/release.sh" {{quote(run_id)}}

# Publish the web console of the highest release on permesi.com, after its API was upgraded.
publish-console:
    #!/usr/bin/env bash
    set -euo pipefail
    version="$(gh release view --json tagName --jq .tagName)"
    gh workflow run publish-console.yml --ref main -f "version=${version}"
    echo "Publishing the console of ${version}. Follow it with: gh run list --workflow publish-console.yml"

# ----------------------
# Sandbox branch helpers
# ----------------------

# Squash all sandbox commits onto origin/develop and force-push the sandbox branch.
# Requires a clean working tree and a branch that contains the base: squashing one that lags
# behind would undo the commits it lacks.
# Usage:
#   just sandbox-squash
#   just sandbox-squash "commit message"
sandbox-squash message="" base="origin/develop": check-clean
    #!/usr/bin/env bash
    set -euo pipefail

    message={{quote(message)}}
    base={{quote(base)}}
    current_branch="$(git branch --show-current)"

    if [[ "${current_branch}" == "develop" || "${current_branch}" == "main" ]]; then
        echo "❌ Refusing to rewrite ${current_branch}. Run from a disposable branch." >&2
        exit 1
    fi

    git fetch origin --quiet
    if ! git rev-parse --verify "${base}" >/dev/null 2>&1; then
        echo "❌ Base ref '${base}' not found. Use e.g. base=origin/develop." >&2
        exit 1
    fi

    if ! git merge-base --is-ancestor "${base}" HEAD; then
        echo "❌ This branch lacks commits of ${base}; squashing it would undo them. Merge or rebase first." >&2
        exit 1
    fi

    git reset --soft "${base}"
    git add -A

    if git diff --cached --quiet; then
        echo "❌ No changes to commit after soft reset." >&2
        exit 1
    fi

    change_stats="$(
      git diff --cached --name-status | awk '
      BEGIN {added=0; modified=0; deleted=0;}
      {
        code = substr($1, 1, 1);
        if (code == "A") {
          added++;
        } else if (code == "D") {
          deleted++;
        } else {
          modified++;
        }
      }
      END {
        printf "added: %d, modified: %d, deleted: %d", added, modified, deleted
      }'
    )"
    file_list="$(git diff --cached --name-only | sed 's/^/- /')"
    detail_body="$(printf '%s\n\n%s' "${change_stats}" "${file_list}")"

    if [[ -n "${message}" ]]; then
        git commit -m "${message}" -m "${detail_body}"
    else
        git commit -m "squash $(date +%Y-%m-%d)" -m "${detail_body}"
    fi
    git push --force-with-lease origin HEAD
