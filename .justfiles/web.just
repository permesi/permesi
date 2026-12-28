web: web-clean
  #!/usr/bin/env zsh
  set -euo pipefail
  mkdir -p {{root}}/.tmp/xdg-cache
  cd {{root}}/apps/web
  npm run css:watch &
  css_pid=$!
  cleanup() {
    if kill -0 "$css_pid" >/dev/null 2>&1; then
      kill "$css_pid" >/dev/null 2>&1 || true
    fi
  }
  trap cleanup EXIT INT TERM
  # The two URLs are compiled into the WASM, so local-stack URLs are rebuilt from the
  # effective PERMESI_HTTPS_PORT (environment, then .envrc, then 443): a value
  # inherited from a long-lived Herdr or tmux server may carry an older port. A URL
  # pointing anywhere but the local stack is an intentional override and kept.
  if [[ -z "${PERMESI_API_BASE_URL:-}" || "${PERMESI_API_BASE_URL}" == https://*.permesi.localhost* ]]; then
    PERMESI_API_BASE_URL="https://auth.permesi.localhost{{https_suffix}}"
  fi
  if [[ -z "${PERMESI_TOKEN_BASE_URL:-}" || "${PERMESI_TOKEN_BASE_URL}" == https://*.permesi.localhost* ]]; then
    PERMESI_TOKEN_BASE_URL="https://genesis.permesi.localhost{{https_suffix}}"
  fi
  : "${PERMESI_CLIENT_ID:=00000000-0000-0000-0000-000000000000}"
  XDG_CACHE_HOME="{{root}}/.tmp/xdg-cache" \
    PERMESI_API_BASE_URL="${PERMESI_API_BASE_URL}" \
    PERMESI_TOKEN_BASE_URL="${PERMESI_TOKEN_BASE_URL}" \
    PERMESI_CLIENT_ID="${PERMESI_CLIENT_ID}" \
  env -u NO_COLOR trunk serve --verbose --address 0.0.0.0 --port 8081 --dist dist-dev

web-build dist_dir="": web-node-setup
  #!/usr/bin/env zsh
  set -euo pipefail
  if ! command -v trunk >/dev/null 2>&1; then
    just web-setup
  fi
  mkdir -p {{root}}/.tmp/xdg-cache
  cd {{root}}/apps/web
  dist_dir="{{dist_dir}}"
  if [[ -z "$dist_dir" ]]; then
    dist_dir="dist"
    if pgrep -f "trunk serve" >/dev/null 2>&1; then
      dist_dir="dist-build"
      echo "Detected running trunk serve; building into ${dist_dir} to avoid staging conflicts."
    fi
  fi
  mkdir -p "${dist_dir}"
  rm -rf "${dist_dir}/.stage"
  mkdir -p "${dist_dir}/.stage"
  : "${PERMESI_API_BASE_URL:=https://auth.permesi.localhost{{https_suffix}}}"
  : "${PERMESI_TOKEN_BASE_URL:=https://genesis.permesi.localhost{{https_suffix}}}"
  : "${PERMESI_CLIENT_ID:=00000000-0000-0000-0000-000000000000}"
  XDG_CACHE_HOME="{{root}}/.tmp/xdg-cache" \
    PERMESI_API_BASE_URL="${PERMESI_API_BASE_URL}" \
    PERMESI_TOKEN_BASE_URL="${PERMESI_TOKEN_BASE_URL}" \
    PERMESI_CLIENT_ID="${PERMESI_CLIENT_ID}" \
    env -u NO_COLOR trunk build --release --dist "${dist_dir}"
  if [[ "${dist_dir}" != "dist" ]]; then
    echo "Build output available at apps/web/${dist_dir}"
  fi
  if [[ ! -s assets/app.gen.css ]]; then
    echo "Missing generated CSS: apps/web/assets/app.gen.css" >&2
    exit 1
  fi

web-clean: web-node-setup
  #!/usr/bin/env zsh
  set -euo pipefail
  if ! command -v trunk >/dev/null 2>&1; then
    just web-setup
  fi
  rm -rf {{root}}/.tmp/xdg-cache
  mkdir -p {{root}}/.tmp/xdg-cache
  cd {{root}}/apps/web
  XDG_CACHE_HOME="{{root}}/.tmp/xdg-cache" env -u NO_COLOR trunk clean --dist dist-dev
  npm run css:build
  if [[ ! -s assets/app.gen.css ]]; then
    echo "Missing generated CSS: apps/web/assets/app.gen.css" >&2
    exit 1
  fi

[doc("Build the web image from apps/web/dist and check what it forwards to the API")]
web-test-image:
  podman build -f apps/web/Dockerfile -t localhost/permesi-web-test .
  python3 -B scripts/test-web-image.py localhost/permesi-web-test

web-check:
  cargo check -p permesi_web

[doc("Build and smoke-test the OAuth console in Chromium against isolated API fixtures")]
web-test-browser:
  #!/usr/bin/env zsh
  set -euo pipefail
  dist_dir="dist"
  if pgrep -f "trunk serve" >/dev/null 2>&1; then
    dist_dir="dist-build"
  fi
  just web-build "$dist_dir"
  just web-test-browser-built "$dist_dir"

[doc("Run console and real PostgreSQL browser tests against an already built Web distribution")]
web-test-browser-built dist_dir="dist":
  #!/usr/bin/env zsh
  set -euo pipefail
  dist="{{root}}/apps/web/{{dist_dir}}"
  if [[ ! -f "${dist}/index.html" ]]; then
    echo "Missing built Web distribution: ${dist}/index.html" >&2
    exit 1
  fi
  tests=(
    api::handlers::authorize::tests::authorize_browser_real_postgres_consent_and_redirect
    api::handlers::auth::tests::application_deletion::application_deletion_browser_real_opaque_and_postgres
    api::handlers::applications::tests::browser::applications_browser_real_postgres
  )
  # libtest exits successfully when a filter matches nothing; require every exact test first.
  for test_name in "${tests[@]}"; do
    listed="$(cargo test --locked -p permesi --lib -- --ignored --list --format terse --exact "$test_name")"
    if [[ "$listed" != "${test_name}: test" ]]; then
      echo "Required browser test is missing: ${test_name}" >&2
      exit 1
    fi
  done
  node {{root}}/apps/web/tests/browser_files.test.mjs
  PERMESI_WEB_TEST_DIST="${dist}" node {{root}}/apps/web/tests/verify_email.mjs
  PERMESI_WEB_TEST_DIST="${dist}" node {{root}}/apps/web/tests/oauth_console.mjs
  for test_name in "${tests[@]}"; do
    PERMESI_WEB_TEST_DIST="${dist}" cargo test --locked -p permesi --lib -- --ignored --exact "$test_name"
  done

web-setup:
  #!/usr/bin/env zsh
  set -euo pipefail
  mkdir -p {{root}}/.tmp
  rustup target add wasm32-unknown-unknown
  if ! command -v trunk >/dev/null 2>&1; then
    {{root}}/scripts/install-trunk
  fi

web-node-setup:
  #!/usr/bin/env zsh
  set -euo pipefail
  if ! command -v node >/dev/null 2>&1; then
    echo "Install Node.js to build Tailwind assets." >&2
    exit 1
  fi
  if ! command -v npm >/dev/null 2>&1; then
    echo "Install npm to build Tailwind assets." >&2
    exit 1
  fi
  cd {{root}}/apps/web
  npm install

web-css-watch: web-node-setup
  #!/usr/bin/env zsh
  set -euo pipefail
  cd {{root}}/apps/web
  npm run css:build
  npm run css:watch

web-css-build: web-node-setup
  #!/usr/bin/env zsh
  set -euo pipefail
  cd {{root}}/apps/web
  npm run css:build

[doc("Install or update the user-local Firefox Developer Edition")]
firefox-install:
  "{{root}}/scripts/install-firefox-developer-edition"

[doc("Launch an isolated Firefox profile for development")]
firefox:
  #!/usr/bin/env zsh
  set -euo pipefail
  script="{{root}}/firefox-dev.sh"
  if [[ ! -x "$script" ]]; then
    echo "Missing executable: ${script}" >&2
    exit 1
  fi
  nohup "$script" >/tmp/firefox-dev.log 2>&1 &
  disown
  echo "Firefox dev launched (log: /tmp/firefox-dev.log)"
