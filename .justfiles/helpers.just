# ----------------------
# API helpers
# ----------------------

genesis-token:
  #!/usr/bin/env zsh
  set -euo pipefail
  # The HAProxy frontend uses the generated or laptop-pushed mkcert root without
  # broadening the host trust store. To hit genesis directly, set
  # GENESIS_API_BASE_URL to https://genesis.permesi.localhost:8000 and
  # GENESIS_CA_PATH to the OpenBao PKI CA (certs/genesis/ca.pem).
  base="${GENESIS_API_BASE_URL:-https://genesis.permesi.localhost{{https_suffix}}}"
  ca_path="${GENESIS_CA_PATH:-}"
  if [[ -z "$ca_path" && "$base" == https://genesis.permesi.localhost* && "$base" != *:8000* ]]; then
    mkcert_ca="{{root}}/certs/mkcert-root.pem"
    if [[ -f "$mkcert_ca" ]]; then
      ca_path="$mkcert_ca"
    fi
  fi
  verify=()
  if [[ -n "$ca_path" ]]; then
    verify=(--verify "$ca_path")
  fi
  token="$(
    xh --ignore-stdin "${verify[@]}" GET "${base}/token?client_id=00000000-0000-0000-0000-000000000000" \
      | jq -er '.token'
  )"
  python3 - "$token" <<'PY'
  import base64
  import json
  import sys

  token = sys.argv[1] if len(sys.argv) > 1 else ""
  if not token:
      raise SystemExit("missing token")

  parts = token.split(".")
  if len(parts) < 3 or parts[0] != "v4" or parts[1] != "public":
      raise SystemExit("unexpected token format")

  def b64url_decode(value: str) -> bytes:
      padding = "=" * (-len(value) % 4)
      return base64.urlsafe_b64decode(value + padding)

  body = b64url_decode(parts[2])
  if len(body) < 64:
      raise SystemExit("token body too short")

  payload = body[:-64]
  claims = json.loads(payload)

  output = {"claims": claims, "token": token}

  if len(parts) > 3:
      footer = json.loads(b64url_decode(parts[3]))
      output["footer"] = footer

  print(json.dumps(output, indent=2, sort_keys=True))
  PY

# The link is printed once and works once. It needs an empty instance that never had an operator.
[doc("Print the one-time link that makes one account the first operator of the running dev stack")]
operator-link email:
  #!/usr/bin/env zsh
  set -euo pipefail
  cargo run --quiet --locked --features telemetry -p permesi --bin permesi -- operator-link \
    --email {{quote(email)}} \
    --dsn "postgres://postgres@localhost:5432/permesi" \
    --frontend-base-url "https://permesi.localhost{{https_suffix}}"

# Open the private capture UI, not the capability. The original browser follows the link.
[doc("Open the newest verification email for an exact synthetic recipient in private Mailpit")]
signup-verify-url recipient:
  #!/usr/bin/env zsh
  set -euo pipefail
  recipient={{quote(recipient)}}
  if [[ ! "${recipient:l}" =~ '^[a-z0-9._+-]+@[a-z0-9.-]+\.(test|example|invalid|localhost)$' ]]; then
    echo "Expected a plain synthetic address in a reserved development domain." >&2
    exit 1
  fi
  api="http://127.0.0.1:8025/api/v1"
  # Mailpit's `to:` search is a substring match, so keep only an exact, case-insensitive hit.
  id="$(curl -fsS --max-time 5 --get --data-urlencode "query=to:\"${recipient}\"" "${api}/search" \
    | jq -r --arg r "${recipient:l}" '[.messages[] | select(.Subject == "Verify your Permesi email address" and any(.To[]?; (.Address | ascii_downcase) == $r))][0].ID // empty')"
  if [[ ! "$id" =~ '^[A-Za-z0-9_-]+$' ]]; then
    echo "No matching verification email in private Mailpit. Check that signup and Mailpit are running." >&2
    exit 1
  fi
  if command -v xdg-open >/dev/null; then
    xdg-open "http://127.0.0.1:8025/view/${id}" >/dev/null
  else
    open "http://127.0.0.1:8025/view/${id}" >/dev/null
  fi

genesis-it: dev-start-infra
  #!/usr/bin/env zsh
  set -euo pipefail
  needs_env() {
    [[ -z "${GENESIS_TEST_DSN:-}" && -z "${GENESIS_DSN:-}" ]] \
      || [[ -z "${GENESIS_TEST_OPENBAO_URL:-}" && -z "${GENESIS_OPENBAO_URL:-}" ]] \
      || [[ -z "${GENESIS_TEST_OPENBAO_ROLE_ID:-}" && -z "${GENESIS_OPENBAO_ROLE_ID:-}" ]] \
      || [[ -z "${GENESIS_TEST_OPENBAO_SECRET_ID:-}" && -z "${GENESIS_OPENBAO_SECRET_ID:-}" ]]
  }
  # Wait for OpenBao to emit env vars, then source the .envrc for this shell.
  for _ in {1..20}; do
    if ! needs_env; then
      break
    fi
    just --quiet openbao-envrc || true
    if [[ -f .envrc ]]; then
      source .envrc
    fi
    sleep 0.5
  done
  if [[ -z "${GENESIS_TEST_DSN:-}" && -z "${GENESIS_DSN:-}" ]]; then
    echo "Set GENESIS_TEST_DSN or GENESIS_DSN to run integration tests." >&2
    exit 1
  fi
  if [[ -z "${GENESIS_TEST_OPENBAO_URL:-}" && -z "${GENESIS_OPENBAO_URL:-}" ]]; then
    echo "Set GENESIS_TEST_OPENBAO_URL or GENESIS_OPENBAO_URL to run integration tests." >&2
    exit 1
  fi
  if [[ -z "${GENESIS_TEST_OPENBAO_ROLE_ID:-}" && -z "${GENESIS_OPENBAO_ROLE_ID:-}" ]]; then
    echo "Set GENESIS_TEST_OPENBAO_ROLE_ID or GENESIS_OPENBAO_ROLE_ID to run integration tests." >&2
    exit 1
  fi
  if [[ -z "${GENESIS_TEST_OPENBAO_SECRET_ID:-}" && -z "${GENESIS_OPENBAO_SECRET_ID:-}" ]]; then
    echo "Set GENESIS_TEST_OPENBAO_SECRET_ID or GENESIS_OPENBAO_SECRET_ID to run integration tests." >&2
    exit 1
  fi
  cargo test -p genesis --test integration_token -- --ignored

[doc("Submit one synthetic message to an operator-authorized mailbox (never run in CI)")]
test-smtp-external:
  #!/usr/bin/env bash
  set -euo pipefail
  if [[ ${PERMESI_SMTP_EXTERNAL_TEST:-} != 1 ]]; then
    echo 'Set PERMESI_SMTP_EXTERNAL_TEST=1 to opt in.' >&2
    exit 1
  fi
  if [[ -z ${PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT:-} ]]; then
    echo 'Set PERMESI_SMTP_EXTERNAL_TEST_RECIPIENT to one bare mailbox.' >&2
    exit 1
  fi
  if ! result=$(cargo test --locked -p permesi --test smtp_external -- --ignored --exact operator_smtp_smoke --format terse); then
    printf '%s\n' "$result" >&2
    exit 1
  fi
  if [[ $result != *'test result: ok. 1 passed; 0 failed; 0 ignored;'* ]]; then
    echo 'Expected exactly one executed operator smoke.' >&2
    exit 1
  fi
  echo 'SMTP relay accepted one synthetic message; inbox delivery was not checked.'

# ----------------------
# Container images (podman)
# ----------------------

# The Dockerfiles copy a prebuilt static binary, built the way CI builds it. This needs the
# x86_64-unknown-linux-musl rustup target and musl-gcc on the host.
[private]
image-binaries:
  #!/usr/bin/env zsh
  set -euo pipefail
  target=x86_64-unknown-linux-musl
  CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --locked --target "${target}" -p permesi -p genesis --features permesi/telemetry,genesis/telemetry
  mkdir -p dist-bin
  cp "target/${target}/release/permesi" "target/${target}/release/genesis" dist-bin/

image-permesi: image-binaries
  podman build -f services/permesi/Dockerfile -t permesi:{{ branch }} .

image-genesis: image-binaries
  podman build -f services/genesis/Dockerfile -t genesis:{{ branch }} .

images: image-permesi image-genesis

[doc("Upgrade the last release and restore its backups with these images, signing in through a real browser")]
rehearse-recovery permesi=("permesi:" + branch) genesis=("genesis:" + branch) web="localhost/permesi-web-test":
  python3 -B scripts/rehearse-upgrade-and-restore.py {{quote(permesi)}} {{quote(genesis)}} {{quote(web)}}
