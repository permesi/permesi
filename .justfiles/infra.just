# The data directory is keyed by major version (db/data/19), so a major upgrade
# starts from a fresh cluster instead of failing on an incompatible one.
[doc("Start the dev PostgreSQL container and wait until its bootstrap finished")]
postgres: setup-network
  #!/usr/bin/env zsh
  set -euo pipefail
  owner="io.permesi.dev-root={{root}}"
  if [[ -n "$(podman ps -aq --filter 'name=^postgres-permesi$')" ]]; then
    if [[ -z "$(podman ps -q --filter 'name=^postgres-permesi$' --filter "label=$owner")" ]]; then
      echo "postgres-permesi exists but is not running for this checkout; left untouched." >&2
      exit 1
    fi
    just postgres-wait
    exit
  fi
  sh "{{root}}/.justfiles/dev-db.sh" prepare "{{root}}/db/data/{{postgres_major}}"
  mkdir -p db/log/postgres
  # The local config preloads pg_stat_statements; do not track password-bearing role DDL.
  podman run --rm -d --name postgres-permesi \
      --network {{net}} \
      --label {{stack_label}} \
      --label "$owner" \
      -e POSTGRES_USER=postgres \
      -e POSTGRES_HOST_AUTH_METHOD=trust \
      -e PGDATA=/db/data/{{postgres_major}} \
      -p {{publish_ip}}5432:5432 \
      -v {{root}}/db:/db \
      -v {{root}}/db/config/postgres:/etc/postgresql/config \
      -v {{root}}/.justfiles/dev-db.sh:/docker-entrypoint-initdb.d/00-dev-db.sh:ro \
      --userns keep-id:uid={{ uid }},gid={{ gid }} \
      --user {{ uid }}:{{ gid }} \
      {{postgres_image}} \
      postgres -c config_file=/etc/postgresql/config/postgresql.conf -c pg_stat_statements.track_utility=off
  just postgres-wait

# Ready means the final server answers on TCP and the bootstrap created both
# databases. The image's init-time server listens only on its Unix socket, so a
# socket pg_isready would report ready while 00_init.sql is still running.
[doc("Wait (bounded) until PostgreSQL accepts TCP connections and both databases exist")]
postgres-wait:
  #!/usr/bin/env zsh
  set -euo pipefail
  for _ in {1..300}; do
    if [[ -z "$(podman ps -q --filter 'name=^postgres-permesi$')" ]]; then
      echo "postgres-permesi exited during startup:" >&2
      podman logs --tail 40 postgres-permesi >&2 2>/dev/null || true
      exit 1
    fi
    if podman exec postgres-permesi pg_isready -q -h 127.0.0.1 -U postgres 2>/dev/null \
      && [[ "$(podman exec postgres-permesi psql -h 127.0.0.1 -U postgres -d postgres -Atc \
        "SELECT count(*) FROM pg_database WHERE datname IN ('permesi','genesis')" 2>/dev/null)" == "2" ]]; then
      exit 0
    fi
    sleep 0.2
  done
  echo "postgres-permesi did not become ready within 60s:" >&2
  podman logs --tail 40 postgres-permesi >&2 || true
  exit 1

k8s-logs target="permesi" since="10m":
  #!/usr/bin/env zsh
  set -euo pipefail

  case "{{ target }}" in
    permesi|genesis|web)
      namespace="permesi-test"
      selector="app.kubernetes.io/name={{ target }}"
      container="{{ target }}"
      ;;
    gateway|envoy)
      namespace="envoy-gateway-system"
      selector="gateway.envoyproxy.io/owning-gateway-name=shared"
      container="envoy"
      ;;
    *)
      echo "Unknown target: {{ target }}" >&2
      echo "Use one of: permesi, genesis, web, gateway" >&2
      exit 1
      ;;
  esac

  kubectl logs \
    -n "$namespace" \
    -l "$selector" \
    -c "$container" \
    --since "{{ since }}" \
    --prefix \
    --max-log-requests=10 \
    -f

k8s-logs-permesi since="10m":
  just k8s-logs permesi "{{ since }}"

k8s-logs-genesis since="10m":
  just k8s-logs genesis "{{ since }}"

k8s-logs-web since="10m":
  just k8s-logs web "{{ since }}"

k8s-logs-gateway since="10m":
  just k8s-logs gateway "{{ since }}"

postgres-stop: (_dev-owner-guard "container" "postgres-permesi")
  podman stop postgres-permesi || true

db-verify:
  #!/usr/bin/env zsh
  set -euo pipefail
  if [[ -z "$(podman ps -q --filter 'name=^postgres-permesi$')" ]]; then
    echo "postgres-permesi is not running. Run: just postgres" >&2
    exit 1
  fi
  podman exec -i postgres-permesi psql -U openbao_permesi -d permesi -v ON_ERROR_STOP=1 -f /db/sql/verify_permesi.sql

db-bootstrap:
  #!/usr/bin/env zsh
  set -euo pipefail
  if [[ -z "$(podman ps -q --filter 'name=^postgres-permesi$' --filter 'label=io.permesi.dev-root={{root}}')" ]]; then
    echo "No postgres-permesi running for this checkout. Run: just postgres" >&2
    exit 1
  fi
  just postgres-wait
  podman exec postgres-permesi /docker-entrypoint-initdb.d/00-dev-db.sh bootstrap

[doc("Upgrade both databases to the schema of this checkout; stop the services first")]
db-upgrade:
  #!/usr/bin/env zsh
  set -euo pipefail
  if [[ -z "$(podman ps -q --filter 'name=^postgres-permesi$' --filter 'label=io.permesi.dev-root={{root}}')" ]]; then
    echo "No postgres-permesi running for this checkout. Run: just postgres" >&2
    exit 1
  fi
  for service in permesi genesis; do
    podman exec postgres-permesi psql -Xw -U "openbao_$service" -d "$service" -f "/db/sql/upgrade_$service.sql"
  done

jaeger: setup-network
  #!/usr/bin/env zsh
  set -euo pipefail
  if [[ -n "$(podman ps -q --filter 'name=^{{jaeger_ctr}}$')" ]]; then
    echo "jaeger already running"
    exit 0
  fi
  podman run --replace --rm -d --name {{jaeger_ctr}} \
    --network {{net}} \
    --label {{stack_label}} \
    -e COLLECTOR_ZIPKIN_HOST_PORT=:9411 \
    -p {{publish_ip}}6831:6831/udp \
    -p {{publish_ip}}6832:6832/udp \
    -p {{publish_ip}}5778:5778 \
    -p {{publish_ip}}16686:16686 \
    -p {{publish_ip}}4317:4317 \
    -p {{publish_ip}}4318:4318 \
    -p {{publish_ip}}14250:14250 \
    -p {{publish_ip}}14268:14268 \
    -p {{publish_ip}}14269:14269 \
    -p {{publish_ip}}9411:9411 \
  {{jaeger_image}}

jaeger-stop:
  podman stop {{jaeger_ctr}} || true

# Mailpit is the capture-only SMTP sink for local mail. It publishes on fixed host
# loopback ports whatever PERMESI_BIND_ADDR says, because captured mail must never leave
# the machine, and it keeps messages in memory only, so a restart empties the inbox.
# Nothing here relays, forwards or calls webhooks. The recipes touch a container named
# {{mailpit_ctr}} only after checking the checkout label and verifying
# that its image, network, MP_* options, command, mounts and published ports are exactly
# what `just mailpit` creates; anything else is refused and left running.

# Use the inspected ID for every subsequent operation, so a concurrent replacement is safe.
_mailpit-guard:
  #!/bin/sh
  exec sh "{{root}}/.justfiles/mailpit-guard.sh" "{{mailpit_ctr}}" "{{root}}" "{{mailpit_image}}" "{{net}}" {{mailpit_env}}

# Idempotent: a healthy owned container is reused (same container ID), an unhealthy or
# stopped owned one is recreated, a foreign one or a busy port is a deterministic error.
[doc("Start the private capture-only Mailpit (SMTP 127.0.0.1:1025, UI and API 127.0.0.1:8025)")]
mailpit: setup-network
  #!/usr/bin/env zsh
  set -euo pipefail
  # Ready means the container's own `readyz` check passes and the REST API answers.
  wait_ready() {
    local _
    for _ in {1..50}; do
      if podman healthcheck run "$1" >/dev/null 2>&1 \
        && curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:8025/api/v1/info 2>/dev/null; then
        return 0
      fi
      sleep 0.5
    done
    return 1
  }
  port_busy() {
    if command -v ss >/dev/null 2>&1; then
      [[ -n "$(ss -Hltn "sport = :$1" 2>/dev/null)" ]]
    else
      lsof -t -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
    fi
  }
  # A plain assignment, so the guard's refusal of a foreign container aborts the recipe.
  state="$(just --quiet _mailpit-guard)"
  if [[ "$state" != "absent" ]]; then
    running="$(podman ps -q --filter "id=$state")"
    if [[ -n "$running" ]] && wait_ready "$state"; then
      echo "{{mailpit_ctr}} already running and healthy"
      exit 0
    fi
    echo "{{mailpit_ctr}} is not healthy; recreating it."
    podman rm --force "$state" >/dev/null
  fi
  for p in 1025 8025; do
    if port_busy "$p"; then
      echo "Port ${p} is already in use by another listener, so {{mailpit_ctr}} was not started and nothing was stopped." >&2
      echo "Free the port (see: ss -ltnp 'sport = :${p}'), then run: just mailpit" >&2
      exit 1
    fi
  done
  env_args=()
  for kv in {{mailpit_env}}; do
    env_args+=(-e "$kv")
  done
  if ! state="$(podman run --rm -d --name {{mailpit_ctr}} \
      --network {{net}} \
      --label {{stack_label}} --label "io.permesi.dev-root={{root}}" \
      -p 127.0.0.1:1025:1025 \
      -p 127.0.0.1:8025:8025 \
      "${env_args[@]}" \
      --health-cmd '/mailpit readyz' \
      --health-interval disable \
      --health-timeout 3s \
      --health-retries 3 \
      {{mailpit_image}})"; then
    echo "Could not start {{mailpit_ctr}} (a host port may have been taken meanwhile)." >&2
    exit 1
  fi
  if ! wait_ready "$state"; then
    echo "{{mailpit_ctr}} did not become ready within 25s:" >&2
    podman logs --tail 20 "$state" >&2 || true
    podman rm --force "$state" >/dev/null 2>&1 || true
    exit 1
  fi
  echo "{{mailpit_ctr}} ready: SMTP 127.0.0.1:1025, UI and API http://127.0.0.1:8025"

[doc("Stop the private Mailpit (its captured mail is lost); refuses a container it does not own")]
mailpit-stop:
  #!/usr/bin/env zsh
  set -euo pipefail
  # A plain assignment, so the guard's refusal of a foreign container aborts the recipe.
  state="$(just --quiet _mailpit-guard)"
  if [[ "$state" == "absent" ]]; then
    echo "{{mailpit_ctr}} is not running"
    exit 0
  fi
  podman stop --time 5 "$state" >/dev/null
  podman rm --force --ignore "$state" >/dev/null
  echo "Stopped {{mailpit_ctr}}"

# Start local RustFS S3-compatible object storage (127.0.0.1:9000) and provision the avatar bucket.
[doc("Start RustFS S3 object storage (127.0.0.1:9000) and ensure the avatar bucket exists")]
rustfs: setup-network
  #!/usr/bin/env zsh
  set -euo pipefail
  owner="io.permesi.dev-root={{root}}"
  wait_ready() {
    local _
    for _ in {1..60}; do
      if curl -fsS --noproxy '*' --max-time 2 -o /dev/null http://127.0.0.1:9000/health/ready 2>/dev/null; then
        return 0
      fi
      sleep 0.5
    done
    return 1
  }
  port_busy() {
    if command -v ss >/dev/null 2>&1; then
      [[ -n "$(ss -Hltn "sport = :$1" 2>/dev/null)" ]]
    else
      lsof -t -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
    fi
  }
  existing="$(podman ps -aq --filter "name=^{{rustfs_ctr}}$")"
  if [[ -n "$existing" ]]; then
    if [[ -z "$(podman ps -aq --filter "name=^{{rustfs_ctr}}$" --filter "label=${owner}")" ]]; then
      echo "{{rustfs_ctr}} exists but is not owned by this checkout; left untouched." >&2
      exit 1
    fi
    if [[ -n "$(podman ps -q --filter "id=$existing")" ]] && wait_ready; then
      python3 "{{root}}/scripts/rustfs-init-bucket.py" "http://127.0.0.1:9000" "{{rustfs_bucket}}" "{{rustfs_access_key}}" "{{rustfs_secret_key}}"
      echo "{{rustfs_ctr}} already running and healthy (bucket: {{rustfs_bucket}})"
      exit 0
    fi
    echo "{{rustfs_ctr}} is not healthy; recreating it."
    podman rm --force "$existing" >/dev/null
  fi
  if port_busy 9000; then
    echo "Port 9000 is already in use by another listener, so {{rustfs_ctr}} was not started." >&2
    exit 1
  fi
  if podman volume inspect {{rustfs_volume}} >/dev/null 2>&1; then
    vol_owner="$(podman volume inspect {{rustfs_volume}} --format '{{{{index .Labels "io.permesi.dev-root"}}' 2>/dev/null || true)"
    if [[ "$vol_owner" != "{{root}}" ]]; then
      echo "Volume {{rustfs_volume}} exists but is not owned by this checkout; refusing to reuse." >&2
      exit 1
    fi
  else
    podman volume create --label {{stack_label}} --label "$owner" {{rustfs_volume}} >/dev/null
  fi
  if ! state="$(podman run --rm -d --name {{rustfs_ctr}} \
      --network {{net}} \
      --label {{stack_label}} --label "$owner" \
      -p 127.0.0.1:9000:9000 \
      -v {{rustfs_volume}}:/data \
      -e RUSTFS_ACCESS_KEY="{{rustfs_access_key}}" \
      -e RUSTFS_SECRET_KEY="{{rustfs_secret_key}}" \
      {{rustfs_image}})"; then
    echo "Could not start {{rustfs_ctr}}." >&2
    exit 1
  fi
  if ! wait_ready; then
    echo "{{rustfs_ctr}} did not become ready within 30s:" >&2
    podman logs --tail 20 "$state" >&2 || true
    podman rm --force "$state" >/dev/null 2>&1 || true
    exit 1
  fi
  python3 "{{root}}/scripts/rustfs-init-bucket.py" "http://127.0.0.1:9000" "{{rustfs_bucket}}" "{{rustfs_access_key}}" "{{rustfs_secret_key}}"
  echo "{{rustfs_ctr}} ready: S3 API http://127.0.0.1:9000, bucket {{rustfs_bucket}}"

[doc("Stop the local RustFS container (preserves volume data); refuses a foreign container")]
rustfs-stop:
  #!/usr/bin/env zsh
  set -euo pipefail
  owner="io.permesi.dev-root={{root}}"
  existing="$(podman ps -aq --filter "name=^{{rustfs_ctr}}$")"
  if [[ -z "$existing" ]]; then
    echo "{{rustfs_ctr}} is not running"
    exit 0
  fi
  if [[ -z "$(podman ps -aq --filter "name=^{{rustfs_ctr}}$" --filter "label=${owner}")" ]]; then
    echo "{{rustfs_ctr}} exists but is not owned by this checkout; refusing to stop." >&2
    exit 1
  fi
  podman stop --time 5 "$existing" >/dev/null
  podman rm --force --ignore "$existing" >/dev/null
  echo "Stopped {{rustfs_ctr}}"

[doc("Stop RustFS and delete its persistent dev avatar volume")]
rustfs-reset: rustfs-stop
  #!/usr/bin/env zsh
  set -euo pipefail
  if podman volume inspect {{rustfs_volume}} >/dev/null 2>&1; then
    vol_owner="$(podman volume inspect {{rustfs_volume}} --format '{{{{index .Labels "io.permesi.dev-root"}}' 2>/dev/null || true)"
    if [[ "$vol_owner" != "{{root}}" ]]; then
      echo "Volume {{rustfs_volume}} exists but is not owned by this checkout; refusing to remove." >&2
      exit 1
    fi
    podman volume rm {{rustfs_volume}} >/dev/null
    echo "Removed RustFS data volume {{rustfs_volume}}."
  fi

[doc("Restart Mailpit and empty its inbox, without touching PostgreSQL or OpenBao")]
mailpit-restart: mailpit-stop mailpit

mkcert-local:
  #!/usr/bin/env zsh
  set -euo pipefail
  if ! command -v mkcert >/dev/null 2>&1; then
    if [[ "$(uname -s)" == "Darwin" ]]; then
      echo "mkcert not found. Install it first (macOS): brew install mkcert nss" >&2
    else
      echo "mkcert not found. Install it first: https://github.com/FiloSottile/mkcert" >&2
    fi
    exit 1
  fi
  mkdir -p {{root}}/config/haproxy/certs
  cert="{{root}}/config/haproxy/certs/permesi.localhost.pem"
  if [[ -f "$cert" ]]; then
    chmod 0600 "$cert"
    echo "TLS cert already exists: $cert"
    exit 0
  fi
  mkcert -install
  mkdir -p {{root}}/certs
  caroot="$(mkcert -CAROOT)"
  root_ca="${caroot}/rootCA.pem"
  if [[ -f "$root_ca" ]]; then
    cp "$root_ca" "{{root}}/certs/mkcert-root.pem"
    chmod 0644 "{{root}}/certs/mkcert-root.pem"
  else
    echo "mkcert root CA not found at: $root_ca" >&2
  fi
  mkcert -key-file {{root}}/config/haproxy/certs/permesi.localhost-key.pem \
    -cert-file {{root}}/config/haproxy/certs/permesi.localhost-cert.pem \
    "localhost" "127.0.0.1" "::1" "*.localhost" \
    "permesi.localhost" "auth.permesi.localhost" "genesis.permesi.localhost" "*.permesi.localhost"
  # The combined file holds the private key: owner-only. HAProxy runs with your
  # uid (--userns keep-id), so it can still read it.
  (umask 077 && cat {{root}}/config/haproxy/certs/permesi.localhost-cert.pem \
    {{root}}/config/haproxy/certs/permesi.localhost-key.pem \
    > {{root}}/config/haproxy/certs/permesi.localhost.pem)
  chmod 0600 {{root}}/config/haproxy/certs/permesi.localhost.pem
  echo "Wrote {{root}}/config/haproxy/certs/permesi.localhost.pem"
  if [[ "$(uname -s)" == "Linux" ]]; then
    echo "If HTTPS still fails for server-side fetches, run: just mkcert-trust"
  fi

mkcert-trust:
  #!/usr/bin/env zsh
  set -euo pipefail
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "mkcert-trust is Linux-only; macOS/Windows use mkcert -install."
    exit 0
  fi
  if ! command -v mkcert >/dev/null 2>&1; then
    echo "mkcert not found. Install it first: https://github.com/FiloSottile/mkcert" >&2
    exit 1
  fi
  caroot="$(mkcert -CAROOT)"
  root_ca="${caroot}/rootCA.pem"
  if [[ ! -f "$root_ca" ]]; then
    echo "mkcert root CA not found at: $root_ca" >&2
    echo "Run: mkcert -install" >&2
    exit 1
  fi
  if command -v update-ca-certificates >/dev/null 2>&1; then
    sudo install -m 0644 "$root_ca" /usr/local/share/ca-certificates/mkcert-permesi.crt
    sudo update-ca-certificates
    echo "Installed mkcert root CA via update-ca-certificates."
    exit 0
  fi
  if [[ -d /etc/ca-certificates/trust-source/anchors ]]; then
    sudo install -m 0644 "$root_ca" /etc/ca-certificates/trust-source/anchors/mkcert-permesi.crt
    if command -v trust >/dev/null 2>&1; then
      sudo trust extract-compat
    fi
    echo "Installed mkcert root CA via p11-kit trust-source anchors."
    exit 0
  fi
  if command -v trust >/dev/null 2>&1; then
    sudo trust anchor "$root_ca"
    echo "Installed mkcert root CA via trust anchor."
    exit 0
  fi
  if command -v update-ca-trust >/dev/null 2>&1; then
    sudo install -m 0644 "$root_ca" /etc/pki/ca-trust/source/anchors/mkcert-permesi.crt
    sudo update-ca-trust
    echo "Installed mkcert root CA via update-ca-trust."
    exit 0
  fi
  echo "No known system trust tool found. Install p11-kit (trust) or ca-certificates tools." >&2
  exit 1

dev-tls-certs:
  #!/usr/bin/env zsh
  set -euo pipefail
  if ! command -v podman >/dev/null 2>&1; then
    echo "podman not found; install it first." >&2
    exit 1
  fi
  if ! command -v jq >/dev/null 2>&1; then
    echo "jq not found; install it first." >&2
    exit 1
  fi
  keys="{{root}}/openbao/keys.json"
  if [[ ! -f "$keys" ]]; then
    echo "Missing ${keys}. Run: just openbao-init" >&2
    exit 1
  fi
  if [[ -z "$(podman ps -q --filter 'name=^{{openbao_ctr}}$')" ]]; then
    echo "OpenBao container not running. Run: just openbao-persist-ready" >&2
    exit 1
  fi
  certs_dir="{{root}}/certs"
  if [[ -x /bin/chmod ]]; then
    chmod_bin="/bin/chmod"
  elif [[ -x /usr/bin/chmod ]]; then
    chmod_bin="/usr/bin/chmod"
  else
    chmod_bin="chmod"
  fi
  root_token="$(jq -r '.root_token' "$keys")"
  openbao_addr="http://127.0.0.1:8200"

  ensure_dir() {
    local dir="$1"
    if [[ -d "$dir" ]]; then
      return 0
    fi
    mkdir -p "$dir"
    "$chmod_bin" 0700 "$dir"
  }

  write_file() {
    local path="$1"
    local mode="$2"
    local content="$3"
    local dir="${path:h}"
    ensure_dir "$dir"
    printf '%s\n' "$content" > "$path"
    "$chmod_bin" "$mode" "$path"
  }

  issue_cert() {
    local service="$1"
    local common_name="$2"
    local alt_names="$3"
    local out_dir="${certs_dir}/${service}"

    ensure_dir "$out_dir"

    cert_json="$(
      podman exec -e BAO_ADDR="$openbao_addr" -e BAO_TOKEN="$root_token" \
        {{openbao_ctr}} bao write -format=json "pki-int/issue/${service}-runtime" \
        "common_name=${common_name}" \
        "alt_names=${alt_names}" \
        "ttl=24h"
    )"

    tls_cert="$(jq -er '.data.certificate' <<<"$cert_json")"
    tls_key="$(jq -er '.data.private_key' <<<"$cert_json")"
    issuing_ca="$(jq -er '.data.issuing_ca' <<<"$cert_json")"
    ca_chain="$(jq -er '.data.ca_chain | join("\n")' <<<"$cert_json")"

    write_file "${out_dir}/tls.crt" 0644 "$tls_cert"
    write_file "${out_dir}/tls.key" 0600 "$tls_key"
    if [[ -n "$ca_chain" ]]; then
      full_ca="${ca_chain}"
    else
      full_ca="${issuing_ca}"
    fi
    write_file "${out_dir}/ca.pem" 0644 "$full_ca"

    # Create PEM bundle: Key + Cert + CA
    bundle_content="$(printf '%s\n%s\n%s' "${tls_key}" "${tls_cert}" "${full_ca}")"
    write_file "${out_dir}/tls.bundle.pem" 0600 "${bundle_content}"
  }

  issue_cert permesi "auth.permesi.localhost" "auth.permesi.localhost"
  issue_cert genesis "genesis.permesi.localhost" "genesis.permesi.localhost"
  echo "Wrote TLS certs and bundles to ${certs_dir}/permesi and ${certs_dir}/genesis."

haproxy-start: setup-network
  #!/usr/bin/env zsh
  set -euo pipefail
  cfg="{{root}}/config/haproxy/haproxy.cfg"
  cert="{{root}}/config/haproxy/certs/permesi.localhost.pem"
  backend_ca="{{root}}/certs/permesi/ca.pem"
  if [[ ! -f "$cfg" ]]; then
    echo "Missing HAProxy config: $cfg" >&2
    exit 1
  fi
  if [[ ! -f "$cert" ]]; then
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
      # Over SSH the browser runs on another machine, which would not trust a CA
      # generated here; the laptop pushes a cert from its own CA instead.
      echo "Missing TLS cert: ${cert}" >&2
      echo "On a remote VM, run on your laptop: scripts/dev-remote <this-host> [repo-path]" >&2
      echo "(or, to trust a CA created on this host instead: just mkcert-local)" >&2
      exit 1
    elif command -v mkcert >/dev/null 2>&1; then
      echo "Missing TLS cert; generating with mkcert..."
      just --quiet mkcert-local
    else
      echo "Missing TLS cert: $cert" >&2
      echo "Run: just mkcert-local" >&2
      exit 1
    fi
  fi
  # The combined PEM holds the private key; files from older setups may be 0644.
  chmod 0600 "$cert"
  if [[ ! -f "$backend_ca" ]]; then
    echo "Missing backend CA: ${backend_ca}. Run: just dev-tls-certs" >&2
    exit 1
  fi
  if [[ -n "$(podman ps -q --filter 'name=^permesi-haproxy$')" ]]; then
    echo "permesi-haproxy already running."
    exit 0
  fi
  # Publish on PERMESI_HTTPS_PORT: loopback (v4, plus v6 when enabled) by default,
  # every interface only when PERMESI_BIND_ADDR=0.0.0.0.
  port="{{https_port}}"
  if [[ "{{bind_addr}}" == "0.0.0.0" ]]; then
    v4_args=(-p "${port}:8080")
    v6_args=(-p "[::]:${port}:8080")
  else
    v4_args=(-p "127.0.0.1:${port}:8080")
    v6_args=("${v4_args[@]}" -p "[::1]:${port}:8080")
  fi
  port_args=("${v4_args[@]}")
  if [[ "$(uname -s)" == "Linux" && "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" == "0" ]]; then
    port_args=("${v6_args[@]}")
  fi
  add_host_arg=()
  if [[ "$(uname -s)" == "Linux" ]]; then
    add_host_arg=(--add-host=host.containers.internal:host-gateway)
  fi
  # Run HAProxy with your uid so it reads the owner-only (0600) certificate key.
  user_args=(--userns keep-id --user "$(id -u):$(id -g)")
  if ! podman run --replace -d --name permesi-haproxy \
    --network {{net}} \
    --label {{stack_label}} \
    "${add_host_arg[@]}" \
    "${user_args[@]}" \
    "${port_args[@]}" \
    -v "{{root}}/config/haproxy/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    -v "{{root}}/config/haproxy/certs:/usr/local/etc/haproxy/certs:ro" \
    -v "${backend_ca}:/usr/local/etc/haproxy/ca.pem:ro" \
    {{haproxy_image}}; then
    if [[ "${port_args[*]}" != "${v4_args[*]}" ]]; then
      echo "IPv6 publish failed; retrying IPv4-only."
      podman rm -f permesi-haproxy >/dev/null 2>&1 || true
      port_args=("${v4_args[@]}")
      podman run --replace -d --name permesi-haproxy \
        --network {{net}} \
        --label {{stack_label}} \
        "${add_host_arg[@]}" \
        "${user_args[@]}" \
        "${port_args[@]}" \
        -v "{{root}}/config/haproxy/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
        -v "{{root}}/config/haproxy/certs:/usr/local/etc/haproxy/certs:ro" \
        -v "${backend_ca}:/usr/local/etc/haproxy/ca.pem:ro" \
        {{haproxy_image}}
    else
      exit 1
    fi
  fi

haproxy-socket-start: setup-network
  #!/usr/bin/env zsh
  set -euo pipefail
  cfg="{{root}}/config/haproxy/haproxy-socket.cfg"
  cert="{{root}}/config/haproxy/certs/permesi.localhost.pem"
  backend_ca="{{root}}/certs/permesi/ca.pem"
  socket_dir="{{root}}/.tmp"

  if [[ ! -f "$cfg" ]]; then
    echo "Missing HAProxy socket config: $cfg" >&2
    exit 1
  fi
  # Ensure socket dir exists
  mkdir -p "$socket_dir"
  chmod 755 "$socket_dir" 2>/dev/null || true

  if [[ ! -f "$cert" ]]; then
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
      # Over SSH the browser runs on another machine, which would not trust a CA
      # generated here; the laptop pushes a cert from its own CA instead.
      echo "Missing TLS cert: ${cert}" >&2
      echo "On a remote VM, run on your laptop: scripts/dev-remote <this-host> [repo-path]" >&2
      echo "(or, to trust a CA created on this host instead: just mkcert-local)" >&2
      exit 1
    elif command -v mkcert >/dev/null 2>&1; then
      echo "Missing TLS cert; generating with mkcert..."
      just --quiet mkcert-local
    else
      echo "Missing TLS cert: $cert" >&2
      echo "Run: just mkcert-local" >&2
      exit 1
    fi
  fi

  # The combined PEM holds the private key; files from older setups may be 0644.
  chmod 0600 "$cert"

  if [[ -n "$(podman ps -q --filter 'name=^permesi-haproxy$')" ]]; then
    echo "permesi-haproxy already running. Restarting with socket config..."
    podman stop permesi-haproxy >/dev/null
  fi

  # Publish on PERMESI_HTTPS_PORT: loopback (v4, plus v6 when enabled) by default,
  # every interface only when PERMESI_BIND_ADDR=0.0.0.0.
  port="{{https_port}}"
  if [[ "{{bind_addr}}" == "0.0.0.0" ]]; then
    v4_args=(-p "${port}:8080")
    v6_args=(-p "[::]:${port}:8080")
  else
    v4_args=(-p "127.0.0.1:${port}:8080")
    v6_args=("${v4_args[@]}" -p "[::1]:${port}:8080")
  fi
  port_args=("${v4_args[@]}")
  if [[ "$(uname -s)" == "Linux" && "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" == "0" ]]; then
    port_args=("${v6_args[@]}")
  fi

  add_host_arg=()
  if [[ "$(uname -s)" == "Linux" ]]; then
    add_host_arg=(--add-host=host.containers.internal:host-gateway)
  fi
  socket_user_args=(--userns keep-id --user "$(id -u):$(id -g)")

  echo "Starting HAProxy (socket mode)..."
  if ! podman run --replace -d --name permesi-haproxy \
    --network {{net}} \
    --label {{stack_label}} \
    "${add_host_arg[@]}" \
    "${socket_user_args[@]}" \
    "${port_args[@]}" \
    -v "$cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" \
    -v "{{root}}/config/haproxy/certs:/usr/local/etc/haproxy/certs:ro" \
    -v "${backend_ca}:/usr/local/etc/haproxy/ca.pem:ro" \
    -v "${socket_dir}:/var/run/permesi:z" \
    {{haproxy_image}}; then
      echo "Failed to start HAProxy."
      exit 1
  fi

haproxy-stop:
  podman stop permesi-haproxy || true

haproxy-sysctl:
  #!/usr/bin/env zsh
  set -euo pipefail
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "haproxy-sysctl is Linux-only."
    exit 0
  fi
  port="{{https_port}}"
  if (( port >= 1024 )); then
    echo "Not needed: PERMESI_HTTPS_PORT=${port} is not a privileged port."
    exit 0
  fi
  echo "Allowing unprivileged binds to port ${port}..."
  sudo sysctl -w net.ipv4.ip_unprivileged_port_start=${port}


# Restart everything: stop infra and the dev session, then start again
restart: stop start

# Start and attach the full stack on a remote VM through the laptop-side helper.
# Port 8443 avoids privileged-port setup on both hosts; callers can override the
# remote checkout (relative to the remote home) and port when needed.
[doc("Start the dev stack on a remote VM over HTTPS (port 8443 by default)")]
remote-start host repo="permesi" port="8443":
  PERMESI_HTTPS_PORT="{{port}}" "{{root}}/scripts/dev-remote" --start "{{host}}" "{{repo}}"

# Full dev stack over TLS: infra, then genesis, permesi, web and a spare shell in a
# dev session (Herdr workspace, tmux fallback; see _dev-session).
[doc("Start infra and genesis, permesi and web in a Herdr workspace (tmux fallback)")]
start: (_dev-session "tcp")

# Like `start`, but genesis and permesi serve Unix sockets behind HAProxy. Same host
# only, so HTTPS stays the default.
[doc("Like start, but the backends serve Unix sockets behind HAProxy")]
start-socket: (_dev-session "socket")

# Infra only (containers plus .envrc), for running the services in terminals of your
# choice: IDE terminals, zellij, or plain shells.
[doc("Start the infra containers and write .envrc, without the services")]
infra: dev-start-infra dev-envrc
  @echo "Infra ready. Start the services in separate terminals: just genesis | just permesi | just web"

# Build and attach the dev session. PERMESI_MUX=auto|herdr|tmux|none picks where
# genesis, permesi, web and a spare shell run: auto prefers Herdr (starting a headless
# server when none is running), then tmux, and otherwise prints the commands for
# plain terminals. Inside Herdr it only focuses the new workspace, because Herdr
# refuses to nest. PERMESI_NO_ATTACH=1, or a non-interactive caller, builds the
# session without attaching; scripts/dev-remote relies on that over SSH. Re-running
# while the session is alive only attaches. The Herdr ids go to
# .tmp/herdr-session.json so attach, logs and stop act on this workspace alone.
_dev-session mode:
  #!/usr/bin/env zsh
  set -euo pipefail
  root="{{root}}"
  state="${root}/.tmp/herdr-session.json"
  session="permesi"
  ws_label="{{herdr_label}}"
  if [[ "{{mode}}" == "socket" ]]; then
    cmd_genesis="just genesis-socket"
    cmd_permesi="just permesi-socket"
  else
    cmd_genesis="just genesis"
    cmd_permesi="just permesi"
  fi
  cmd_web="just web"
  attach=1
  if [[ -n "${PERMESI_NO_ATTACH:-}" || ! -t 0 || ! -t 1 ]]; then
    attach=0
  fi

  herdr_up() {
    herdr status server 2>/dev/null | grep -q 'status: running'
  }
  attach_herdr() {
    # Only an interactive caller gets its Herdr view switched or attached.
    if (( ! attach )); then
      echo "herdr workspace '${ws_label}' is ready. Attach with: just attach"
      return
    fi
    herdr workspace focus "$1" >/dev/null
    if [[ -n "${HERDR_ENV:-}" ]]; then
      echo "Focused herdr workspace '${ws_label}'."
    else
      exec herdr
    fi
  }
  attach_tmux() {
    if [[ -n "${TMUX:-}" ]] || (( ! attach )); then
      echo "tmux session '${session}' is ready. Attach with: tmux attach -t ${session}"
    else
      exec tmux attach -t "$session"
    fi
  }

  want="${PERMESI_MUX:-auto}"
  case "$want" in
    auto|herdr|tmux|none) ;;
    *) echo "PERMESI_MUX must be auto, herdr, tmux or none (got: ${want})" >&2; exit 1 ;;
  esac
  mux=none
  if [[ "$want" == "auto" || "$want" == "herdr" ]] && command -v herdr >/dev/null 2>&1; then
    if [[ -n "${HERDR_ENV:-}" ]] || herdr_up; then
      mux=herdr
    else
      echo "Starting a headless herdr server..."
      if command -v setsid >/dev/null 2>&1; then
        setsid nohup herdr server </dev/null >/dev/null 2>&1 &!
      else
        nohup herdr server </dev/null >/dev/null 2>&1 &!
      fi
      for _ in {1..20}; do
        herdr_up && break
        sleep 0.5
      done
      if herdr_up; then
        mux=herdr
      else
        echo "herdr server did not start; falling back." >&2
      fi
    fi
  fi
  if [[ "$want" == "herdr" && "$mux" != "herdr" ]]; then
    echo "PERMESI_MUX=herdr, but herdr is not installed or its server is not reachable." >&2
    exit 1
  fi
  if [[ "$mux" == "none" && "$want" != "none" ]] && command -v tmux >/dev/null 2>&1; then
    mux=tmux
  fi
  if [[ "$want" == "tmux" && "$mux" != "tmux" ]]; then
    echo "PERMESI_MUX=tmux, but tmux is not installed." >&2
    exit 1
  fi

  if [[ "$mux" == "herdr" ]] && ws="$(just --quiet _herdr-ws 2>/dev/null)"; then
    echo "herdr workspace '${ws_label}' is already running."
    just mailpit
    just rustfs
    attach_herdr "$ws"
    exit 0
  fi
  if [[ "$mux" == "tmux" ]] && tmux has-session -t "$session" 2>/dev/null; then
    if [[ "$(tmux show-options -t "$session" -v @permesi_root 2>/dev/null)" != "$root" ]]; then
      echo "A tmux session named '${session}' exists that this checkout did not start." >&2
      echo "Close or rename it (tmux rename-session -t ${session} <name>), then rerun." >&2
      exit 1
    fi
    echo "tmux session '${session}' is already running."
    just mailpit
    just rustfs
    attach_tmux
    exit 0
  fi

  just dev-start-infra
  if [[ "{{mode}}" == "socket" ]]; then
    just haproxy-socket-start
  fi
  just dev-envrc

  if [[ "$mux" == "none" ]]; then
    echo "Neither herdr nor tmux is available; run the services in separate terminals:"
    printf '  %s\n' "$cmd_genesis" "$cmd_permesi" "$cmd_web"
    exit 0
  fi

  just _prebuild

  if [[ "$mux" == "herdr" ]]; then
    envs=(--env "PERMESI_BIND_ADDR={{bind_addr}}" --env "PERMESI_HTTPS_PORT={{https_port}}")
    ws_json="$(herdr workspace create --cwd "$root" --label "$ws_label" "${envs[@]}" --no-focus)"
    ws="$(jq -r '.result.workspace.workspace_id' <<<"$ws_json")"
    p_genesis="$(jq -r '.result.root_pane.pane_id' <<<"$ws_json")"
    mkdir -p "${state:h}"
    jq -n --arg ws "$ws" --arg session "$ws_label" '{workspace: $ws, label: $session, panes: {}}' > "$state"
    split_pane() {
      herdr pane split "$1" --direction "$2" --cwd "$root" "${envs[@]}" --no-focus | jq -r '.result.pane.pane_id'
    }
    p_permesi="$(split_pane "$p_genesis" right)"
    p_web="$(split_pane "$p_genesis" down)"
    p_shell="$(split_pane "$p_permesi" down)"
    jq -n --arg ws "$ws" --arg session "$ws_label" \
      --arg g "$p_genesis" --arg p "$p_permesi" --arg w "$p_web" --arg s "$p_shell" \
      '{workspace: $ws, label: $session, panes: {genesis: $g, permesi: $p, web: $w, shell: $s}}' > "$state"
    herdr pane rename "$p_genesis" genesis >/dev/null
    herdr pane rename "$p_permesi" permesi >/dev/null
    herdr pane rename "$p_web" web >/dev/null
    herdr pane rename "$p_shell" shell >/dev/null
    herdr pane run "$p_genesis" "$cmd_genesis" >/dev/null
    herdr pane run "$p_permesi" "$cmd_permesi" >/dev/null
    herdr pane run "$p_web" "$cmd_web" >/dev/null
    echo "Created herdr workspace '${ws_label}' (genesis, permesi, web, shell)."
    echo "Logs without attaching: just logs [genesis|permesi|web]"
    attach_herdr "$ws"
    exit 0
  fi

  left="$(tmux new-session -d -s "$session" -c "$root" \
    -e "PERMESI_BIND_ADDR={{bind_addr}}" -e "PERMESI_HTTPS_PORT={{https_port}}" \
    -P -F "#{pane_id}" "$cmd_genesis")"
  # Mark the session as this checkout's, so attach, logs and stop never act on a
  # same-named session started elsewhere.
  tmux set-option -t "$session" @permesi_root "$root"
  # Keep a crashed service visible as "[dead]" instead of letting its pane vanish.
  tmux set-option -t "$session" remain-on-exit on
  tmux set-option -t "$session" pane-border-status top
  right="$(tmux split-window -t "$left" -h -c "$root" -P -F "#{pane_id}" "$cmd_permesi")"
  web="$(tmux split-window -t "$left" -v -c "$root" -P -F "#{pane_id}" "$cmd_web")"
  shell="$(tmux split-window -t "$right" -v -c "$root" -P -F "#{pane_id}")"
  tmux select-pane -t "$left" -T genesis
  tmux select-pane -t "$right" -T permesi
  tmux select-pane -t "$web" -T web
  tmux select-pane -t "$shell" -T shell
  tmux select-pane -t "$left"
  echo "Created tmux session '${session}' (genesis, permesi, web, shell)."
  attach_tmux

# Build genesis and permesi once before their panes start, so the cargo-watch runs
# find fresh artifacts instead of queueing on the shared target-dir lock. The builds
# mirror the pane commands exactly: a combined `-p genesis -p permesi` build unifies
# features differently, and the panes would rebuild anyway. Skip with
# PERMESI_NO_PREBUILD=1; a failure only warns, since the pane shows the error.
_prebuild:
  #!/usr/bin/env zsh
  set -uo pipefail
  if [[ "${PERMESI_NO_PREBUILD:-}" == "1" ]]; then
    exit 0
  fi
  cd "{{root}}"
  for svc in genesis permesi; do
    echo "Pre-building ${svc}..."
    if ! cargo build -p "$svc" --bin "$svc" --features telemetry; then
      echo "Pre-build of ${svc} failed; continuing (its pane shows the error)." >&2
    fi
  done

# Print the recorded Herdr workspace id if that workspace is still alive and labelled
# {{herdr_label}}, and fail otherwise. The label check keeps a stale id from ever targeting
# a workspace this checkout did not create.
_herdr-ws:
  #!/usr/bin/env zsh
  set -euo pipefail
  state="{{root}}/.tmp/herdr-session.json"
  command -v herdr >/dev/null 2>&1 || exit 1
  [[ -f "$state" ]] || exit 1
  ws="$(jq -r '.workspace // empty' "$state")"
  [[ -n "$ws" ]] || exit 1
  label="$(herdr workspace get "$ws" 2>/dev/null | jq -r '.result.workspace.label // empty')"
  [[ "$label" == "{{herdr_label}}" ]] || exit 1
  print -r -- "$ws"

# Attach to the running dev session: the recorded Herdr workspace, else the tmux
# session 'permesi'.
[doc("Attach to the running dev session (Herdr workspace, else tmux)")]
attach:
  #!/usr/bin/env zsh
  set -euo pipefail
  if ws="$(just --quiet _herdr-ws 2>/dev/null)"; then
    herdr workspace focus "$ws" >/dev/null
    if [[ -n "${HERDR_ENV:-}" ]]; then
      echo "Focused herdr workspace '{{herdr_label}}'."
      exit 0
    fi
    exec herdr
  fi
  if command -v tmux >/dev/null 2>&1 && tmux has-session -t permesi 2>/dev/null && [[ "$(tmux show-options -t permesi -v @permesi_root 2>/dev/null)" == "{{root}}" ]]; then
    if [[ -n "${TMUX:-}" ]]; then
      exec tmux switch-client -t permesi
    fi
    exec tmux attach -t permesi
  fi
  echo "No running dev session. Start one with: just start" >&2
  exit 1

# Print recent output of a service pane without attaching: `just logs permesi`, or
# a short tail of genesis, permesi and web with no argument. PERMESI_LOG_LINES sets
# the length (default 200 for one pane, 40 each for all three).
[doc("Print recent output of genesis, permesi or web without attaching")]
logs service="":
  #!/usr/bin/env zsh
  set -euo pipefail
  svc="{{service}}"
  case "$svc" in
    ""|genesis|permesi|web) ;;
    *) echo "usage: just logs [genesis|permesi|web]" >&2; exit 1 ;;
  esac
  if [[ -n "$svc" ]]; then
    names=("$svc")
    lines="${PERMESI_LOG_LINES:-200}"
  else
    names=(genesis permesi web)
    lines="${PERMESI_LOG_LINES:-40}"
  fi
  if just --quiet _herdr-ws >/dev/null 2>&1; then
    state="{{root}}/.tmp/herdr-session.json"
    for name in "${names[@]}"; do
      id="$(jq -r --arg n "$name" '.panes[$n] // empty' "$state")"
      [[ -n "$id" ]] || continue
      (( ${#names} > 1 )) && echo "===== ${name} ====="
      herdr pane read "$id" --source recent-unwrapped --lines "$lines"
      echo
    done
    exit 0
  fi
  if command -v tmux >/dev/null 2>&1 && tmux has-session -t permesi 2>/dev/null && [[ "$(tmux show-options -t permesi -v @permesi_root 2>/dev/null)" == "{{root}}" ]]; then
    for name in "${names[@]}"; do
      id="$(tmux list-panes -t permesi -F '#{pane_title} #{pane_id}' | awk -v s="$name" '$1==s{print $2; exit}')"
      [[ -n "$id" ]] || continue
      (( ${#names} > 1 )) && echo "===== ${name} ====="
      # capture-pane pads to the pane height; drop the trailing blank lines.
      tmux capture-pane -pt "$id" -S "-${lines}" | awk '{l[NR]=$0} NF{last=NR} END{for(i=1;i<=last;i++) print l[i]}'
    done
    exit 0
  fi
  echo "No running dev session. Start one with: just start" >&2
  exit 1

# Warn loudly when the infra is published on every interface (PERMESI_BIND_ADDR=0.0.0.0).
_warn-exposed:
  #!/usr/bin/env zsh
  if [[ "{{bind_addr}}" == "0.0.0.0" ]]; then
    echo "⚠️  PERMESI_BIND_ADDR=0.0.0.0: Postgres (trust auth, no password) and OpenBao" >&2
    echo "   (root token in openbao/keys.json) are reachable from the network." >&2
  fi

dev-start-infra: _warn-exposed setup-network mailpit rustfs postgres openbao-persist-ready dev-tls-certs jaeger haproxy-start

# Stop the containers and service processes, then close the dev session. The session
# closes last so `just stop` typed in its spare shell still finishes the cleanup.
[doc("Stop the dev containers and processes, then close the dev session")]
stop: dev-stop mux-stop

# Stop the dev containers, then any dev process of this checkout that outlived its
# terminal. Other projects share the host, so a process is only signalled when its
# working directory is inside this repository; matching by name or port alone would
# kill another project's cargo-watch or port-8000 server.
[doc("Stop the dev containers and this checkout's leftover dev processes")]
dev-stop: openbao-stop postgres-stop rustfs-stop jaeger-stop haproxy-stop mailpit-stop test-clean
  #!/usr/bin/env zsh
  set -uo pipefail
  root="{{root}}"
  root="${root:A}"
  pid_cwd() {
    if [[ -r "/proc/$1/cwd" ]]; then
      readlink "/proc/$1/cwd" 2>/dev/null
    elif command -v lsof >/dev/null 2>&1; then
      lsof -a -p "$1" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p'
    fi
  }
  port_pids() {
    if command -v lsof >/dev/null 2>&1; then
      lsof -t -iTCP:"$1" -sTCP:LISTEN 2>/dev/null
    elif command -v fuser >/dev/null 2>&1; then
      fuser -n tcp "$1" 2>/dev/null
    fi
  }
  typeset -U pids
  pids=()
  for port in 8000 8001 8081; do
    pids+=(${=$(port_pids "$port")})
  done
  pids+=(${=$(pgrep -f 'cargo-watch|trunk serve|npm run css:watch|tailwindcss|target/debug/(genesis|permesi)' 2>/dev/null)})
  for pid in "${pids[@]}"; do
    [[ "$pid" == "$$" ]] && continue
    cwd="$(pid_cwd "$pid")"
    if [[ -n "$cwd" && ( "$cwd" == "$root" || "$cwd" == "$root"/* ) ]]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  echo "Stopped permesi dev containers and processes."

# Remove integration-test leftovers: containers, then networks, named permesi-test-*.
# Tests create uniquely named ones and clean up after themselves; an interrupted run
# leaves them behind. Nothing outside that prefix is touched, so do not run this
# while `cargo test` is running.
[doc("Remove leaked permesi-test-* containers and networks")]
test-clean:
  #!/usr/bin/env zsh
  set -euo pipefail
  containers=(${(f)"$(podman ps -a --format '{{{{.Names}}' | grep -E '^permesi-test-' || true)"})
  if (( ${#containers} )); then
    podman rm -f "${containers[@]}" >/dev/null
    echo "Removed ${#containers} leaked test container(s)."
  fi
  networks=(${(f)"$(podman network ls --format '{{{{.Name}}' | grep -E '^permesi-test-' || true)"})
  if (( ${#networks} )); then
    podman network rm "${networks[@]}" >/dev/null
    echo "Removed ${#networks} leaked test network(s)."
  fi

# Close the dev session this checkout started: only the recorded Herdr workspace and
# the tmux session 'permesi' marked with this checkout's path. Run from inside that session, it closes the other panes
# and keeps the calling one, so the command that asked for it can finish.
[doc("Close the Herdr workspace or tmux session this checkout started")]
mux-stop:
  #!/usr/bin/env zsh
  set -uo pipefail
  state="{{root}}/.tmp/herdr-session.json"
  if ws="$(just --quiet _herdr-ws 2>/dev/null)"; then
    if [[ "${HERDR_WORKSPACE_ID:-}" == "$ws" ]]; then
      for id in $(jq -r '.panes[]?' "$state"); do
        [[ "$id" == "${HERDR_PANE_ID:-}" ]] && continue
        herdr pane close "$id" >/dev/null 2>&1 || true
      done
      echo "Closed the service panes of herdr workspace '{{herdr_label}}' (kept this one)."
    else
      herdr workspace close "$ws" >/dev/null && echo "Closed herdr workspace '{{herdr_label}}'."
    fi
  fi
  rm -f "$state"
  if command -v tmux >/dev/null 2>&1 && tmux has-session -t permesi 2>/dev/null && [[ "$(tmux show-options -t permesi -v @permesi_root 2>/dev/null)" == "{{root}}" ]]; then
    if [[ -n "${TMUX:-}" && "$(tmux display-message -p '#S')" == "permesi" ]]; then
      tmux kill-pane -a -t "${TMUX_PANE}"
      echo "Closed the other panes of tmux session 'permesi' (kept this one)."
    else
      tmux kill-session -t permesi && echo "Killed tmux session 'permesi'."
    fi
  fi

alias tmux-stop := mux-stop

# Only this checkout's disposable state: the current major's cluster, its logs,
# the OpenBao volume/keys/OpenTofu state and the generated certificates. Data
# directories of other PostgreSQL majors under db/data are left alone.
[doc("Stop everything and delete the disposable dev state (asks before deleting OpenBao data)")]
reset: stop
  #!/usr/bin/env zsh
  set -euo pipefail
  just openbao-reset
  just rustfs-reset
  rm -rf "{{root}}/db/data/{{postgres_major}}" "{{root}}/db/data/{{postgres_major}}.pgpass" "{{root}}/db/log"
  rm -rf "{{root}}/config/haproxy/certs"

# Initialize markers in each recipe so the terminal check uses its stdout.
status_marks := '''
  ok_mark='✓'
  fail_mark='✗'
  if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-}" != dumb ]]; then
    ok_mark=$'\e[32m✓\e[0m'
    fail_mark=$'\e[31m✗\e[0m'
  fi
'''

# Read-only health summary of the dev stack; exits non-zero when something is down.
[doc("Show container, PostgreSQL, OpenBao and service health for the dev stack")]
status:
  #!/usr/bin/env zsh
  set -uo pipefail
  failed=0
  {{status_marks}}
  ok()   { print -r -- "  ${ok_mark} $1"; }
  fail() { print -r -- "  ${fail_mark} $1"; failed=1; }
  running() { [[ -n "$(podman ps -q --filter "name=^$1$" 2>/dev/null)" ]]; }

  print "Containers"
  for ctr in postgres-permesi {{openbao_ctr}} {{jaeger_ctr}} {{mailpit_ctr}} {{rustfs_ctr}} permesi-haproxy; do
    if running "$ctr"; then ok "$ctr"; else fail "$ctr is not running (just infra)"; fi
  done

  print "PostgreSQL"
  if running postgres-permesi; then
    version="$(podman exec postgres-permesi psql -h 127.0.0.1 -U postgres -Atc 'SHOW server_version' 2>/dev/null)"
    if [[ "$version" == {{postgres_major}}.* ]]; then ok "server ${version}"; else fail "expected {{postgres_major}}.x, got '${version:-no answer}'"; fi
    if podman exec -i postgres-permesi psql -q -h 127.0.0.1 -U openbao_permesi -d permesi -v ON_ERROR_STOP=1 -f /db/sql/verify_permesi.sql >/dev/null 2>&1; then
      ok "permesi schema verified"
    else
      fail "permesi schema verification failed (just db-verify)"
    fi
  else
    fail "not running"
  fi

  print "OpenBao"
  health="$(curl -s --max-time 3 'http://127.0.0.1:8200/v1/sys/health' 2>/dev/null)"
  if [[ -z "$health" ]]; then
    fail "no answer on http://127.0.0.1:8200"
  elif [[ "$(jq -r '.sealed' <<<"$health")" == "false" ]]; then
    ok "unsealed, version $(jq -r '.version' <<<"$health")"
  else
    fail "initialized=$(jq -r '.initialized' <<<"$health") sealed=$(jq -r '.sealed' <<<"$health") (just openbao-unseal)"
  fi

  print "Mail capture"
  if running {{mailpit_ctr}}; then
    if podman healthcheck run {{mailpit_ctr}} >/dev/null 2>&1 \
      && curl -fsS --max-time 3 -o /dev/null http://127.0.0.1:8025/api/v1/info 2>/dev/null; then
      ok "Mailpit healthy (SMTP 127.0.0.1:1025, UI and API http://127.0.0.1:8025)"
    else
      fail "Mailpit is running but not healthy (just mailpit-restart)"
    fi
  else
    fail "Mailpit is not running (just mailpit)"
  fi

  print "Object storage"
  if running {{rustfs_ctr}}; then
    if curl -fsS --noproxy '*' --max-time 3 -o /dev/null http://127.0.0.1:9000/health/ready 2>/dev/null; then
      ok "RustFS healthy (S3 API http://127.0.0.1:9000, bucket {{rustfs_bucket}})"
    else
      fail "RustFS is running but not ready (just rustfs)"
    fi
  else
    fail "RustFS is not running (just rustfs)"
  fi

  print "Services"
  for spec in "genesis https://genesis.permesi.localhost:8000/health" "permesi https://auth.permesi.localhost:8001/health"; do
    name="${spec%% *}"; url="${spec#* }"
    body="$(curl -s --max-time 3 --cacert "{{root}}/certs/${name}/ca.pem" "$url" 2>/dev/null)"
    # Public health reports only status and commit; database checks stay internal.
    if [[ -n "$body" ]] && [[ "$(jq -r '.status // empty' <<<"$body" 2>/dev/null)" == "ok" ]]; then
      ok "${name} ok, commit $(jq -r '.commit // "unknown"' <<<"$body" | cut -c1-12)"
    else
      fail "${name} is not healthy at ${url} (just ${name}, or just logs ${name})"
    fi
  done
  exit $failed

# Generate a fresh platform operator token for admin claim/elevation.
operator-token:
    #!/usr/bin/env zsh
    set -euo pipefail
    keys="{{root}}/openbao/keys.json"
    if [[ ! -f "$keys" ]]; then
        echo "❌ OpenBao keys not found. Is OpenBao initialized? Run: just openbao-init" >&2
        exit 1
    fi
    root_token=$(jq -r '.root_token' "$keys")
    podman exec -e BAO_TOKEN="$root_token" -e BAO_ADDR="http://127.0.0.1:8200" \
        {{openbao_ctr}} bao token create -policy=permesi-operators -period=24h -field=token

podman-check:
  #!/usr/bin/env zsh
  set -euo pipefail
  socket="/run/user/$(id -u)/podman/podman.sock"
  socket_url="unix://${socket}"
  echo "Checking podman socket at: ${socket}"
  if [[ ! -S "$socket" ]]; then
    echo "Socket not found. Start it with: systemctl --user start podman.socket" >&2
    exit 1
  fi
  if ! podman --url "$socket_url" info >/dev/null 2>&1 \
    && ! podman --remote info >/dev/null 2>&1; then
    echo "podman remote API is not reachable. Common fix:" >&2
    echo "  sudo chown -R $USER:$USER /run/user/$(id -u)/libpod" >&2
    echo "  sudo rm -f /run/user/$(id -u)/libpod/tmp/alive.lck" >&2
    echo "  systemctl --user restart podman.socket" >&2
    exit 1
  fi
  echo "podman remote API is reachable."

# Check the host before `just start`. Read-only: it installs and changes nothing,
# prints one line per check (✓ ok, ! warning, ✗ problem, each with a hint) and exits
# 1 when a required check fails. It is not a dependency of `start`, so startup stays
# fast; run it on a new laptop or VM and whenever `just start` misbehaves.
[doc("Check tools, multiplexer, ports, network and OpenBao state before just start")]
doctor:
  #!/usr/bin/env zsh
  set -uo pipefail
  autoload -Uz is-at-least
  root="{{root}}"
  root="${root:A}"
  fails=0
  warns=0
  {{status_marks}}
  ok() { print -r -- "  ${ok_mark} $*"; }
  warn() { print -r -- "  ! $*"; (( warns++ )); }
  fail() { print -r -- "  ${fail_mark} $*"; (( fails++ )); }
  section() { print -r -- ""; print -r -- "$*"; }
  have() { command -v "$1" >/dev/null 2>&1; }
  os="$(uname -s)"
  hint_install="install it with \`mise trust && mise install\` or your package manager"

  section "Required tools"
  for tool in zsh jq rg curl bao cargo node npm; do
    if have "$tool"; then ok "$tool"; else fail "$tool missing: ${hint_install}"; fi
  done
  if have podman; then
    pv="$(podman version --format '{{{{.Client.Version}}' 2>/dev/null)"
    if [[ "$(podman info --format '{{{{.Host.Security.Rootless}}' 2>/dev/null)" == "true" ]]; then
      ok "podman ${pv} (rootless)"
    else
      fail "podman ${pv} is not running rootless; the dev stack expects rootless podman"
    fi
    if [[ -n "$pv" ]] && ! is-at-least 5.3 "$pv"; then
      warn "podman ${pv} is older than 5.3; HAProxy's host.containers.internal:host-gateway mapping may not work"
    fi
  else
    fail "podman missing: install it with your package manager (rootless)"
  fi
  if have tofu; then
    tv="$(tofu version -json 2>/dev/null | jq -r '.terraform_version // empty')"
    if [[ -n "$tv" ]] && is-at-least 1.11 "$tv"; then ok "tofu ${tv}"; else fail "tofu ${tv:-unknown} is older than 1.11 (openbao/contrib/opentofu requires >= 1.11)"; fi
  else
    fail "tofu (OpenTofu) missing: ${hint_install}"
  fi
  if have cargo && cargo watch --version >/dev/null 2>&1; then
    ok "cargo-watch"
  else
    fail "cargo-watch missing: without it the service panes exit at once; ${hint_install}"
  fi
  if have python3; then
    ok "python3"
  else
    fail "python3 missing: required by \`just rustfs\` bucket initialization and \`just genesis-token\`"
  fi
  if have rustup; then
    if rustup target list --installed 2>/dev/null | grep -qx 'wasm32-unknown-unknown'; then
      ok "rust target wasm32-unknown-unknown"
    else
      fail "rust target wasm32-unknown-unknown missing: rustup target add wasm32-unknown-unknown"
    fi
  else
    warn "rustup not found; cannot check the wasm32-unknown-unknown target the web console needs"
  fi

  section "Multiplexer (just start: Herdr first, tmux fallback)"
  want="${PERMESI_MUX:-auto}"
  pick=none
  if have herdr; then
    if herdr status server 2>/dev/null | grep -q 'status: running'; then
      if herdr status 2>/dev/null | grep -q 'endpoint_compatible: yes'; then
        ok "herdr $(herdr --version 2>/dev/null | awk '{print $2}') (server running)"
      else
        warn "herdr server is running but reports an incompatible endpoint; see \`herdr status\`"
      fi
    else
      ok "herdr $(herdr --version 2>/dev/null | awk '{print $2}') (just start will launch a headless server)"
    fi
    [[ "$want" == "auto" || "$want" == "herdr" ]] && pick=herdr
  else
    warn "herdr not installed (preferred): ${hint_install}"
  fi
  if have tmux; then
    tv="$(tmux -V 2>/dev/null | awk '{print $2}' | tr -cd '0-9.')"
    if [[ -n "$tv" ]] && is-at-least 3.2 "$tv"; then ok "tmux ${tv} (fallback)"; else warn "tmux ${tv:-unknown} is older than 3.2; the tmux fallback needs new-session -e"; fi
    [[ "$pick" == "none" && "$want" != "none" && "$want" != "herdr" ]] && pick=tmux
  fi
  [[ "$want" == "none" ]] && pick=none
  if [[ "$pick" == "none" && "$want" != "none" ]]; then
    warn "neither herdr nor tmux is usable; just start will only start the infra and print the service commands"
  else
    ok "just start will use: ${pick} (PERMESI_MUX=${want})"
  fi

  section "Optional tools"
  for pair in "trunk:just web installs a pinned release" "direnv:loads .envrc automatically" \
      "mkcert:laptop-local TLS (a remote VM gets its cert from scripts/dev-remote)" \
      "xh:just genesis-token" "uv:schemathesis recipes" \
      "openssl:schemathesis auth recipes" "lsof:just stop process cleanup"; do
    tool="${pair%%:*}"
    if have "$tool"; then ok "$tool"; else warn "$tool missing (${pair#*:})"; fi
  done

  section "Settings"
  ok "PERMESI_BIND_ADDR={{bind_addr}} PERMESI_HTTPS_PORT={{https_port}} PERMESI_NET={{net}} PERMESI_SUBNET={{subnet}}"
  if [[ "{{bind_addr}}" == "0.0.0.0" ]]; then
    warn "PERMESI_BIND_ADDR=0.0.0.0 exposes Postgres (trust auth) and OpenBao (root token on disk) to the network"
  fi
  if [[ -f "${root}/.envrc" ]]; then
    baked="$(sed -n 's/^export PERMESI_HTTPS_PORT="\${PERMESI_HTTPS_PORT:-\([0-9]*\)}"$/\1/p' "${root}/.envrc")"
    if [[ -n "$baked" && "$baked" != "{{https_port}}" ]]; then
      warn ".envrc was generated for port ${baked}, not {{https_port}}: run \`just dev-envrc\` (or \`just restart\`)"
    fi
  fi

  section "Host"
  port="{{https_port}}"
  if [[ "$os" == "Linux" ]] && (( port < 1024 )); then
    start="$(sysctl -n net.ipv4.ip_unprivileged_port_start 2>/dev/null || echo 1024)"
    if (( port < start )); then
      fail "port ${port} is privileged (ip_unprivileged_port_start=${start}): run \`just haproxy-sysctl\` or export PERMESI_HTTPS_PORT=8443"
    else
      ok "unprivileged binds allowed from port ${start}"
    fi
  fi
  # Check each name: a hosts file can list some names without a wildcard resolver.
  unresolved=()
  for name in permesi.localhost auth.permesi.localhost genesis.permesi.localhost avatars.permesi.localhost; do
    resolved=""
    if [[ "$os" == "Darwin" ]]; then
      resolved="$(dscacheutil -q host -a name "$name" 2>/dev/null | awk '/address:/{print $2}')"
    elif have getent; then
      resolved="$(getent hosts "$name" 2>/dev/null | awk '{print $1}')"
    fi
    print -r -- "$resolved" | grep -Eq '^(127\.|::1$)' || unresolved+=("$name")
  done
  if (( ${#unresolved} == 0 )); then
    ok "permesi.localhost and its auth, genesis and avatars subdomains resolve to loopback"
  else
    fail "${unresolved[*]} not resolving to loopback (permesi fetches PASERK from genesis.permesi.localhost); add '127.0.0.1 permesi.localhost auth.permesi.localhost genesis.permesi.localhost avatars.permesi.localhost' to /etc/hosts"
  fi
  if [[ -n "${SSH_CONNECTION:-}" ]] && have loginctl; then
    if [[ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" == "yes" ]]; then
      ok "systemd linger enabled (containers and sessions survive logout)"
    else
      warn "systemd linger is off: containers and the dev session may stop when you log out; run \`loginctl enable-linger $USER\`"
    fi
  fi
  owner_cwd() {
    local pid cwd
    for pid in ${=$(lsof -t -iTCP:"$1" -sTCP:LISTEN 2>/dev/null)}; do
      if [[ -r "/proc/${pid}/cwd" ]]; then
        cwd="$(readlink "/proc/${pid}/cwd" 2>/dev/null)"
      else
        cwd="$(lsof -a -p "$pid" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p')"
      fi
      print -r -- "$cwd"
    done
  }
  listening() {
    if have lsof; then
      lsof -t -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
    elif have ss; then
      [[ -n "$(ss -Hltn "sport = :$1" 2>/dev/null)" ]]
    else
      return 1
    fi
  }
  running() { [[ -n "$(podman ps -q --filter "name=^$1\$" 2>/dev/null)" ]]; }
  for spec in "5432:postgres-permesi" "8200:{{openbao_ctr}}" "16686:{{jaeger_ctr}}" "4317:{{jaeger_ctr}}" "1025:{{mailpit_ctr}}" "8025:{{mailpit_ctr}}" "9000:{{rustfs_ctr}}" "${port}:permesi-haproxy"; do
    p="${spec%%:*}"
    ctr="${spec#*:}"
    if listening "$p" && ! running "$ctr"; then
      warn "port ${p} is taken by something other than ${ctr}; ${ctr} will fail to start"
    fi
  done
  if have lsof; then
    for p in 8000 8001 8081; do
      for cwd in ${(f)"$(owner_cwd "$p")"}; do
        if [[ -n "$cwd" && "$cwd" != "$root" && "$cwd" != "$root"/* ]]; then
          warn "port ${p} is held by a process outside this checkout (${cwd}); the matching service cannot bind"
        fi
      done
    done
  fi

  section "Isolation"
  if have podman; then
    if podman network exists {{net}} 2>/dev/null; then
      current="$(podman network inspect {{net}} --format '{{{{range .Subnets}}{{{{.Subnet}} {{{{end}}' 2>/dev/null)"
      current="${current% }"
      if [[ " ${current} " == *" {{subnet}} "* ]]; then
        ok "podman network {{net}} uses {{subnet}}"
        if [[ "$(podman network inspect {{net}} --format '{{{{index .Labels "io.permesi.stack"}}' 2>/dev/null)" != "dev" ]]; then
          warn "podman network {{net}} lacks the {{stack_label}} label (older setup): just stop && podman network rm {{net}}"
        fi
      else
        fail "podman network {{net}} uses ${current:-no subnet}, expected {{subnet}}: remove it or set PERMESI_SUBNET"
      fi
    else
      ok "podman network {{net}} will be created with {{subnet}}"
    fi
    if [[ "$os" == "Linux" ]] && have ip; then
      ip2int() { local a b c d; IFS=. read -r a b c d <<<"$1"; print -r -- $(( (a << 24) + (b << 16) + (c << 8) + d )); }
      net_ip="{{subnet}}"; net_ip="${net_ip%/*}"; net_len="{{subnet}}"; net_len="${net_len#*/}"
      n1=$(ip2int "$net_ip"); m1=$(( (0xFFFFFFFF << (32 - net_len)) & 0xFFFFFFFF ))
      for route in ${(f)"$(ip -o -4 route show 2>/dev/null | awk '$1 ~ /\// {print $1" "$3}')"}; do
        dst="${route%% *}"; dev="${route#* }"
        r_ip="${dst%/*}"; r_len="${dst#*/}"
        n2=$(ip2int "$r_ip"); m2=$(( (0xFFFFFFFF << (32 - r_len)) & 0xFFFFFFFF ))
        m=$(( m1 < m2 ? m1 : m2 ))
        if (( (n1 & m) == (n2 & m) )); then
          fail "{{subnet}} overlaps host route ${dst} (dev ${dev}); containers could not reach that range: set PERMESI_SUBNET to a free range"
        fi
      done
    fi
    leaked="$(podman ps -a --format '{{{{.Names}}' 2>/dev/null | grep -c '^permesi-test-' || true)"
    leaked_nets="$(podman network ls --format '{{{{.Name}}' 2>/dev/null | grep -c '^permesi-test-' || true)"
    if (( leaked + leaked_nets > 0 )); then
      warn "${leaked} leaked test container(s) and ${leaked_nets} test network(s): run \`just test-clean\`"
    fi
    for ctr in ${(f)"$(podman ps --filter label={{stack_label}} --format '{{{{.Names}}' 2>/dev/null)"}; do
      nets="$(podman container inspect "$ctr" --format '{{{{range $k, $v := .NetworkSettings.Networks}}{{{{$k}} {{{{end}}' 2>/dev/null)"
      if [[ " ${nets} " != *" {{net}} "* ]]; then
        warn "${ctr} runs outside {{net}}: restart it with \`just stop && just start\`"
      fi
    done
  fi

  section "PostgreSQL state"
  pg_cluster="${root}/db/data/{{postgres_major}}"
  pg_pass="${pg_cluster}.pgpass"
  if [[ -e "${pg_cluster}/PG_VERSION" && ! -e "$pg_pass" && ! -L "$pg_pass" ]]; then
    fail "db/data/{{postgres_major}} exists without its owner file (db/data/{{postgres_major}}.pgpass): run \`just reset\`"
  elif [[ -e "$pg_pass" ]]; then
    ok "db/data/{{postgres_major}} has its owner file"
  else
    ok "no PostgreSQL {{postgres_major}} cluster yet; just start initializes it"
  fi

  section "OpenBao state"
  keys="${root}/openbao/keys.json"
  volume=0
  have podman && podman volume exists permesi-openbao-data 2>/dev/null && volume=1
  if [[ -f "$keys" ]]; then
    if jq -e '.unseal_keys_b64' "$keys" >/dev/null 2>&1; then
      ok "openbao/keys.json holds the persistent OpenBao's unseal key"
    elif (( volume )); then
      fail "openbao/keys.json has no unseal key but the persistent OpenBao volume exists (overwritten by \`just openbao\`?): run \`just openbao-reset\`"
    else
      ok "openbao/keys.json is from the ephemeral dev OpenBao"
    fi
  elif (( volume )); then
    fail "the OpenBao volume permesi-openbao-data exists but openbao/keys.json is missing, so OpenBao cannot be unsealed: restore the keys file or run \`just openbao-reset\`"
  else
    ok "no OpenBao state yet; just start initializes it"
  fi

  print -r -- ""
  if (( fails )); then
    print -r -- "${fail_mark} ${fails} problem(s), ${warns} warning(s)."
    exit 1
  fi
  print -r -- "${ok_mark} Ready (${warns} warning(s))."
