#!/usr/bin/env bash
set -euo pipefail

: "${BAO_ADDR:=http://127.0.0.1:8200}"
: "${BAO_TOKEN:=dev-root}"
: "${OPENBAO_TRANSIT_MOUNT:=transit/genesis}"
: "${OPENBAO_TRANSIT_KEY:=genesis-signing}"
: "${OPENBAO_TRANSIT_KEEP_VERSIONS:=2}"
# The version that signs now, if a setting chooses it. It and all newer ones stay.
: "${OPENBAO_TRANSIT_VERSION_IN_USE:=}"
# "true" confirms that an RSA key only signs.
: "${OPENBAO_TRANSIT_SIGNING_ONLY:=}"

export BAO_ADDR BAO_TOKEN

if ! command -v bao >/dev/null 2>&1; then
    echo "bao CLI not found in PATH" >&2
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "jq is required to parse openbao JSON output" >&2
    exit 1
fi

case "$OPENBAO_TRANSIT_KEEP_VERSIONS" in
0* | *[!0-9]* | ??????????*)
    echo "OPENBAO_TRANSIT_KEEP_VERSIONS must be a number from 1 on." >&2
    exit 1
    ;;
*)
    keep="$OPENBAO_TRANSIT_KEEP_VERSIONS"
    ;;
esac

case "$OPENBAO_TRANSIT_VERSION_IN_USE" in
'')
    # Genesis signs with a fixed version, however many newer ones there are.
    if [ "$OPENBAO_TRANSIT_KEY" = genesis-signing ]; then
        echo "Set OPENBAO_TRANSIT_VERSION_IN_USE to GENESIS_ADMISSION_SIGNING_VERSION, so that the version Genesis signs with stays." >&2
        exit 1
    fi
    ;;
0* | *[!0-9]* | ??????????*)
    echo "OPENBAO_TRANSIT_VERSION_IN_USE must be the number of a version." >&2
    exit 1
    ;;
esac

key_path="${OPENBAO_TRANSIT_MOUNT}/keys/${OPENBAO_TRANSIT_KEY}"
read -r type latest decryption encryption available < <(
    bao read -format=json "$key_path" | jq -r '.data
        | [.type, .latest_version, .min_decryption_version, .min_encryption_version, .min_available_version // 0]
        | map(tostring) | join(" ")'
) || true

for version in "$latest" "$decryption" "$encryption" "$available"; do
    case "$version" in
    '' | *[!0-9]*)
        echo "Failed to read the versions of ${key_path}." >&2
        exit 1
        ;;
    esac
done

case "$type" in
ed25519 | ecdsa-*) ;;
rsa-*)
    # OpenBao encrypts with RSA keys as well, and doesn't say what a key was used for.
    if [ "$OPENBAO_TRANSIT_KEY" != oidc-signing ] && [ "$OPENBAO_TRANSIT_SIGNING_ONLY" != true ]; then
        echo "${key_path} may encrypt stored data, which needs its old versions. Set OPENBAO_TRANSIT_SIGNING_ONLY=true if it only signs." >&2
        exit 1
    fi
    ;;
*)
    echo "${key_path} encrypts stored data, which needs its old versions. Only signing keys can be trimmed." >&2
    exit 1
    ;;
esac

floor=$((latest - keep + 1))
if [ -n "$OPENBAO_TRANSIT_VERSION_IN_USE" ]; then
    if [ "$OPENBAO_TRANSIT_VERSION_IN_USE" -gt "$latest" ] || [ "$OPENBAO_TRANSIT_VERSION_IN_USE" -lt "$decryption" ]; then
        echo "Version ${OPENBAO_TRANSIT_VERSION_IN_USE} of ${key_path} is not in use." >&2
        exit 1
    fi
    if [ "$floor" -gt "$OPENBAO_TRANSIT_VERSION_IN_USE" ]; then
        floor="$OPENBAO_TRANSIT_VERSION_IN_USE"
    fi
fi

# Somebody withdrew the versions below the current minimum, perhaps after a leak. Lowering it would
# publish and accept them again.
if [ "$floor" -lt "$decryption" ]; then
    floor="$decryption"
fi
if [ "$encryption" -lt "$floor" ]; then
    encryption="$floor"
fi

if [ "$floor" -gt 1 ] && [ "$floor" -gt "$available" ]; then
    echo "Trimming to version ${floor} and above for ${key_path}..."
    bao write "${key_path}/config" \
        deletion_allowed=true \
        min_encryption_version="$encryption" \
        min_decryption_version="$floor" >/dev/null
    bao write "${key_path}/trim" min_available_version="$floor" >/dev/null
else
    echo "Nothing to trim for ${key_path}."
fi
