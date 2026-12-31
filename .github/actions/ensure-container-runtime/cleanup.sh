#!/usr/bin/env bash
# Remove only the engine directories saved by this action. Never reset the host
# engine or Podman machines; subordinate-UID files need the job's user namespace.
set -euo pipefail

service_dir="${STATE_service_dir:-}"
runtime_dir="${STATE_runtime_dir:-}"
if [[ -z "${service_dir}" && -z "${runtime_dir}" ]]; then
    exit 0
fi
if [[ ! "${service_dir}" =~ ^/.*\/pci\.[[:alnum:]]{6}$ || ! "${runtime_dir}" =~ ^/.*\/pci\.[[:alnum:]]{6}$ || "${service_dir}" == "${runtime_dir}" || -L "${service_dir}" || -L "${runtime_dir}" ]]; then
    echo "::error::Invalid job container cleanup state."
    exit 1
fi
if [[ ! -d "${service_dir}" && ! -d "${runtime_dir}" ]]; then
    exit 0
fi

export XDG_RUNTIME_DIR="${runtime_dir}"
engine=(podman --remote=false --root "${service_dir}/storage"
    --runroot "${runtime_dir}/runroot" --tmpdir "${runtime_dir}/libpod"
    --network-config-dir "${service_dir}/networks")
cleanup_status=0
for resource in container volume image; do
    if ! timeout 60s "${engine[@]}" "${resource}" rm --all --force; then
        cleanup_status=1
    fi
done
if ! timeout 60s "${engine[@]}" network prune --force; then
    cleanup_status=1
fi

# Validate the recorded PID's current command line without signalling a process.
service_matches() {
    local pid="$1"
    local -a args
    [[ "${pid}" =~ ^[1-9][0-9]*$ && -r "/proc/${pid}/cmdline" ]] || return 1
    mapfile -d '' -t args < "/proc/${pid}/cmdline" || return 1
    [[ " ${args[*]} " == *" system service "* && " ${args[*]} " == *" unix://${runtime_dir}/podman.sock "* ]]
}

# Check the recorded PID still belongs to this exact service before signalling it.
service_pid="${STATE_service_pid:-}"
if service_matches "${service_pid}"; then
    kill "${service_pid}" 2>/dev/null || true
    for _ in {1..50}; do
        if ! service_matches "${service_pid}"; then
            break
        fi
        sleep 0.1
    done
    if service_matches "${service_pid}"; then
        kill -KILL "${service_pid}" 2>/dev/null || true
        for _ in {1..50}; do
            if ! service_matches "${service_pid}"; then
                break
            fi
            sleep 0.1
        done
    fi
    if service_matches "${service_pid}"; then
        cleanup_status=1
    fi
fi
# Lists what still runs for this engine and could write to its directories: `conmon`, which watches a
# container or an exec session, and the `podman container cleanup` that it starts at the end.
engine_processes() {
    local dir pid arg
    local -a args
    for dir in /proc/[1-9]*; do
        pid="${dir#/proc/}"
        mapfile -d '' -t args 2>/dev/null < "${dir}/cmdline" || continue
        case "${args[0]:-}" in
            conmon | */conmon | podman | */podman) ;;
            *) continue ;;
        esac
        for arg in "${args[@]}"; do
            if [[ "${arg}" == "${service_dir}/"* || "${arg}" == "${runtime_dir}/"* ]]; then
                echo "${pid}"
                break
            fi
        done
    done
}

# Podman keeps the `conmon` of an exec session that came through the API for five more minutes, also
# when the container is gone, and lets it run `podman container cleanup` then.
waits_to_clean_up() {
    local -a args
    mapfile -d '' -t args 2>/dev/null < "/proc/$1/cmdline" || return 1
    [[ "${args[0]:-}" == *conmon && " ${args[*]} " == *" --exit-delay "* ]]
}

# That cleanup creates the store again while it is being deleted. Nothing is left for it to do, so end
# those that wait and let the ones that have begun finish. SIGTERM would only start all of them now.
remaining=()
for attempt in {1..100}; do
    mapfile -t remaining < <(engine_processes)
    if [[ "${#remaining[@]}" -eq 0 ]]; then
        break
    fi
    if [[ "${attempt}" -eq 76 ]]; then
        echo "::warning::Stopping processes of the job's container engine that did not finish: ${remaining[*]}"
    fi
    for pid in "${remaining[@]}"; do
        if waits_to_clean_up "${pid}" || [[ "${attempt}" -gt 75 ]]; then
            kill -KILL "${pid}" 2>/dev/null || true
        fi
    done
    sleep 0.2
done
if [[ "${#remaining[@]}" -ne 0 ]]; then
    echo "::error::Processes of the job's container engine did not end: ${remaining[*]}"
    cleanup_status=1
fi
# The storage namespace can bind-mount the overlay driver and netns directories.
# Detach only these job-owned mounts before deleting subordinate-UID layer files.
if ! timeout 60s "${engine[@]}" unshare bash -s -- "${service_dir}" "${runtime_dir}" <<'REMOVE_STORAGE'
set -euo pipefail
umount -l "$1/storage/overlay" 2>/dev/null || true
umount -l "$2/netns" 2>/dev/null || true
rm -rf --one-file-system -- "$1" "$2"
REMOVE_STORAGE
then
    cleanup_status=1
fi
# Podman's shutdown can recreate ordinary lock files after the child exits.
if ! rm -rf --one-file-system -- "${service_dir}" "${runtime_dir}"; then
    cleanup_status=1
fi
exit "${cleanup_status}"
