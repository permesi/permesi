#!/usr/bin/env bash
# Follow one Actions run and recover when the local watch loses contact with GitHub.
set -euo pipefail

run="$1"
for attempt in {1..5}; do
    if gh run watch "$run" --exit-status; then
        exit 0
    fi

    # watch uses the jobs endpoint. The run endpoint can still report a final
    # outcome when the jobs endpoint returned a transient error.
    if outcome="$(gh run view "$run" --json status,conclusion         --jq 'if .status == "completed" then .conclusion else "active" end')"; then
        case "$outcome" in
            success) exit 0 ;;
            active) ;;
            *) printf 'Actions run %s finished with %s.\n' "$run" "$outcome" >&2; exit 1 ;;
        esac
    fi

    if (( attempt < 5 )); then
        printf 'Lost the watch for Actions run %s. Reconnecting in 5 seconds.\n' "$run" >&2
        sleep 5
    fi
done

printf 'Could not follow Actions run %s. Check its status before dispatching another run.\n' "$run" >&2
exit 1
