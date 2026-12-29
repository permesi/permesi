#!/usr/bin/env bash
# Reuse a Release dispatch for the current develop commit and advance main after CI.
set -euo pipefail

script_dir="$(dirname -- "${BASH_SOURCE[0]}")"
requested_run="${1:-}"
git fetch --quiet origin develop
sha="$(git rev-parse origin/develop)"

# Limit discovery to manual releases for the captured commit on develop.
list_releases() {
    gh run list --workflow release.yml --branch develop --commit "$sha" \
        --event workflow_dispatch "$@"
}

# GitHub can still report the old result immediately after accepting a retry.
retry_failed_jobs() {
    local run="$1" previous_attempt="$2" attempt
    echo "Retrying failed jobs in Release run $run."
    gh run rerun "$run" --failed
    for _ in {1..30}; do
        if attempt="$(gh run view "$run" --json attempt --jq .attempt)" &&
            [[ "$attempt" =~ ^[0-9]+$ ]] && (( attempt > previous_attempt )); then
            return 0
        fi
        sleep 2
    done
    echo "The new attempt for Release run $run did not appear. Check GitHub before retrying." >&2
    return 1
}

if [[ -z "$requested_run" || "$requested_run" == fresh ]]; then
    releases="$(list_releases --limit 100 --json attempt,conclusion,databaseId,status)"
    # A successful run still counts if an older recipe dispatched a redundant run later.
    existing="$(jq -c 'map(select(.conclusion == "success"))[0] //
        map(select(.status != "completed"))[0] // .[0] // empty' <<<"$releases")"
    status="$(jq -r '.status // empty' <<<"$existing")"
    conclusion="$(jq -r '.conclusion // empty' <<<"$existing")"

    if [[ -z "$existing" || "$requested_run" == fresh ]]; then
        if [[ -n "$existing" && ( "$status" != completed || "$conclusion" == success ) ]]; then
            echo "This commit already has an active or successful Release run. Use just release." >&2
            exit 1
        fi
        # The charts used for qualification must already be on Helm main.
        python3 "$script_dir/release-chart-guard.py" "$sha"
        last="$(jq -r '.[0].databaseId // 0' <<<"$releases")"
        gh workflow run release.yml --ref develop
        for _ in {1..30}; do
            run="$(list_releases --limit 1 --json databaseId \
                --jq ".[0].databaseId | select(. != null and . > ${last})")"
            [[ -z "$run" ]] || break
            sleep 2
        done
        [[ -n "$run" ]] || { echo "The dispatched Release run did not appear." >&2; exit 1; }
    else
        run="$(jq -r '.databaseId' <<<"$existing")"
        if [[ "$status" == completed && "$conclusion" == failure ]]; then
            retry_failed_jobs "$run" "$(jq -r '.attempt' <<<"$existing")"
        fi
    fi
else
    run="$requested_run"
    [[ "$run" =~ ^[0-9]+$ ]] || { echo "Supply a numeric Release run ID or fresh." >&2; exit 1; }
    gh api "repos/{owner}/{repo}/actions/runs/$run" |
        jq -e --arg sha "$sha" '
            .path == ".github/workflows/release.yml" and
            .event == "workflow_dispatch" and .head_branch == "develop" and
            .head_sha == $sha' >/dev/null ||
        { echo "Run $run must be a Release dispatch for the current develop commit $sha." >&2; exit 1; }
fi

echo "Following Release run $run. To follow this exact run again, run: just release $run"
bash "$script_dir/watch-action-run.sh" "$run"
# Develop's own Test & Build must pass before main can move.
for _ in {1..30}; do
    ci="$(gh run list --workflow build.yml --branch develop --commit "$sha" --limit 1 \
        --json databaseId --jq '.[0].databaseId // empty')"
    [[ -z "$ci" ]] || break
    sleep 2
done
[[ -n "$ci" ]] || { echo "No Test & Build run for $sha. Resume with: just release $run" >&2; exit 1; }
echo "Waiting for develop's Test & Build (run $ci) before moving main..."
bash "$script_dir/watch-action-run.sh" "$ci" ||
    { echo "Check Test & Build for $sha and resume with: just release $run" >&2; exit 1; }
git push origin "$sha:refs/heads/main"
echo "The web console of permesi.com is not published yet. Upgrade the API first, then run: just publish-console"
