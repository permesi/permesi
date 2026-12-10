#!/usr/bin/env bash
# Run from the workspace root to date pending notes or extract a version's notes.
set -euo pipefail

if [[ $# != 2 || ! $2 =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "Usage: release-changelog.sh release|notes X.Y.Z" >&2
    exit 1
fi
version=$2
file=CHANGELOG.md
[[ -f "$file" && ! -L "$file" ]] || { echo "Expected a regular $file" >&2; exit 1; }

case $1 in
    release)
        updated=$(mktemp)
        trap 'rm -f -- "$updated"' EXIT
        awk -v version="$version" -v date="$(date -u +%F)" '
            function fallback() { print "\n- Updated the workspace version and OpenAPI specs." }
            /^##[[:blank:]]+/ {
                if (pending && !has_notes) { fallback(); print "" }
                pending = 0
                if ($2 == "[" version "]" || $2 == version) {
                    print "CHANGELOG.md already contains " version > "/dev/stderr"
                    exit 1
                }
                unreleased = /^##[[:blank:]]+Unreleased[[:blank:]]*$/
                if (++sections == 1) {
                    print "## [" version "] - " date
                    if (unreleased) { pending = 1; next }
                    fallback()
                    print ""
                } else if (unreleased) {
                    print "Unreleased must be the first section" > "/dev/stderr"
                    exit 1
                }
            }
            pending && !has_notes {
                if (!/[^[:space:]]/) next
                print ""
                has_notes = 1
            }
            { print; last = $0 }
            END {
                if (!sections) {
                    if (last ~ /[^[:space:]]/) print ""
                    print "## [" version "] - " date
                    fallback()
                } else if (pending && !has_notes) {
                    fallback()
                }
            }
        ' "$file" > "$updated"
        cat "$updated" > "$file"
        ;;
    notes)
        notes=$(awk -v version="$version" '
            /^##[[:blank:]]+/ {
                inside = ($2 == "[" version "]" || $2 == version)
                if (inside && ++matches > 1) {
                    print "Duplicate changelog section for " version > "/dev/stderr"
                    exit 1
                }
                next
            }
            inside && (started || /[^[:space:]]/) { print; started = 1 }
        ' "$file")
        [[ -n "$notes" ]] || { echo "No changelog notes for $version" >&2; exit 1; }
        printf '%s\n' "$notes"
        ;;
    *)
        echo "Usage: release-changelog.sh release|notes X.Y.Z" >&2
        exit 1
        ;;
esac
