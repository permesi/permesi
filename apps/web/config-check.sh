#!/bin/sh
# Stops the container when config.js does not name the instance it serves.
#
# The nginx entrypoint runs this before nginx starts. The image is the same for every
# instance and contains none of these settings: mount your own config.js over it.
set -eu

file=/usr/share/nginx/html/config.js
missing=""
for key in api_base_url token_base_url client_id opaque_server_id; do
  # Lines that are only a comment don't count.
  grep -v '^[[:space:]]*//' "$file" 2>/dev/null |
    grep -Eq "[\"']?${key}[\"']?[[:space:]]*:[[:space:]]*[\"'][^\"'[:space:]]+[\"']" ||
    missing="$missing $key"
done
[ -z "$missing" ] || {
  echo "$0: $file does not set:$missing. Mount a config.js for this instance, see apps/web/README.md" >&2
  exit 1
}
