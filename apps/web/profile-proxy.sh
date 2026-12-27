#!/bin/sh
# Lets this image answer /<profile>.keys, .gpg, /profile.json and /vcard with the API's reply.
#
# The nginx entrypoint runs this before nginx starts. Without PERMESI_WEB_API_URL it writes
# nothing and nginx.conf works as if this did not exist. A wrong setting stops the container:
# otherwise those addresses would answer 200 with the web app, and a script reading keys could
# not tell. The rule goes to /tmp, the one directory that is writable with a read-only root.
#
#   PERMESI_WEB_API_URL          https://host[:port] of the API
#   PERMESI_WEB_API_CA_FILE      CAs its certificate must come from (default: the public ones)
#   PERMESI_WEB_TRUSTED_PROXIES  comma-separated CIDRs that may name the visitor in X-Real-IP
set -eu

dir=/tmp/permesi-web
fail() {
  echo "$0: $1" >&2
  exit 1
}

rm -rf "$dir"
api="${PERMESI_WEB_API_URL:-}"
[ -n "$api" ] || exit 0

# Everything below becomes nginx configuration, so only harmless characters get in.
newline='
'
case "$api${PERMESI_WEB_API_CA_FILE:-}${PERMESI_WEB_TRUSTED_PROXIES:-}" in
  *"$newline"*) fail "the PERMESI_WEB_* settings must be single lines" ;;
esac
echo "$api" | grep -Eq '^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?/?$' ||
  fail "PERMESI_WEB_API_URL must be https://host or https://host:port"
authority="${api#https://}"
authority="${authority%/}"
host="${authority%%:*}"
case "$authority" in
  *:*) port="${authority##*:}"; { [ "$port" -ge 1 ] && [ "$port" -le 65535 ]; } || fail "PERMESI_WEB_API_URL has no valid port" ;;
esac

ca="${PERMESI_WEB_API_CA_FILE:-/etc/ssl/certs/ca-certificates.crt}"
echo "$ca" | grep -Eq '^/[A-Za-z0-9._/-]+$' || fail "PERMESI_WEB_API_CA_FILE must be a plain absolute path"
[ -r "$ca" ] || fail "cannot read $ca"

trusted=""
proxies="${PERMESI_WEB_TRUSTED_PROXIES:-}"
cidr='[0-9A-Fa-f.:]+/[0-9]{1,3}'
[ -z "$proxies" ] || echo "$proxies" | grep -Eq "^$cidr( *, *$cidr)*\$" ||
  fail "PERMESI_WEB_TRUSTED_PROXIES must list CIDRs, separated by commas"
for cidr in $(echo "$proxies" | tr ',' ' '); do
  # Trusting everybody would let every visitor choose their address.
  case "$cidr" in */0 | */00 | */000) fail "PERMESI_WEB_TRUSTED_PROXIES must not cover every address" ;; esac
  trusted="$trusted    set_real_ip_from $cidr;$newline"
done

# Looked up while running: an API that is missing at startup must not keep the web app down.
resolvers="$(awk '$1 == "nameserver" && $2 !~ /%/ { printf "%s ", ($2 ~ /:/ ? "[" $2 "]" : $2) }' /etc/resolv.conf)"
[ -n "$resolvers" ] || fail "/etc/resolv.conf names no DNS server"

mkdir "$dir"
cat >"$dir/profiles.conf" <<EOF
location ~ "^/(?!a/)[^/]+(\.keys|\.gpg|/profile\.json|/vcard)\$" {
$trusted    real_ip_header X-Real-IP;

    resolver $resolvers;
    resolver_timeout 5s;
    set \$permesi_api "$authority";
    # nginx matched the cleaned-up path. An address written in another way, with /../ or encoded
    # characters, could mean another route to the API, so it is refused instead of passed on.
    if (\$request_uri !~ "^/[A-Za-z0-9-]+(\.keys|\.gpg|/profile\.json|/vcard)(\?|\$)") {
        return 404;
    }
    proxy_pass https://\$permesi_api\$uri;
    proxy_http_version 1.1;
    proxy_connect_timeout 5s;
    proxy_read_timeout 15s;

    # Only these headers are sent. The API trusts what this proxy says about the visitor, so
    # nothing else that a visitor sends may pass, and no credentials do.
    proxy_pass_request_headers off;
    proxy_pass_request_body off;
    proxy_set_header Host "$authority";
    proxy_set_header Connection "";
    proxy_set_header Content-Length "";
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_set_header Accept \$http_accept;
    proxy_set_header If-None-Match \$http_if_none_match;
    proxy_set_header User-Agent \$http_user_agent;

    proxy_ssl_server_name on;
    proxy_ssl_name "$host";
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 3;
    proxy_ssl_trusted_certificate $ca;

    # One source for the security headers, also of errors that nginx answers itself: the API's own
    # are replaced by these, and declaring any here drops those of the web application.
    proxy_hide_header X-Content-Type-Options;
    proxy_hide_header Content-Security-Policy;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Content-Security-Policy "default-src 'none'; sandbox; frame-ancestors 'none'" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
    add_header Permissions-Policy "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()" always;
}
EOF
echo "$0: public profile files come from https://$authority"
