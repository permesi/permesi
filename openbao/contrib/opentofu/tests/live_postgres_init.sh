#!/bin/sh
# Run inside the official PostgreSQL entrypoint's initialization phase.
(
    set +x
    set -eu
    umask 077
    passfile=$(mktemp)
    trap 'rm -f "$passfile"' EXIT
    # The entrypoint sets PGPASSWORD for its own admin connections. Use a
    # passfile instead in this subprocess so canonical SQL can switch users.
    unset PGPASSWORD
    {
        printf '*:*:*:%s:%s\n' "$POSTGRES_USER" "$POSTGRES_PASSWORD"
        printf '*:*:*:openbao_permesi:%s\n' "$PERMESI_DB_OWNER_PASSWORD"
        printf '*:*:*:openbao_genesis:%s\n' "$GENESIS_DB_OWNER_PASSWORD"
    } >"$passfile"
    PGPASSFILE=$passfile psql -X -w -U "$POSTGRES_USER" -d postgres \
        --set ON_ERROR_STOP=1 --file /db/sql/container-entrypoint.sql
)
