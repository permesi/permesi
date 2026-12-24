#!/bin/sh
# Share a checkout's dev-only PostgreSQL owner values without sourcing a secret file.
set +x
set -eu

die() {
    printf '%s\n' "$1" >&2
    exit 1
}

load_owners() {
    [ "$(find "$1" -prune -type f -user "$(id -u)" -perm 0600 2>/dev/null)" = "$1" ] ||
        die "Missing or unsafe dev database owner file. Start a fresh dev stack with just postgres."
    {
        IFS= read -r permesi && IFS= read -r genesis
    } < "$1" || die "Incomplete dev database owner file."
    case "$permesi" in '*:5432:permesi:openbao_permesi:'*) ;; *) die "Invalid dev database owner file." ;; esac
    case "$genesis" in '*:5432:genesis:openbao_genesis:'*) ;; *) die "Invalid dev database owner file." ;; esac
    permesi=${permesi##*:}
    genesis=${genesis##*:}
    case "$permesi$genesis" in *[!0-9a-f]*) die "Invalid dev database owner file." ;; esac
    [ "${#permesi}" -eq 64 ] && [ "${#genesis}" -eq 64 ] && [ "$permesi" != "$genesis" ] ||
        die "Invalid dev database owner file."
}

case "${1:-bootstrap}" in
    prepare)
        cluster=$2
        passfile="$cluster.pgpass"
        if [ ! -e "$passfile" ] && [ ! -L "$passfile" ]; then
            [ ! -e "$cluster/PG_VERSION" ] ||
                die "Existing dev cluster has no owner file; it was left unchanged. Run 'just reset' to start a fresh dev stack."
            umask 077
            mkdir -p "${cluster%/*}"
            tmp=$(mktemp "$passfile.XXXXXX")
            trap 'rm -f -- "$tmp"' EXIT
            trap 'exit 1' HUP INT TERM
            permesi=$(openssl rand -hex 32)
            genesis=$(openssl rand -hex 32)
            [ "$permesi" != "$genesis" ] || die "Dev owner passwords are not distinct."
            printf '*:5432:permesi:openbao_permesi:%s\n*:5432:genesis:openbao_genesis:%s\n' \
                "$permesi" "$genesis" > "$tmp"
            ln -n "$tmp" "$passfile"
        fi
        load_owners "$passfile"
        ;;
    bootstrap)
        export PGPASSFILE="${PGDATA:?}.pgpass"
        load_owners "$PGPASSFILE"
        export PERMESI_DB_OWNER_PASSWORD="$permesi" GENESIS_DB_OWNER_PASSWORD="$genesis"
        unset PGPASSWORD PGSERVICE PGSERVICEFILE
        psql -Xw -U postgres -d postgres -v ON_ERROR_STOP=1 -f /db/sql/container-entrypoint.sql
        unset PERMESI_DB_OWNER_PASSWORD GENESIS_DB_OWNER_PASSWORD
        # The bundled web app and genesis-token use the local test client.
        psql -Xw -U openbao_genesis -d genesis -v ON_ERROR_STOP=1 -f /db/sql/seed_test_client.sql
        ;;
    tofu-vars)
        load_owners "$2"
        printf 'database_host = "postgres-permesi"\ndatabase_port = 5432\n'
        printf 'permesi_database_username = "openbao_permesi"\ngenesis_database_username = "openbao_genesis"\n'
        printf 'permesi_database_password = "%s"\ngenesis_database_password = "%s"\n' "$permesi" "$genesis"
        ;;
    *) die "Unknown dev database operation." ;;
esac
