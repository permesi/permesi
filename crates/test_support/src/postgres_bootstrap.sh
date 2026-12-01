# Run only inside the disposable PostgreSQL container. Keep passwords in the
# exec environment and a short-lived passfile, never on the psql command line.
set +x
set -eu
umask 077
passdir=$(mktemp -d /tmp/permesi-bootstrap-auth.XXXXXXXX)
trap 'rm -rf -- "$passdir"' EXIT
trap 'exit 1' HUP INT TERM

escape_pgpass() {
    printf '%s' "$1" | sed 's/[\\:*]/\\&/g'
}

admin=$(escape_pgpass "$BOOTSTRAP_USER")
password=$(escape_pgpass "$BOOTSTRAP_PASSWORD")
export PGPASSFILE="$passdir/pgpass"
unset PGPASSWORD BOOTSTRAP_PASSWORD
{
    for database in postgres genesis permesi; do
        printf '127.0.0.1:5432:%s:%s:%s\n' "$database" "$admin" "$password"
    done
    printf '127.0.0.1:5432:genesis:openbao_genesis:%s\n' "$GENESIS_DB_OWNER_PASSWORD"
    printf '127.0.0.1:5432:permesi:openbao_permesi:%s\n' "$PERMESI_DB_OWNER_PASSWORD"
} > "$PGPASSFILE"
unset password

psql -X --no-password -h 127.0.0.1 -p 5432 -U "$BOOTSTRAP_USER" -d postgres \
    -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -f /tmp/permesi-bootstrap/00_init.sql >/dev/null
