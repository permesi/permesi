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
prefix="${BOOTSTRAP_INSTANCE:+${BOOTSTRAP_INSTANCE}_}"
{
    for database in postgres "${prefix}genesis" "${prefix}permesi"; do
        printf '127.0.0.1:5432:%s:%s:%s\n' "$database" "$admin" "$password"
    done
    printf '127.0.0.1:5432:%sgenesis:openbao_%sgenesis:%s\n' "$prefix" "$prefix" "$GENESIS_DB_OWNER_PASSWORD"
    printf '127.0.0.1:5432:%spermesi:openbao_%spermesi:%s\n' "$prefix" "$prefix" "$PERMESI_DB_OWNER_PASSWORD"
} > "$PGPASSFILE"
unset password

psql -X --no-password -h 127.0.0.1 -p 5432 -U "$BOOTSTRAP_USER" -d postgres \
    -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -v instance="$BOOTSTRAP_INSTANCE" -f "$BOOTSTRAP_SCRIPTS/00_init.sql" >/dev/null
