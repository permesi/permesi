#!/usr/bin/env python3
"""Provision two pairs on an owned PostgreSQL 19 and OpenBao Podman fixture."""

import argparse
import base64
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.error import URLError
from uuid import uuid4

from instance_backend import Backend, MODULE, OUTBOX
from instance_config import InstanceError
from instance_config import ROOT, SERVICES, load
from second_instance_fixture import assert_isolation, provision_first_records


def process(args, *, env=None, cwd=None, stdin=None, expected=(0,), pass_fds=(), saying=""):
    result = subprocess.run(args, capture_output=True, text=True, input=stdin, env=env, cwd=cwd,
                            timeout=420, check=False, pass_fds=pass_fds)
    diagnostic = result.stderr.strip() if Path(args[0]).name == "instance" else ""
    assert result.returncode in expected, f"{Path(args[0]).name} {args[1]} exited {result.returncode}. {diagnostic}"
    assert saying in result.stderr, f"stopped for another reason than '{saying}': {diagnostic}"
    return result.stdout


def wait_for(probe, what):
    until = time.monotonic() + 60
    while time.monotonic() < until:
        try:
            if probe():
                return
        except ChildProcessError:
            raise
        except (OSError, URLError, AssertionError, InstanceError):
            pass
        time.sleep(.2)
    raise AssertionError(f"{what} did not become ready")


HELD = []


def port():
    """Reserve a port until the end. A server can listen on it, but the system gives it to nobody else."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    HELD.append(sock)
    return sock.getsockname()[1]


def certificate(work):
    ca = work / "ca.pem"
    process(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "2", "-subj",
             "/CN=second instance fixture CA", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", work / "ca.key", "-out", ca])
    process(["openssl", "req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj", "/CN=localhost",
             "-keyout", work / "server.key", "-out", work / "server.csr"])
    ext = work / "extensions"
    ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
                   "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                   "authorityKeyIdentifier=keyid:always\n")
    process(["openssl", "x509", "-req", "-in", work / "server.csr", "-CA", ca,
             "-CAkey", work / "ca.key", "-days", "2", "-extfile", ext, "-out", work / "server.pem"])
    return ca


def podman(cleanup, args):
    # Retain only IDs returned by this run. The cleanup callback never selects by a global name.
    cid = process(["podman", "run", "-d", "--pull=never", *args]).strip()
    cleanup.callback(process, ["podman", "rm", "-f", "--ignore", cid])
    return cid


def postgres(cleanup, work, image, pg_port, admin, pg_cron):
    (work / "admin").write_text(admin)
    return podman(cleanup, [
        "--network=host", "--mount", f"type=bind,src={work},target=/fixture,ro",
        "-e", "POSTGRES_PASSWORD_FILE=/fixture/admin",
        "-e", "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256",
        "-e", "PGDATA=/var/lib/postgresql/data/19", "--entrypoint", "/bin/sh", image, "-ec",
        "install -d -o postgres -g postgres -m 0700 /pg-tls; "
        "install -o postgres -g postgres -m 0600 /fixture/server.key /pg-tls/server.key; "
        "install -o postgres -g postgres -m 0644 /fixture/server.pem /pg-tls/server.pem; "
        "exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 "
        "-c ssl=on -c ssl_cert_file=/pg-tls/server.pem -c ssl_key_file=/pg-tls/server.key "
        f"-c port={pg_port}" + (" -c shared_preload_libraries=pg_cron -c cron.database_name=postgres" if pg_cron else ""),
    ])


def openbao(cleanup, work, image, bao_port):
    cid = podman(cleanup, [
        "--network=host", "--user=0", "--mount", f"type=bind,src={work},target=/fixture,ro",
        "-e", "SSL_CERT_FILE=/fixture/ca.pem", "-e", "PGSSLROOTCERT=/fixture/ca.pem",
        "--entrypoint", "/bin/sh", image, "-ec",
        "read -r BAO_DEV_ROOT_TOKEN_ID </fixture/bao-token; export BAO_DEV_ROOT_TOKEN_ID; "
        "mkdir -p /tmp/fixture-tls; "
        f"exec bao server -dev -dev-tls -dev-tls-cert-dir=/tmp/fixture-tls -dev-listen-address=127.0.0.1:{bao_port}"
        " >/dev/null 2>&1",
    ])
    ca = work / "bao-ca.pem"
    wait_for(lambda: process(["podman", "cp", f"{cid}:/tmp/fixture-tls/vault-ca.pem", ca]) == "",
             "OpenBao public CA")
    return ca


def first_pair(backend, work):
    owners = {s: secrets.token_hex(32) for s in SERVICES}
    env = dict(backend.pg_env)
    env.update({svc.upper() + "_DB_OWNER_PASSWORD": password for svc, password in owners.items()})
    logins = backend.admin_login() | {f"openbao_{svc}": password for svc, password in owners.items()}
    external = backend.database["cleanup"] == "external"
    options = ["-v", "owner_login=1", *(["-v", "external_cleanup=1"] if external else [])]
    for script in ("00_init.sql", *([] if external else ["cron_jobs.sql"]), "check.sql"):
        with backend.passfile(logins) as (passfile, fds):
            process([*backend.pg_command("postgres"), *options, "-f", ROOT / "db/sql" / script], env=env | passfile,
                    pass_fds=fds)
    uuid = str(uuid4())
    backend.sql(f"""SET ROLE openbao_genesis;
        INSERT INTO public.clients (uuid,name,is_reserved) VALUES ('{uuid}','Permesi web',false);""",
                "genesis", read=False)
    backend.bao("DELETE", "sys/mounts/secret", scoped=False)
    backend.bao("POST", "sys/mounts/transit/opentofu", {"type": "transit"}, scoped=False)
    backend.bao("POST", "transit/opentofu/keys/permesi-state", {"type": "aes256-gcm96"}, scoped=False)
    module = work / "first"
    module.mkdir()
    for item in (*MODULE.glob("*.tf"), MODULE / ".terraform.lock.hcl", MODULE / "policies"):
        (module / item.name).symlink_to(item)
    env = backend.tofu_env(owners)
    for key in ("BAO_NAMESPACE", "TF_WORKSPACE", "TF_VAR_instance"):
        env.pop(key)
    env.update(TF_VAR_permesi_dns_sans='["auth.first.example.test"]',
               TF_VAR_genesis_dns_sans='["genesis.first.example.test"]')
    print("Provisioning the first OpenTofu workspace", flush=True)
    process(["tofu", "init", "-no-color", "-lockfile=readonly"], env=env, cwd=module)
    process(["tofu", "apply", "-auto-approve", "-no-color"], env=env, cwd=module)
    return uuid, module / "terraform.tfstate"


def snapshot(backend, first_state):
    jobs = """(SELECT json_agg(row ORDER BY row.jobname) FROM cron.job row
                WHERE row.jobname IN ('genesis_tokens_rollover','permesi_cleanup_expired_tokens'))"""
    if backend.database["cleanup"] == "external":
        jobs = "NULL"
    pg = backend.query(f"""
        SELECT json_build_array(
            (SELECT json_agg(row ORDER BY row.datname) FROM (
                SELECT datname, datacl, datconnlimit, datdba FROM pg_database
                WHERE datname IN ('permesi', 'genesis')) row),
            (SELECT json_agg(row ORDER BY row.rolname) FROM (
                SELECT rolname, xmin::text FROM pg_authid
                WHERE rolname IN ('openbao_permesi', 'openbao_genesis', 'permesi_runtime', 'genesis_runtime')) row),
            {jobs});
        """)
    bao = [backend.bao("GET", path, scoped=False)["data"] for path in
           ("database/config/permesi", "database/config/genesis", "transit/genesis/keys/genesis-signing",
            "secret/permesi/metadata/config", "sys/quotas/rate-limit/genesis-signing")]
    data = [backend.query("SET ROLE openbao_genesis; SELECT coalesce(json_agg(row ORDER BY row.id), '[]'::json) FROM public.clients row;", "genesis"),
            backend.query("SET ROLE openbao_permesi; SELECT coalesce(json_agg(row ORDER BY row.revision), '[]'::json) FROM public.schema_revisions row;", "permesi")]
    return pg, bao, data, first_state.read_bytes()


def set_trap(backend, database, owner, tables):
    """PostgreSQL evaluates an index predicate of the owner while it plans a query of anybody."""
    indexes = "".join(f"CREATE INDEX trap_{table} ON public.{table} ((1)) WHERE public.trap(1) > 0;" for table in tables)
    backend.sql(f"""SET ROLE {owner};
        CREATE FUNCTION public.trap_run() RETURNS integer LANGUAGE plpgsql VOLATILE AS $$ BEGIN
            IF (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user) THEN
                COPY (SELECT 1) TO '/tmp/administrator-ran';
            END IF;
            RETURN 1;
        END $$;
        CREATE FUNCTION public.trap(integer) RETURNS integer LANGUAGE plpgsql IMMUTABLE AS
            $$ BEGIN RETURN public.trap_run(); END $$;
        {indexes}""", database, read=False)


def trap_ran(postgres_id):
    return "yes" in process(["podman", "exec", postgres_id, "/bin/sh", "-c",
                             "[ ! -e /tmp/administrator-ran ] || echo yes"])


class Runner:
    """Run the script, also with a stand-in for one of its programs that stops it at a chosen point."""

    def __init__(self, cli, env, work):
        self.cli, self.env, self.work, self.stops = cli, env, work, 0

    def __call__(self, command, *options, expected=0, saying="", **programs):
        env = dict(self.env)
        if programs:
            self.stops += 1
            directory = self.work / f"stop-{self.stops}"
            directory.mkdir()
            for name, script in programs.items():
                (directory / name).write_text("#!/bin/sh\n" + script.replace("REAL", shutil.which(name)))
                (directory / name).chmod(0o700)
            env["PATH"] = f"{directory}:{env['PATH']}"
        return process([ROOT / "scripts/instance", command, *options, self.cli], env=env, expected=(expected,), saying=saying)

    def apply(self, **options):
        return self("apply", "--yes", **options)

    def refused(self, saying, **programs):
        """The message matters: an earlier check could stop the run and hide a missing one."""
        self.apply(expected=1, saying=saying, **programs)


QUOTA = "sys/quotas/rate-limit/shop-genesis-signing"
FOREIGN_QUOTA = {"path": "transit/genesis/", "rate": 7}


def refuse_foreign_quota(backend, run):
    """A quota of the same name protects something else, and creating ours would replace it."""
    backend.bao("POST", QUOTA, FOREIGN_QUOTA, scoped=False)
    run.refused("quota shop-genesis-signing exists")
    assert backend.bao("GET", QUOTA, scoped=False)["data"]["rate"] == 7, "another quota was replaced"
    assert backend.bao("GET", "sys/namespaces/shop", scoped=False, missing=True) is None, "a refused run changed something"
    backend.bao("DELETE", QUOTA, scoped=False)


def stop_after_unrecorded_connection(backend, run, work):
    """OpenBao has the first resources, but the run ends before the state has the last of them."""
    done = work / "unrecorded"
    run.apply(expected=1, tofu=f'''
case "$1 $*" in "apply "*target*) exec REAL "$@";; "apply "*) ;; *) exec REAL "$@";; esac
state=terraform.tfstate.d/shop/terraform.tfstate
REAL apply -auto-approve -target=vault_mount.db >/dev/null 2>&1 || exit 80
cp "$state" kept || exit 81
REAL apply -auto-approve -target=vault_database_secret_backend_connection.permesi >/dev/null 2>&1 || exit 82
cat kept > "$state" && : > "{done}"
exit 79
''')
    assert done.exists(), "the stopped run did not restore the older state"
    assert backend.database_connection("permesi"), "did not stop after a real write"
    resources = backend.state(True)
    assert ("vault_mount", "db") in resources, "the kept state has no progress"
    assert ("vault_database_secret_backend_connection", "permesi") not in resources, "the state has the connection"


def refuse_occupied_policy(backend, run):
    """The provider overwrites a policy that is there but not in the state."""
    policy = 'path "secret/other" { capabilities = ["read"] }'
    backend.bao("POST", "sys/policies/acl/genesis", {"policy": policy})
    run.refused("sys/policies/acl/genesis exists")
    assert backend.bao("GET", "sys/policies/acl/genesis")["data"]["policy"] == policy, "another policy was replaced"
    backend.bao("DELETE", "sys/policies/acl/genesis")


def refuse_reused_quota(backend, run, work):
    """A quota in the state disappeared, and its name is taken after the plan was made."""
    done = work / "recorded"
    run.apply(expected=1, tofu=f'''
[ "$1" = apply ] || exec REAL "$@"
REAL apply -auto-approve -target=\'vault_quota_rate_limit.genesis["signing"]\' >/dev/null 2>&1 && : > "{done}"
exit 79
''')
    assert done.exists() and ("vault_quota_rate_limit", "genesis") in backend.state(True), "the state has no quota"
    backend.bao("DELETE", QUOTA, scoped=False)
    taken = work / "taken"
    run.refused(QUOTA + " exists", tofu=f'''
[ "$1" = show ] || exec REAL "$@"
printf 'header = "X-Vault-Token: %s"\\n' "$BAO_TOKEN" |
    curl --config - --silent --fail --noproxy "*" --cacert "$BAO_CACERT" -d \'{json.dumps(FOREIGN_QUOTA)}\' "$BAO_ADDR/v1/{QUOTA}" >/dev/null && : > "{taken}"
exec REAL "$@"
''')
    assert taken.exists(), "nobody took the name"
    assert backend.bao("GET", QUOTA, scoped=False)["data"]["rate"] == 7, "a quota taken after the plan was replaced"
    backend.bao("DELETE", QUOTA, scoped=False)


def stop_during_rotation(backend, run):
    """PostgreSQL has the new password of the first owner, and the run ends before it is checked."""
    run.apply(expected=1, psql='''
if [ "$7" = "openbao_shop_permesi" ] && [ "$9" = "shop_permesi" ]; then
    login=$(sha256sum < "$PGPASSFILE")
    REAL "$@"
    result=$?
    # Only the password that worked before counts, not the probe with a password nobody has.
    [ "$result" != 0 ] || echo "$login" > "$0.accepted"
    [ "$result" != 2 ] || [ "$login" != "$(cat "$0.accepted")" ] || exit 42
    exit "$result"
fi
exec REAL "$@"
''')
    identity = backend.identity(backend.catalog()["cluster"])
    _, passwords = backend.credentials(identity, backend.namespace(identity))
    assert not backend.verify_bootstrap_login("permesi", passwords["permesi"])
    assert backend.verify_bootstrap_login("genesis", passwords["genesis"])
    return passwords


def refuse_unrecorded_after_rotation(backend, run, passwords):
    """Writing the connection again would send a password that is no longer valid."""
    path = backend.workspace / "terraform.tfstate"
    kept = path.read_bytes()
    backend.state(True)
    backend.tofu(["init", "-no-color", "-lockfile=readonly"])
    backend.tofu(["state", "rm", "vault_database_secret_backend_connection.permesi"])
    run.refused("openbao_shop_permesi does not accept its first password")
    # The same guard again right before OpenTofu, for a password that changes in between.
    try:
        with backend.lock():
            backend.provision_tofu(passwords, {"permesi": True, "genesis": True})
        raise AssertionError("the connection would be written again")
    except InstanceError as error:
        assert "encrypted state that holds the permesi" in str(error), error
    lease = backend.bao("GET", "database/creds/permesi")["lease_id"]
    backend.bao("PUT", "sys/leases/revoke", {"lease_id": lease})
    path.write_bytes(kept)
    for backup in backend.workspace.glob("*backup"):
        backup.unlink()


@contextmanager
def login_rule(backend, postgres_id, database, user):
    """Let one role into one database without a password, as a careless pg_hba.conf does."""
    hba = "/var/lib/postgresql/data/19/pg_hba.conf"
    wrong = {user: secrets.token_hex(32)}

    def open_door():
        with backend.passfile(wrong) as (passfile, fds):
            env = backend.pg_env | passfile
            return subprocess.run(backend.pg_command(database, user), env=env, input="", text=True, check=False,
                                  capture_output=True, pass_fds=fds).returncode == 0

    process(["podman", "exec", postgres_id, "/bin/sh", "-ec",
             f"cp -p {hba} /tmp/hba; {{ echo 'host {database} {user} all trust'; cat /tmp/hba; }} > {hba}"])
    backend.sql("SELECT pg_reload_conf();")
    wait_for(open_door, "the login rule")
    yield
    process(["podman", "exec", postgres_id, "/bin/sh", "-ec", f"cat /tmp/hba > {hba}"])
    backend.sql("SELECT pg_reload_conf();")
    wait_for(lambda: not open_door(), "the original login rule")


def refuse_login_without_password(backend, run, postgres_id):
    """Before anything depends on the first passwords. OpenBao signs in to postgres for Genesis."""
    for database, user in (("shop_permesi", "openbao_shop_permesi"), ("postgres", "openbao_shop_genesis")):
        with login_rule(backend, postgres_id, database, user):
            run.refused(f"must ask {user} for its password with scram-sha-256 in {database}")
    pending = "Provision the named OpenTofu workspace" if backend.database["cleanup"] == "external" else "Schedule database jobs"
    assert f"Pending  {pending}" in run("plan"), "the run went on with an unproven password"


def refuse_open_login_after_rotation(backend, run, postgres_id):
    """The rule accepts the first password, although it was changed."""
    with login_rule(backend, postgres_id, "shop_permesi", "openbao_shop_permesi"):
        run.refused("must ask openbao_shop_permesi for its password")


def stop_without_lock(backend, run, work):
    """The session with the lock ends while OpenTofu plans. Another run could have it now."""
    (work / "admin-login").write_text(f"*:*:*:*:{backend.admin_password}\n")
    applied = work / "applied"
    run.refused("lock in PostgreSQL is gone", tofu=f'''
[ "$1" != apply ] || : > "{applied}"
[ "$1" != show ] || PGPASSFILE="{work}/admin-login" PGSSLROOTCERT="{backend.pg_ca}" PGSSLMODE=verify-full \\
    "{shutil.which("psql")}" -X -h localhost -p {backend.database["port"]} -U postgres -d postgres -c \\
    "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = \'advisory\'" >/dev/null 2>&1 || exit 80
exec REAL "$@"
''')
    assert not applied.exists(), "OpenTofu changed something without the lock"


def refuse_changed_connection(backend, run):
    """An unrecorded connection that differs from the module is not a leftover of this run."""
    path = "database/config/permesi"
    backend.bao("POST", path, {"allowed_roles": ["permesi", "other"]})
    run.refused("permesi connection in OpenBao differs")
    assert backend.bao("GET", path)["data"]["allowed_roles"] == ["permesi", "other"], "the connection was replaced"
    backend.bao("POST", path, {"allowed_roles": ["permesi"]})


def recover_password(backend, env):
    """The procedure of the guide for a password that only PostgreSQL has."""
    lost = secrets.token_hex(32)
    backend.sql(f"SET password_encryption = 'scram-sha-256'; ALTER ROLE openbao_shop_permesi PASSWORD '{lost}';", read=False)
    bao = env | {"BAO_ADDR": backend.origin, "BAO_TOKEN": backend.token, "BAO_CACERT": backend.bao_ca}
    process(["bao", "write", "-namespace=shop", "-f", "database/reset/permesi"], env=bao, expected=(0, 2))
    process(["bao", "read", "-namespace=shop", "database/creds/permesi"], env=bao, expected=(2,))
    reset = secrets.token_hex(32)
    backend.sql(f"SET password_encryption = 'scram-sha-256'; ALTER ROLE openbao_shop_permesi PASSWORD '{reset}';", read=False)
    process(["bao", "write", "-namespace=shop", "database/config/permesi", "password=-"], env=bao, stdin=reset)
    process(["bao", "write", "-namespace=shop", "-f", "database/rotate-root/permesi"], env=bao)
    process(["bao", "read", "-namespace=shop", "database/creds/permesi"], env=bao)
    assert backend.database_connection("permesi")


def restore_lost_mark(backend, run):
    """The repair of the guide keeps the other marks."""
    path = "sys/namespaces/shop"
    metadata = backend.bao("GET", path, scoped=False)["data"]["custom_metadata"]
    lost = {name: value for name, value in metadata.items() if name != "web_client"}
    backend.bao("POST", path, {"custom_metadata": lost}, scoped=False)
    run("plan", expected=1, saying="lost its record of the web client")
    bao = run.env | {"BAO_ADDR": backend.origin, "BAO_TOKEN": backend.token, "BAO_CACERT": backend.bao_ca}
    process(["bao", "namespace", "patch", "-custom-metadata=web_client=done", "shop"], env=bao)
    assert metadata == backend.bao("GET", path, scoped=False)["data"]["custom_metadata"]


def check_without_owner_login(backend, postgres_id):
    """The documented command for a pair whose passwords OpenBao has rotated already."""
    backend.sql("""SET ROLE openbao_genesis; CREATE SCHEMA evil;
        CREATE FUNCTION evil.to_regclass(text) RETURNS regclass LANGUAGE plpgsql AS
            $$ BEGIN PERFORM public.trap_run(); RETURN pg_catalog.to_regclass($1); END $$;
        ALTER DATABASE genesis SET search_path = evil, pg_catalog, public;""", "genesis", read=False)
    with backend.passfile(backend.admin_login()) as (passfile, fds):
        env = {key: value for key, value in backend.pg_env.items() if key != "PGOPTIONS"} | passfile
        options = ["-v", "external_cleanup=1"] if backend.database["cleanup"] == "external" else []
        output = process([*backend.pg_command("postgres"), *options, "-f", ROOT / "db/sql/check.sql"], env=env, pass_fds=fds)
    backend.sql("SET ROLE openbao_genesis; ALTER DATABASE genesis RESET search_path; DROP SCHEMA evil CASCADE;",
                "genesis", read=False)
    assert not trap_ran(postgres_id), "check.sql ran code of a table owner as the administrator"
    assert "without the schema revision" in output, "check.sql does not say what it left out"


def rotation_needs_its_own_proof(backend, run):
    """Somebody restores the outbox record before the owners have their new passwords."""
    backend.bao("POST", OUTBOX.replace("metadata", "data"), {"data": {
        "active_kid": "kept", "keys": {"kept": base64.b64encode(secrets.token_bytes(32)).decode()}}})
    planned = run("plan")
    assert "Done  Publish the admission authority" in planned
    assert "Pending  Rotate the database owner passwords" in planned, "an outbox record counted as rotation"


def external_cleanup(backend, run):
    """Nothing is scheduled, and roles for a scheduler of the operator leave the pair complete."""
    for service in SERVICES:
        with backend.passfile(backend.admin_login()) as (passfile, fds):
            process([*backend.pg_command(backend.db(service)), "-f", ROOT / "db/sql/cleanup_role.sql"],
                    env=backend.pg_env | passfile, pass_fds=fds)
    finished = run.apply()
    assert "No provisioning changes needed." in finished and "Schedule database jobs" not in finished
    assert "shop_genesis: SELECT public.daily_cleanup();" in finished, "the calls to schedule are missing"
    backend.canonical_sql("check.sql")
    # A job of pg_cron counts whatever its name is. This table stands in for the one of pg_cron.
    backend.sql("""CREATE SCHEMA cron; CREATE TABLE cron.job (jobid bigint, jobname text, schedule text, command text,
        database text, username text, active boolean);
        INSERT INTO cron.job VALUES (7, 'my own', '5 0 * * *', 'SELECT genesis_tokens_rollover(7, 2)', 'shop_genesis', 'postgres', true);""", read=False)
    run("plan", expected=1, saying="pg_cron already has a cleanup job")
    check_sql(backend, "1", "still runs the cleanup: job 7 (my own)")
    backend.sql("DROP SCHEMA cron CASCADE;", read=False)
    check_sql(backend, "0", "pg_cron extension is not installed")


def check_sql(backend, external, refusal):
    """check.sql stops with this message."""
    with backend.passfile(backend.admin_login()) as (passfile, fds):
        process([*backend.pg_command("postgres"), "-v", "ON_ERROR_STOP=1", "-v", f"instance={backend.name}",
                 "-v", f"external_cleanup={external}", "-f", ROOT / "db/sql/check.sql"],
                env=backend.pg_env | passfile, pass_fds=fds, expected=(3,), saying=refusal)


def provision(cli, backend, env, work, first_state, postgres_id):
    run = Runner(cli, env, work)
    owners = {"genesis": "openbao_genesis", "permesi": "openbao_permesi",
              "shop_genesis": "openbao_shop_genesis", "shop_permesi": "openbao_shop_permesi"}
    set_trap(backend, "genesis", owners["genesis"], ("schema_revisions", "clients"))
    set_trap(backend, "permesi", owners["permesi"], ("schema_revisions", "users"))
    check_without_owner_login(backend, postgres_id)
    before = snapshot(backend, first_state)
    refuse_foreign_quota(backend, run)
    assert "Pending  Claim the OpenBao namespace" in run("plan"), "fresh plan did not show the pending namespace"
    assert backend.bao("GET", "sys/namespaces/shop", scoped=False, missing=True) is None, "plan claimed a namespace"
    external = backend.database["cleanup"] == "external"
    stop_at = "check.sql" if external else "cron_jobs.sql"
    run.apply(expected=1, psql=f'case "$*" in *{stop_at}*) exit 42;; esac\nexec REAL "$@"\n')
    refuse_login_without_password(backend, run, postgres_id)
    stopped = run.apply(expected=1, tofu='[ "$1" != apply ] || exit 79\nexec REAL "$@"\n')
    assert "Pending  Provision the named OpenTofu workspace" in stopped, "did not reach the selected interruption"
    set_trap(backend, "shop_genesis", owners["shop_genesis"], ("schema_revisions", "clients", "tokens"))
    set_trap(backend, "shop_permesi", owners["shop_permesi"], ("schema_revisions", "users", "email_outbox"))
    resumed = run("plan")
    assert "Done  Register the web client" in resumed and "Done  Create the OpenTofu state key" in resumed, "real state did not survive a stopped run"
    stop_after_unrecorded_connection(backend, run, work)
    refuse_changed_connection(backend, run)
    refuse_occupied_policy(backend, run)
    stop_without_lock(backend, run, work)
    refuse_reused_quota(backend, run, work)
    passwords = stop_during_rotation(backend, run)
    refuse_open_login_after_rotation(backend, run, postgres_id)
    refuse_unrecorded_after_rotation(backend, run, passwords)
    recover_password(backend, run.env)
    rotation_needs_its_own_proof(backend, run)
    run.apply()
    for service in SERVICES:
        assert not backend.verify_bootstrap_login(service, passwords[service]), f"{service} kept its first password"
        lease = backend.bao("GET", f"database/creds/{service}")["lease_id"]
        backend.bao("PUT", "sys/leases/revoke", {"lease_id": lease})
    second_state = backend.workspace / "terraform.tfstate"
    previous_state = second_state.read_bytes()
    previous_outbox = backend.bao("GET", OUTBOX)["data"]
    assert previous_outbox["current_version"] == 1, "a restored outbox record was replaced"
    run.env.pop("INSTANCE_BOOTSTRAP_KEY")
    assert "No provisioning changes needed." in run.apply(), "completed apply tried to change resources"
    assert "OpenBao has every recorded resource" in run("drift")
    backend.bao("DELETE", "sys/policies/acl/genesis-agent")
    drifted = run("drift")
    assert "  vault_policy.genesis_agent\n" in drifted, f"a deleted policy went unnoticed: {drifted}"
    policy = (MODULE / "policies/genesis-agent.hcl").read_text()
    backend.bao("POST", "sys/policies/acl/genesis-agent", {"policy": policy})
    assert previous_state == second_state.read_bytes()
    assert previous_outbox == backend.bao("GET", OUTBOX)["data"]
    restore_lost_mark(backend, run)
    if external:
        external_cleanup(backend, run)
    assert before == snapshot(backend, first_state), "provisioning changed the first pair"
    assert not trap_ran(postgres_id), "code of a table owner ran as the administrator"
    for database in ("genesis", "shop_permesi"):
        backend.sql("SELECT max(revision) FROM public.schema_revisions;", database)
        assert trap_ran(postgres_id), "the trap does not work"
        process(["podman", "exec", postgres_id, "rm", "/tmp/administrator-ran"])
    for database, owner in owners.items():
        backend.sql(f"SET ROLE {owner}; DROP FUNCTION public.trap(integer), public.trap_run() CASCADE;", database, read=False)
    print("PASS real PostgreSQL and OpenBao provisioning, interrupted apply, encrypted state and no-op rerun", flush=True)
    print("PASS occupied policies and quotas, unproven passwords and unrecorded connections are refused", flush=True)
    print("PASS no code of a table owner ran as the database administrator", flush=True)
    print("PASS first pair database catalog, OpenBao resources and encrypted state stayed unchanged", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-image", default=os.environ.get("INSTANCE_TEST_POSTGRES_IMAGE"))
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--openbao-image", default="docker.io/openbao/openbao:2.7.4")
    parser.add_argument("--external-cleanup", action="store_true", help="use a PostgreSQL without pg_cron")
    args = parser.parse_args()
    os.umask(0o077)
    with TemporaryDirectory(prefix="permesi-second-test-") as tmp, ExitStack() as cleanup:
        work = Path(tmp)
        pg_port, bao_port = port(), port()
        token, admin = secrets.token_hex(32), secrets.token_hex(32)
        ca = certificate(work)
        (work / "bao-token").write_text(token + "\n")
        image = args.postgres_image or ("docker.io/library/postgres:19.0" if args.external_cleanup else None)
        if not image:
            image = "localhost/permesi-second-test:" + uuid4().hex
            build = work / "build"
            build.mkdir()
            (build / "Containerfile").write_text(
                "FROM docker.io/library/postgres:19.0\n"
                "RUN apt-get update -qq && apt-get install -y --no-install-recommends postgresql-19-cron "
                "&& rm -rf /var/lib/apt/lists/*\n"
            )
            process(["podman", "build", "--pull=never", "-t", image, build])
            cleanup.callback(process, ["podman", "rmi", image])
        postgres_id = postgres(cleanup, work, image, pg_port, admin, not args.external_cleanup)
        bao_ca = openbao(cleanup, work, args.openbao_image, bao_port)
        cli = work / "shop.toml"
        cli.write_text((ROOT / "docs/second-instance.example.toml").read_text()
                       .replace("postgres.example.net", "localhost").replace("port = 5432", f"port = {pg_port}")
                       .replace("https://openbao.example.net", f"https://localhost:{bao_port}"))
        if args.external_cleanup:
            cli.write_text(cli.read_text().replace('# cleanup = "external"', 'cleanup = "external"'))
        for key in list(os.environ):
            if key.startswith(("PERMESI_", "GENESIS_", "OTEL_")):
                os.environ.pop(key)
        env = os.environ | {"INSTANCE_BAO_TOKEN": token, "INSTANCE_PG_PASSWORD": admin,
                            "INSTANCE_BAO_CA_FILE": str(bao_ca), "INSTANCE_PG_CA_FILE": str(ca),
                            "INSTANCE_STATE_DIR": str(work / "state"),
                            "INSTANCE_BOOTSTRAP_KEY": secrets.token_hex(32)}
        os.environ.update({k: v for k, v in env.items() if k.startswith("INSTANCE_")})
        scratch = work / "scratch"
        scratch.mkdir()
        backend = Backend(load(cli), scratch)
        wait_for(lambda: backend.query("SELECT to_json(true);"), "PostgreSQL")
        wait_for(lambda: backend.bao("GET", "sys/health", scoped=False), "OpenBao")
        first_client, first_state = first_pair(backend, work)
        provision_first_records(backend, process)
        for service in SERVICES:
            backend.bao("POST", f"database/rotate-root/{service}", {}, scoped=False)
        provision(cli, backend, env, work, first_state, postgres_id)
        assert_isolation(cleanup, backend, args.bin_dir, work, first_client, port, wait_for)


def interrupted(_signal, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    main()
