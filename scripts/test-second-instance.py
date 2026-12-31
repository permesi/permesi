#!/usr/bin/env python3
"""Provision two pairs on an owned PostgreSQL 19 and OpenBao Podman fixture."""

import argparse
from contextlib import ExitStack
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

from instance_backend import Backend, MODULE
from instance_config import InstanceError
from instance_config import ROOT, SERVICES, load
from second_instance_fixture import assert_isolation, provision_first_records


def process(args, *, env=None, cwd=None, stdin=None, expected=(0,), pass_fds=()):
    result = subprocess.run(args, capture_output=True, text=True, input=stdin, env=env, cwd=cwd,
                            timeout=420, check=False, pass_fds=pass_fds)
    diagnostic = result.stderr.strip() if Path(args[0]).name == "instance" else ""
    assert result.returncode in expected, f"{Path(args[0]).name} {args[1]} exited {result.returncode}. {diagnostic}"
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


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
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


def postgres(cleanup, work, image, pg_port, admin):
    (work / "admin").write_text(admin)
    podman(cleanup, [
        "--network=host", "--mount", f"type=bind,src={work},target=/fixture,ro",
        "-e", "POSTGRES_PASSWORD_FILE=/fixture/admin",
        "-e", "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256",
        "-e", "PGDATA=/var/lib/postgresql/data/19", "--entrypoint", "/bin/sh", image, "-ec",
        "install -d -o postgres -g postgres -m 0700 /pg-tls; "
        "install -o postgres -g postgres -m 0600 /fixture/server.key /pg-tls/server.key; "
        "install -o postgres -g postgres -m 0644 /fixture/server.pem /pg-tls/server.pem; "
        "exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 "
        "-c ssl=on -c ssl_cert_file=/pg-tls/server.pem -c ssl_key_file=/pg-tls/server.key "
        f"-c port={pg_port} -c shared_preload_libraries=pg_cron -c cron.database_name=postgres",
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
    env = backend.pg_env | {"PGPASSFILE": os.fspath(backend.passfile)}
    with backend.passfile.open("a") as handle:
        for svc, password in owners.items():
            handle.write(f"localhost:{backend.database['port']}:*:openbao_{svc}:{password}\n")
            env[svc.upper() + "_DB_OWNER_PASSWORD"] = password
    for script in ("00_init.sql", "cron_jobs.sql", "check.sql"):
        process([*backend.pg_command("postgres"), "-f", ROOT / "db/sql" / script], env=env,
                pass_fds=backend.pass_fds)
    uuid = str(uuid4())
    backend.sql(f"INSERT INTO public.clients (uuid,name,is_reserved) VALUES ('{uuid}','Permesi web',false);",
                "genesis", read=False, user="openbao_genesis")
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
    pg = backend.query("""
        SELECT json_build_array(
            (SELECT json_agg(row ORDER BY row.datname) FROM (
                SELECT datname, datacl, datconnlimit, datdba FROM pg_database
                WHERE datname IN ('permesi', 'genesis')) row),
            (SELECT json_agg(row ORDER BY row.rolname) FROM (
                SELECT rolname, xmin::text FROM pg_authid
                WHERE rolname IN ('openbao_permesi', 'openbao_genesis', 'permesi_runtime', 'genesis_runtime')) row),
            (SELECT json_agg(row ORDER BY row.jobname) FROM cron.job row
                WHERE row.jobname IN ('genesis_tokens_rollover','permesi_cleanup_expired_tokens')));
        """)
    bao = [backend.bao("GET", path, scoped=False)["data"] for path in
           ("database/config/permesi", "database/config/genesis", "transit/genesis/keys/genesis-signing",
            "secret/permesi/metadata/config", "sys/quotas/rate-limit/genesis-signing")]
    data = [backend.query("SELECT coalesce(json_agg(row ORDER BY row.id), '[]'::json) FROM public.clients row;", "genesis"),
            backend.query("SELECT coalesce(json_agg(row ORDER BY row.revision), '[]'::json) FROM public.schema_revisions row;", "permesi")]
    return pg, bao, data, first_state.read_bytes()


def provision(cli, backend, env, work, first_state):
    command = [ROOT / "scripts/instance"]
    # A view in place of a table would run its owner's code as the administrator.
    backend.sql("""SET ROLE openbao_genesis; ALTER TABLE public.clients RENAME TO clients_away;
        CREATE VIEW public.clients AS SELECT * FROM public.clients_away;""", "genesis", read=False)
    process([*command, "plan", cli], env=env, expected=(1,))
    backend.sql("""DROP VIEW public.clients; ALTER TABLE public.clients_away RENAME TO clients;""", "genesis", read=False)
    # A quota of the same name protects something else, and creating ours would replace it.
    foreign = "sys/quotas/rate-limit/shop-genesis-signing"
    backend.bao("POST", foreign, {"path": "transit/genesis/", "rate": 7}, scoped=False)
    process([*command, "apply", "--yes", cli], env=env, expected=(1,))
    assert backend.bao("GET", foreign, scoped=False)["data"]["rate"] == 7, "another quota was replaced"
    assert backend.namespace(backend.identity(backend.catalog()["cluster"])) is None, "a refused run changed something"
    backend.bao("DELETE", foreign, scoped=False)
    before = snapshot(backend, first_state)
    planned = process([*command, "plan", cli], env=env)
    assert "Pending  Claim the OpenBao namespace" in planned, "fresh plan did not show the pending namespace"
    assert backend.namespace(backend.identity(backend.catalog()["cluster"])) is None, "plan claimed a namespace"
    stop_bin = work / "stop-bin"
    stop_bin.mkdir()
    tofu = shutil.which("tofu")
    (stop_bin / "tofu").write_text(f'#!/bin/sh\n[ "$1" != apply ] || exit 79\nexec "{tofu}" "$@"\n')
    (stop_bin / "tofu").chmod(0o700)
    stopped = process([*command, "apply", "--yes", cli], env=env | {"PATH": str(stop_bin) + ":" + env["PATH"]}, expected=(1,))
    assert "Pending  Provision the named OpenTofu workspace" in stopped, "did not reach the selected interruption"
    resumed = process([*command, "plan", cli], env=env)
    assert "Done  Register the web client" in resumed and "Done  Create the OpenTofu state key" in resumed, "real state did not survive a stopped run"
    # OpenBao has the first resources, but the run ends before the state has the last of them.
    (stop_bin / "tofu").write_text(f'''#!/bin/sh
case "$1 $*" in "apply "*target*) exec "{tofu}" "$@";; "apply "*) ;; *) exec "{tofu}" "$@";; esac
state=terraform.tfstate.d/shop/terraform.tfstate
"{tofu}" apply -auto-approve -target=vault_mount.db >/dev/null 2>&1 || exit 80
cp "$state" kept || exit 81
"{tofu}" apply -auto-approve -target=vault_database_secret_backend_connection.permesi >/dev/null 2>&1 || exit 82
cat kept > "$state"
exit 79
''')
    process([*command, "apply", "--yes", cli], env=env | {"PATH": str(stop_bin) + ":" + env["PATH"]}, expected=(1,))
    assert backend.database_connection("permesi"), "did not stop after a real write"
    stop_sql = work / "stop-sql"
    stop_sql.mkdir()
    real_psql = shutil.which("psql")
    (stop_sql / "psql").write_text(f'''#!/bin/sh
if [ "$7" = "openbao_shop_permesi" ] && [ "$9" = "shop_permesi" ]; then
    "{real_psql}" "$@"
    result=$?
    [ "$result" != 2 ] || exit 42
    exit "$result"
fi
exec "{real_psql}" "$@"
''')
    (stop_sql / "psql").chmod(0o700)
    process([*command, "apply", "--yes", cli],
            env=env | {"PATH": str(stop_sql) + ":" + env["PATH"]}, expected=(1,))
    rotating = process([*command, "plan", cli], env=env)
    assert "Done  Publish the admission authority" in rotating and "Pending  Finish database owner" in rotating
    identity = backend.identity(backend.catalog()["cluster"])
    _, passwords = backend.credentials(identity, backend.namespace(identity))
    backend.prepare_passfile(passwords)
    assert not backend.verify_bootstrap_login("permesi") and backend.verify_bootstrap_login("genesis")
    backend.prepare_passfile()
    process([*command, "apply", "--yes", cli], env=env)
    second_state = Path(env["INSTANCE_STATE_DIR"]) / "shop" / "terraform.tfstate"
    previous_state = second_state.read_bytes()
    previous_outbox = backend.bao("GET", "secret/permesi/metadata/email-outbox")["data"]
    env.pop("INSTANCE_BOOTSTRAP_KEY")
    repeated = process([*command, "apply", "--yes", cli], env=env)
    assert "No provisioning changes needed." in repeated, "completed apply tried to change resources"
    assert previous_state == second_state.read_bytes()
    assert previous_outbox == backend.bao("GET", "secret/permesi/metadata/email-outbox")["data"]
    assert before == snapshot(backend, first_state), "provisioning changed the first pair"
    print("PASS real PostgreSQL and OpenBao provisioning, interrupted apply, encrypted state and no-op rerun", flush=True)
    print("PASS first pair database catalog, OpenBao resources and encrypted state stayed unchanged", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-image", default=os.environ.get("INSTANCE_TEST_POSTGRES_IMAGE"))
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--openbao-image", default="docker.io/openbao/openbao:2.7.4")
    args = parser.parse_args()
    os.umask(0o077)
    with TemporaryDirectory(prefix="permesi-second-test-") as tmp, ExitStack() as cleanup:
        work = Path(tmp)
        pg_port, bao_port = port(), port()
        token, admin = secrets.token_hex(32), secrets.token_hex(32)
        ca = certificate(work)
        (work / "bao-token").write_text(token + "\n")
        image = args.postgres_image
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
        postgres(cleanup, work, image, pg_port, admin)
        bao_ca = openbao(cleanup, work, args.openbao_image, bao_port)
        cli = work / "shop.toml"
        cli.write_text((ROOT / "docs/second-instance.example.toml").read_text()
                       .replace("postgres.example.net", "localhost").replace("port = 5432", f"port = {pg_port}")
                       .replace("https://openbao.example.net", f"https://localhost:{bao_port}"))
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
        cleanup.callback(backend.close)
        backend.prepare_passfile()
        wait_for(lambda: backend.query("SELECT to_json(true);"), "PostgreSQL")
        wait_for(lambda: backend.bao("GET", "sys/health", scoped=False), "OpenBao")
        first_client, first_state = first_pair(backend, work)
        provision_first_records(backend, process)
        for service in SERVICES:
            backend.bao("POST", f"database/rotate-root/{service}", {}, scoped=False)
        provision(cli, backend, env, work, first_state)
        assert_isolation(cleanup, backend, args.bin_dir, work, first_client, port, wait_for)


def interrupted(_signal, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    main()
