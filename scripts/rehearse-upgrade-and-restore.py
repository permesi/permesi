#!/usr/bin/env python3
"""Rehearse an upgrade and a disaster recovery with real images, databases and a browser.

Usage: rehearse-upgrade-and-restore.py <permesi image> <genesis image> <web image> [<release>]

1. Install a release from its published images, with its SQL and OpenTofu module: the newest one that
   the upgrade tests list, or the one named.
   Sign up in Chromium, confirm the mailed link, sign in and create a passkey.
   0.7.0 starts on an empty database, so while the previous release is older than that, the given
   images are installed instead and step 2 applies the shipped scripts a second time.
2. Stop Permesi, upgrade the database with the shipped script, start the given images. The same
   password and the same passkey must still sign in, and a wrong password must not.
3. Queue a mail while the relay is down and see the backlog in the metrics. Back up PostgreSQL
   and OpenBao, destroy both, restore them into empty servers. The waiting mail is cancelled. Sign in
   both ways again, and use a password reset that is asked for now.
4. Take the database login away from OpenBao and see Permesi stop with an error.

Everything runs in one podman pod, so the servers talk over loopback, and is removed at the end.
Secrets stay in memory or in the private scratch directory. Needs podman, tofu, chromium, socat, unshare, openssl, git and node.
"""

import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REPO = Path(__file__).resolve().parents[1]
RELEASES = REPO / "services/permesi/tests/integration_server/upgrade/releases.txt"
# The bump lists a version before it has a tag, so this takes the last one that has one.
TAGS = set(subprocess.run(["git", "tag"], cwd=REPO, check=True, capture_output=True, text=True).stdout.split())
PREVIOUS = sys.argv[4] if len(sys.argv) > 4 else next(
    (name for name in reversed(re.findall(r"^([0-9.]+) [0-9]+$", RELEASES.read_text(), re.M)) if name in TAGS), None)
if PREVIOUS is None:
    sys.exit("No listed release has a tag here. Run scripts/fetch-upgrade-releases newest.")
# Whether that release can be upgraded: there is no way from 0.6 to applications.
UPGRADABLE = tuple(map(int, PREVIOUS.split("."))) >= (0, 7, 0)
POD = f"permesi-test-rehearsal-{secrets.token_hex(4)}"
OWNER = "openbao_permesi"
CLIENT = "00000000-0000-0000-0000-000000000000"
ISSUER = "https://genesis.rehearsal.test"


# Stands for an application's sign-in that came back with the backup. It belongs to no application,
# so its references are not checked.
REFRESH_FAMILY = """
SET session_replication_role = replica;
INSERT INTO oauth_refresh_families (source_code_hash, client_id, application_id, user_id, grant_id,
    authorization_revision, scope_ids, scope_names, issuer, audience, auth_time, issued_at, expires_at, idle_ttl_seconds)
SELECT sha256('rehearsal'), uuidv4(), uuidv4(), id, uuidv4(), uuidv4(), ARRAY[uuidv4(), uuidv4()],
    ARRAY['offline_access', 'openid'], 'rehearsal', 'rehearsal', now(), now(), now() + INTERVAL '30 days', 86400
FROM users LIMIT 1;
"""
# Who can connect to which database.
CONNECT = """SELECT string_agg(concat_ws(' ', datname, rolname), ', ' ORDER BY datname, rolname)
FROM pg_database, pg_roles WHERE has_database_privilege(pg_roles.oid, pg_database.oid, 'CONNECT')
    AND datname <> 'template0' AND rolname ~ '^(openbao_)?(permesi|genesis)(_runtime)?$'"""


def recipe(name):
    """Read a pinned image from the justfile."""
    return re.search(rf'^{name}\s*:=\s*"([^"]+)"', (REPO / ".justfile").read_text(), re.M)[1]


SECRETS = set()


def secret(value):
    """Remember a secret, so that no error message shows it."""
    SECRETS.add(value)
    return value


def redact(text):
    """Remove every remembered secret from a text."""
    for value in SECRETS:
        text = text.replace(value, "[secret]")
    return text


def run(*command, secrets_env=None, env=None, **options):
    """Run a command. `secrets_env` reaches it, and a container, by name and never as an argument."""
    if secrets_env:
        env = (env or os.environ) | secrets_env
        at = command.index("exec" if "exec" in command[:2] else "run") + 1
        command = (*command[:at], *(part for name in secrets_env for part in ("-e", name)), *command[at:])
    done = subprocess.run(command, capture_output=True, text=True, timeout=300, check=False, env=env, **options)
    if done.returncode:
        raise RuntimeError(redact(f"{' '.join(command[:2])} failed: {(done.stderr or done.stdout).strip()[-1500:]}"))
    return done.stdout


def step(text):
    """Say what was reached, with the time it took since the last line."""
    now = time.monotonic()
    print(f"[{now - step.last:5.1f}s] {text}", flush=True)
    step.last = now


step.last = time.monotonic()


def until(check, what, seconds=60):
    """Repeat a check until it returns something."""
    stop = time.monotonic() + seconds
    while time.monotonic() < stop:
        try:
            if found := check():
                return found
        except (OSError, RuntimeError, URLError):
            pass
        time.sleep(0.3)
    raise RuntimeError(f"timed out: {what}")


def hold_port():
    """Reserve a port. The engine can publish on it, but the system gives it to nobody else."""
    held = socket.socket()
    held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    held.bind(("127.0.0.1", 0))
    return held


class Rehearsal:
    """The pod, its servers and what an operator would keep outside of them."""

    def __init__(self, work, images):
        self.work, self.images = work, images
        self.held = [hold_port() for _ in range(3)]
        self.port, self.bao_port, self.mail_port = (held.getsockname()[1] for held in self.held)
        self.admin = secret(secrets.token_hex(16))
        self.owners = {name: secret(secrets.token_hex(16)) for name in ("permesi", "genesis")}
        self.token = self.unseal = self.certificate_key = ""

    def container(self, name, image, *options, command=(), secrets_env=None):
        """Start one container of the pod, replacing an earlier one of that name."""
        run("podman", "rm", "-f", "-v", "-i", "-t", "10", f"{POD}-{name}")
        run("podman", "run", "-d", "--pod", POD, "--name", f"{POD}-{name}", *options, image, *command,
            secrets_env=secrets_env)

    def stop(self, *names):
        """Stop containers the way an orchestrator does."""
        for name in names:
            run("podman", "stop", "-t", "20", f"{POD}-{name}")

    def psql(self, *arguments, user="postgres", database="postgres", text=None):
        """Run psql in the PostgreSQL container, with this SQL directory mounted by postgres()."""
        password = self.admin if user == "postgres" else self.owners[user.removeprefix("openbao_")]
        return run("podman", "exec", "-i", f"{POD}-postgres", "psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1",
                   "-U", user, "-d", database, *arguments, input=text, secrets_env={"PGPASSWORD": password})

    def bao(self, method, path, body=None):
        """Call OpenBao as the operator."""
        request = Request(f"http://127.0.0.1:{self.bao_port}/v1/{path}", method=method,
                          data=None if body is None else json.dumps(body).encode(),
                          headers={"X-Vault-Token": self.token} if self.token else {})
        try:
            with urlopen(request, timeout=20) as reply:
                raw = reply.read()
        except HTTPError as error:
            raise RuntimeError(f"OpenBao {method} {path}: {error.code} {error.read()[:300]}") from None
        return json.loads(raw) if raw else {}

    # -- servers -----------------------------------------------------------------------------

    def postgres(self):
        """Start an empty PostgreSQL with the SQL of both versions at hand."""
        self.container("postgres", recipe("postgres_image"), "-v", f"{self.work}/old/db/sql:/old:ro,z", "-v", f"{REPO}/db/sql:/new:ro,z",
                       "-v", f"{self.work}/backup:/backup:z", secrets_env={"POSTGRES_PASSWORD": self.admin})
        until(lambda: self.psql("-c", "SELECT 1"), "PostgreSQL")

    def openbao(self):
        """Start an empty OpenBao on Raft storage, as in production, and unseal it."""
        config = 'storage "raft" { path = "/openbao/file"\n node_id = "one" }\n' \
                 'listener "tcp" { address = "127.0.0.1:8200"\n tls_disable = 1 }\n' \
                 'listener "tcp" { address = "0.0.0.0:8210"\n tls_disable = 1 }\n' \
                 'api_addr = "http://127.0.0.1:8200"\ncluster_addr = "http://127.0.0.1:8201"\ndisable_mlock = true\n'
        self.container("openbao", recipe("openbao_image"), "-e", f"BAO_LOCAL_CONFIG={config}", "--cap-add", "IPC_LOCK",
                       "-v", f"{self.work}/backup:/backup:z", command=("server",))
        self.token = ""
        until(lambda: self.bao("GET", "sys/seal-status"), "OpenBao")
        made = self.bao("PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})
        self.bao("PUT", "sys/unseal", {"key": made["keys_base64"][0]})
        self.token = secret(made["root_token"])
        secret(made["keys_base64"][0])
        until(lambda: self.bao("GET", "sys/leader").get("is_self"), "the OpenBao leader")
        return made["keys_base64"][0]

    def tofu(self, module):
        """Apply an OpenTofu module to OpenBao, on the state of the one before."""
        directory = self.work / "tofu"
        directory.mkdir(exist_ok=True)
        for old in directory.glob("*.tf"):
            old.unlink()
        for source in [*module.glob("*.tf"), module / ".terraform.lock.hcl"]:
            shutil.copy(source, directory)
        shutil.copytree(module / "policies", directory / "policies", dirs_exist_ok=True)
        address = f"http://127.0.0.1:{self.bao_port}"
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("TF_", "BAO_", "VAULT_"))}
        environment = clean | {
            "BAO_ADDR": address, "BAO_TOKEN": self.token, "VAULT_ADDR": address, "VAULT_TOKEN": self.token,
            "TF_VAR_database_host": "127.0.0.1", "TF_VAR_database_sslmode": "disable",
            "TF_VAR_permesi_database_password": self.owners["permesi"],
            "TF_VAR_genesis_database_password": self.owners["genesis"],
        }
        run("tofu", "init", "-input=false", "-lockfile=readonly", "-no-color", cwd=directory, env=environment)
        run("tofu", "apply", "-auto-approve", "-input=false", "-no-color", cwd=directory, env=environment)

    def service(self, name, image, port, **settings):
        """Start Permesi or Genesis with a login of its own at OpenBao."""
        role = self.bao("GET", f"auth/approle/role/{name}/role-id")["data"]["role_id"]
        login = self.bao("POST", f"auth/approle/role/{name}/secret-id")["data"]["secret_id"]
        secret(login)
        prefix = name.upper()
        settings = {
            "PORT": port, "DSN": f"postgres://127.0.0.1:5432/{name}?sslmode=disable",
            "OPENBAO_URL": "http://127.0.0.1:8200", "OPENBAO_ROLE_ID": role, "OPENBAO_SECRET_ID": login,
            "TLS_PEM_BUNDLE": "/t/bundle.pem", "ADMISSION_ISS": ISSUER, "ADMISSION_AUD": "permesi",
            "LOG_FORMAT": "json", "LOG_LEVEL": "info", **settings,
        }
        path = self.work / f"{name}.env"
        path.write_text("".join(f"{prefix}_{key}={value}\n" for key, value in settings.items()))
        path.chmod(0o600)
        self.container(name, image, "--read-only", "--env-file", str(path), "-v", f"{self.work}/tls:/t:ro,z")

    def genesis(self, image):
        """Start Genesis, which mints the admission tokens."""
        self.service("genesis", image, 8000, TRUSTED_PROXIES="127.0.0.0/8", IP_HEADER="X-Real-IP")

    def permesi(self, image):
        """Start Permesi and wait until it serves."""
        origin = f"https://permesi.localhost:{self.port}"
        self.service("permesi", image, 8001, OIDC_ISSUER=f"https://auth.permesi.localhost:{self.port}",
                     FRONTEND_BASE_URL=origin, AUTH_TRUSTED_PROXIES="127.0.0.0/8",
                     OPAQUE_SERVER_ID="auth.permesi.localhost", PASSKEYS_RP_ID="permesi.localhost",
                     PASSKEYS_ALLOWED_ORIGINS=origin, SMTP_HOST="127.0.0.1", SMTP_PORT=1025, SMTP_TLS="none",
                     SMTP_FROM="permesi@permesi.test", SMTP_ALLOW_LOCAL_PLAINTEXT="true",
                     SIGNUP_DEVELOPMENT_DOMAINS="permesi.test", EMAIL_OUTBOX_POLL_SECONDS=1,
                     EMAIL_OUTBOX_BACKOFF_MAX_SECONDS=5, PASSWORD_RESET_ENABLED="true",
                     METRICS_ADDR="127.0.0.1:9000")
        self.healthy("permesi")

    def healthy(self, name):
        """Wait for a service's health answer through the edge."""
        def answers():
            state = run("podman", "inspect", "--format", "{{.State.Status}}", f"{POD}-{name}").strip()
            if state == "exited":
                raise SystemExit(redact(f"{name} stopped: {self.logs(name)[-2000:]}"))
            host = "auth" if name == "permesi" else name
            return self.curl(f"https://{host}.permesi.localhost:8443/health", "-f")
        until(answers, f"{name} to serve")

    def curl(self, url, *options):
        """Send a request from inside the pod."""
        host = url.split("/")[2]
        return run("podman", "exec", f"{POD}-edge", "curl", "-sS", "--max-time", "5", "--cacert", "/t/ca.pem",
                   "--resolve", f"{host}:127.0.0.1", *options, url)

    def logs(self, name):
        """Read a container's output."""
        done = subprocess.run(["podman", "logs", f"{POD}-{name}"], capture_output=True, text=True, check=False)
        return done.stdout + done.stderr

    def web(self, image):
        """Start the web application with this rehearsal's addresses."""
        self.container("web", image, "-v", f"{self.work}/tls/config.js:/usr/share/nginx/html/config.js:ro,z")
        # The browser opens a page once. The proxy's error page would stay there.
        until(lambda: self.curl("https://permesi.localhost:8443/login", "-f"), "web to serve")

    def mail(self):
        """Start the mail relay, which keeps what it gets."""
        self.container("mail", recipe("mailpit_image"), "--read-only", "--tmpfs", "/tmp")

    def edge(self):
        """Start the TLS proxy for the three public names."""
        base = next(line.split()[1] for line in (REPO / "apps/web/Dockerfile").read_text().splitlines()
                    if line.startswith("FROM "))
        self.container("edge", base, "-v", f"{self.work}/tls:/t:ro,z",
                       "-v", f"{self.work}/tls/edge.conf:/etc/nginx/conf.d/default.conf:ro,z")

    # -- files -------------------------------------------------------------------------------

    def prepare(self):
        """Create the certificates, the proxy rules and the previous release's files."""
        for name in ("tls", "backup", "browser/home", "browser/tmp", "old"):
            (self.work / name).mkdir(parents=True)
        (self.work / "backup").chmod(0o777)
        if UPGRADABLE:
            archive = subprocess.run(["git", "archive", PREVIOUS, "db/sql", "openbao/contrib/opentofu"], cwd=REPO,
                                     capture_output=True, check=True)
            subprocess.run(["tar", "-x", "-C", str(self.work / "old")], input=archive.stdout, check=True)
        else:
            shutil.copytree(REPO / "db/sql", self.work / "old/db/sql")
            shutil.copytree(REPO / "openbao/contrib/opentofu", self.work / "old/openbao/contrib/opentofu",
                            ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", "*.tfvars"))
        tls = self.work / "tls"
        names = ",".join(f"DNS:{prefix}permesi.localhost" for prefix in ("", "auth.", "genesis."))
        (tls / "san").write_text(f"subjectAltName={names}\n")
        key = ("-newkey", "rsa:2048", "-nodes")
        run("openssl", "req", "-x509", *key, "-days", "2", "-subj", "/CN=Rehearsal CA", "-addext",
            "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem", cwd=tls)
        run("openssl", "req", *key, "-subj", "/CN=permesi.localhost", "-keyout", "edge.key", "-out", "edge.csr", cwd=tls)
        run("openssl", "x509", "-req", "-in", "edge.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2",
            "-extfile", "san", "-out", "edge.pem", cwd=tls)
        (tls / "bundle.pem").write_text("".join((tls / part).read_text() for part in ("edge.key", "edge.pem", "ca.pem")))
        (tls / "config.js").write_text("window.PERMESI_CONFIG = " + json.dumps({
            "api_base_url": f"https://auth.permesi.localhost:{self.port}",
            "token_base_url": f"https://genesis.permesi.localhost:{self.port}",
            "client_id": CLIENT, "opaque_server_id": "auth.permesi.localhost"}) + ";\n")
        (tls / "edge.conf").write_text("".join(f"""
server {{
    listen 8443 ssl;
    server_name {host}permesi.localhost;
    ssl_certificate /t/edge.pem;
    ssl_certificate_key /t/edge.key;
    location / {{
        proxy_pass {upstream};
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_ssl_trusted_certificate /t/ca.pem;
        proxy_ssl_name {host}permesi.localhost;
        proxy_ssl_verify on;
    }}
}}""" for host, upstream in (("", "http://127.0.0.1:8080"), ("auth.", "https://127.0.0.1:8001"),
                             ("genesis.", "https://127.0.0.1:8000"))))
        (tls / "ca.key").chmod(0o600)
        for name in ("edge.key", "bundle.pem"):
            # The images run as other users; the scratch directory above stays private.
            (tls / name).chmod(0o644)
        public = subprocess.run(["openssl", "pkey", "-in", str(tls / "edge.key"), "-pubout", "-outform", "DER"],
                                capture_output=True, check=True).stdout
        self.certificate_key = base64.b64encode(hashlib.sha256(public).digest()).decode()

    # -- the rehearsal -----------------------------------------------------------------------

    def install_previous(self):
        """Install the previous release the documented way."""
        self.postgres()
        passfile = "".join(f"*:*:*:{user}:{password}\n" for user, password in (
            ("postgres", self.admin), (OWNER, self.owners["permesi"]), ("openbao_genesis", self.owners["genesis"])))
        container = f"{POD}-postgres"
        run("podman", "exec", "-i", container, "sh", "-c", "umask 077; cat >/tmp/pass", input=passfile)
        run("podman", "exec", "-e", "PGPASSFILE=/tmp/pass", container, "psql", "-Xqw", "-v", "ON_ERROR_STOP=1",
            "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres", "-f", "/old/00_init.sql",
            secrets_env={f"{name.upper()}_DB_OWNER_PASSWORD": password for name, password in self.owners.items()})
        self.psql("-f", "/old/seed_test_client.sql", user="openbao_genesis", database="genesis")

        self.unseal = self.openbao()
        self.bao("POST", "sys/mounts/transit/opentofu", {"type": "transit"})
        self.bao("POST", "transit/opentofu/keys/permesi-state", {})
        self.tofu(self.work / "old/openbao/contrib/opentofu")
        public = self.bao("GET", "transit/genesis/keys/genesis-signing")["data"]["keys"]["1"]["public_key"]
        self.bao("POST", "secret/permesi/data/admission-authority", {"data": {"minimum_version": 1, "keys": {"1": public}}})
        ring = {"active_kid": "one", "keys": {"one": base64.b64encode(secrets.token_bytes(32)).decode()}}
        self.bao("POST", "secret/permesi/data/email-outbox", {"data": ring})

    def upgrade(self):
        """Upgrade the database and OpenBao with what the new version ships."""
        said = self.psql("-f", "/new/upgrade_permesi.sql", user=OWNER, database="permesi")
        assert "The Permesi database is up to date." in said, said[-500:]
        said = self.psql("-f", "/new/upgrade_genesis.sql", user="openbao_genesis", database="genesis")
        assert "The Genesis database is up to date." in said, said[-500:]
        self.tofu(REPO / "openbao/contrib/opentofu")

    def backup(self):
        """Take the two backups that recovery needs, plus the unseal key kept elsewhere."""
        self.connect = self.psql("-c", CONNECT)
        self.dump("pg_dumpall", "--globals-only", "-f", "/backup/roles.sql")
        for name in ("permesi", "genesis"):
            self.dump("pg_dump", "--format=custom", "-f", f"/backup/{name}.dump", name)
            self.dump("pg_restore", "--list", f"/backup/{name}.dump")
        self.snapshot("save")

    def dump(self, tool, *arguments):
        """Run a PostgreSQL backup tool as the administrator."""
        return run("podman", "exec", f"{POD}-postgres", tool, "-h", "127.0.0.1", "-U", "postgres", *arguments,
                   secrets_env={"PGPASSWORD": self.admin})

    def snapshot(self, *action):
        """Save or restore the OpenBao snapshot."""
        run("podman", "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", f"{POD}-openbao", "bao", "operator", "raft",
            "snapshot", *action, "/backup/openbao.snap", secrets_env={"BAO_TOKEN": self.token})

    def restore(self):
        """Bring both back on empty servers, OpenBao first."""
        original = self.token
        self.openbao()
        self.snapshot("restore", "-force")
        # The restored data belongs to the original seal and the original tokens.
        self.token = original
        until(lambda: self.bao("PUT", "sys/unseal", {"key": self.unseal}).get("sealed") is False, "the original unseal key")
        until(lambda: self.bao("GET", "sys/leader").get("is_self"), "the restored OpenBao leader")

        # The new server has its own administrator, with another password.
        self.admin = secret(secrets.token_hex(16))
        self.postgres()
        roles = run("podman", "exec", f"{POD}-postgres", "grep", "-vE", "^(CREATE|ALTER) ROLE postgres[ ;]", "/backup/roles.sql")
        self.psql(text=roles)
        for name in ("permesi", "genesis"):
            self.dump("pg_restore", "--exit-on-error", "-d", "postgres", "--create", f"/backup/{name}.dump")
        # As in docs/backup-recovery.md: neither the dumps nor the roles have the rights of these two.
        self.psql(text="""REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;
            GRANT CONNECT ON DATABASE postgres TO openbao_permesi, openbao_genesis;""")
        assert self.psql("-c", CONNECT) == self.connect, "other roles can connect than before"
        self.psql(database="permesi", text=REFRESH_FAMILY)
        live = ("SELECT (SELECT count(*) FROM user_sessions), (SELECT count(*) FROM email_outbox WHERE status = 'pending'), "
                "(SELECT count(*) FROM password_reset_tokens WHERE consumed_at IS NULL), "
                "(SELECT count(*) FROM oauth_refresh_families WHERE revoked_at IS NULL)")
        before = self.psql("-c", live, database="permesi").strip()
        self.psql("-f", "/new/after_restore.sql", user=OWNER, database="permesi")
        after = self.psql("-c", live, database="permesi").strip()
        assert "0" not in before.split("|") and after == "0|0|0|0", (before, after)

    def metric(self, name):
        """Read one value from the mail metrics."""
        text = self.curl("http://127.0.0.1:9000/metrics", "-f")
        found = re.search(rf"^{name}(?:{{[^}}]*}})? ([0-9.]+)$", text, re.M)
        if not found:
            raise RuntimeError(f"no metric {name}")
        return float(found[1])

    @contextmanager
    def browser(self):
        """Keep one browser through everything; yield a function that takes a step."""
        errors = (self.work / "browser.log").open("w")
        child = subprocess.Popen(["node", str(REPO / "scripts/rehearse-browser.mjs"), str(self.work / "browser"),
                                  str(self.port), f"http://127.0.0.1:{self.mail_port}", self.certificate_key],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, text=True)

        def take(name=None):
            if name:
                child.stdin.write(name + "\n")
                child.stdin.flush()
            answer = child.stdout.readline().strip()
            if answer != "ok":
                raise RuntimeError(f"browser: {answer or (self.work / 'browser.log').read_text()[-800:]}")
        try:
            take()
            yield take
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                child.kill()
            errors.close()

    def rehearse(self):
        """Run all four parts."""
        self.prepare()
        run("podman", "pod", "create", "--name", POD, "-p", f"127.0.0.1:{self.port}:8443",
            "-p", f"127.0.0.1:{self.bao_port}:8210", "-p", f"127.0.0.1:{self.mail_port}:8025")
        self.edge()
        self.mail()
        self.install_previous()
        first, version = self.images, "the given images"
        if UPGRADABLE:
            first, version = {name: f"ghcr.io/permesi/{name}:{PREVIOUS}" for name in self.images}, PREVIOUS
        self.genesis(first["genesis"])
        self.permesi(first["permesi"])
        self.healthy("genesis")
        self.web(first["web"])
        step(f"{version} installed and running")
        with self.browser() as take:
            for name in ("signup", "password", "add-passkey", "passkey"):
                take(name)
            step(f"on {version}: signed up, confirmed the address, signed in by password and by passkey")

            self.stop("permesi", "genesis", "web")
            self.upgrade()
            self.genesis(self.images["genesis"])
            self.permesi(self.images["permesi"])
            self.healthy("genesis")
            self.web(self.images["web"])
            step("upgraded and running the new images")
            for name in ("password", "passkey", "wrong-password"):
                take(name)
            step("after the upgrade: the old password and the old passkey sign in, a wrong password does not")

            run("podman", "kill", f"{POD}-mail")
            take("ask-reset")
            asked = time.monotonic()
            until(lambda: self.metric("permesi_email_pending_depth") >= 1, "the backlog metric")
            step("the relay is down: the metrics show the waiting mail")

            self.stop("permesi", "genesis")
            self.backup()
            run("podman", "rm", "-f", "-v", "-t", "0", f"{POD}-postgres", f"{POD}-openbao")
            self.restore()
            # Before Permesi: after a failed delivery its worker pauses for up to a minute.
            self.mail()
            self.genesis(self.images["genesis"])
            self.permesi(self.images["permesi"])
            self.healthy("genesis")
            step("PostgreSQL and OpenBao were destroyed and restored from their backups")
            for name in ("password", "passkey"):
                take(name)
            # The one asked for before the disaster was cancelled, so this can only be the new one.
            # Permesi takes one request in 60 seconds from an account, which a real restore outlasts.
            time.sleep(max(0, asked + 61 - time.monotonic()))
            take("ask-reset")
            take("reset")
            take("password")
            until(lambda: self.metric("permesi_email_pending_depth") == 0, "the empty queue")
            step("after the restore: both sign in, and a newly requested password reset arrives and works")

            self.bao("PUT", "sys/leases/revoke-prefix/database/creds/permesi", {"sync": True})
            run("podman", "wait", f"{POD}-permesi")
            state = run("podman", "inspect", "--format", "{{.State.ExitCode}}", f"{POD}-permesi").strip()
            assert state != "0", "Permesi must stop with an error without its database login"
            errors = [line for line in self.logs("permesi").splitlines() if '"level":"ERROR"' in line]
            assert errors, "the log must say why"
            step(f"without its database login Permesi stopped with exit code {state} and logged: "
                 f"{json.loads(errors[-1])['fields'].get('message')}")


def main():
    """Check the arguments, rehearse and clean up."""
    if len(sys.argv) not in (4, 5):
        raise SystemExit(__doc__.split("\n\n")[1])
    work = Path(tempfile.mkdtemp(prefix="rehearsal.", dir=os.environ.get("REHEARSAL_TMPDIR")))
    rehearsal = Rehearsal(work, dict(zip(("permesi", "genesis", "web"), sys.argv[1:4], strict=True)))
    try:
        rehearsal.rehearse()
    except BaseException:
        if keep := os.environ.get("REHEARSAL_KEEP_LOGS"):
            for name in ("permesi", "genesis", "web", "edge", "postgres", "openbao", "mail"):
                Path(keep, f"{name}.log").write_text(rehearsal.logs(name))
            for shot in work.glob("browser/failed.png"):
                shutil.copy(shot, keep)
        raise
    finally:
        subprocess.run(["podman", "pod", "rm", "-f", "-t", "5", POD], capture_output=True, check=False)
        # Files that containers wrote belong to other users of the user namespace.
        subprocess.run(["podman", "unshare", "rm", "-rf", str(work)], capture_output=True, check=False)
    print("Rehearsal passed.")


if __name__ == "__main__":
    main()
