"""Bounded PostgreSQL, OpenBao and encrypted local OpenTofu operations."""

import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import ssl
import stat
import subprocess
from string import Formatter
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request

from instance_config import InstanceError, ROOT, SERVICES

MODULE = ROOT / "openbao/contrib/opentofu"
SQL = ROOT / "db/sql"
STATE_KEY = "transit/opentofu/keys/permesi-state"
AUTHORITY = "secret/permesi/metadata/admission-authority"
OUTBOX = "secret/permesi/metadata/email-outbox"
# Completed steps that leave nothing the script may look at. They are kept in the metadata of the
# namespace, which only an operator of the root namespace can change.
CLIENT_MARK = "web_client"
OUTBOX_MARK = "email_outbox"
JOBS = {
    "genesis": ("tokens_rollover", "5 0 * * *", "SELECT genesis_tokens_rollover(7, 2);"),
    "permesi": ("cleanup_expired_tokens", "15 0 * * *", "SELECT cleanup_expired_tokens();"),
}
FUNCTIONS = {"genesis": "genesis_tokens_rollover", "permesi": "cleanup_expired_tokens"}
# The keys of quotas.tf when the script uses the AppRole Agents.
QUOTAS = {"signing", "credentials", "pki", "bootstrap", "cert", "approle", "approle-agent"}
# These resources are conditional and are absent when the script uses the AppRole Agents.
OPTIONAL_RESOURCES = {
    ("vault_kubernetes_auth_backend_role", "permesi_agent"),
    ("vault_kubernetes_auth_backend_role", "genesis_agent"),
    ("vault_kubernetes_auth_backend_role", "permesi_upgrade"),
    ("vault_policy", "permesi_upgrade"),
    ("vault_database_secret_backend_role", "permesi_upgrade"),
    ("vault_kubernetes_auth_backend_role", "cleanup"),
    ("vault_policy", "cleanup"),
    ("vault_database_secret_backend_role", "cleanup"),
}
# Where a create of each type would write. Most providers overwrite what is already there.
# The root and intermediate certificates add to a PKI mount, which must be empty for them.
WRITE_PATHS = {
    "vault_policy": "sys/policies/acl/{name}",
    "vault_approle_auth_backend_role": "auth/{backend}/role/{role_name}",
    "vault_cert_auth_backend_role": "auth/{backend}/certs/{name}",
    "vault_database_secret_backend_connection": "{backend}/config/{name}",
    "vault_database_secret_backend_role": "{backend}/roles/{name}",
    "vault_pki_secret_backend_role": "{backend}/roles/{name}",
    "vault_transit_secret_backend_key": "{backend}/keys/{name}",
    "vault_kv_secret_v2": "{mount}/metadata/{name}",
    "vault_quota_rate_limit": "sys/quotas/rate-limit/{name}",
    "vault_pki_secret_backend_root_cert": "{backend}/issuers?list=true {backend}/keys?list=true",
    "vault_pki_secret_backend_intermediate_cert_request": "{backend}/issuers?list=true {backend}/keys?list=true",
    # The key of the request is already there.
    "vault_pki_secret_backend_intermediate_set_signed": "{backend}/issuers?list=true",
    # Always readable, with empty lists as long as there are no addresses.
    "vault_pki_secret_backend_config_urls": "{backend}/config/urls",
}
MOUNTS = {"vault_mount": "sys/mounts", "vault_auth_backend": "sys/auth"}
# Local values, and the signature of the intermediate certificate. Signing replaces nothing, but
# OpenBao keeps what it issued: a run that stops right after it leaves one unused certificate.
WRITES_NOTHING = {"random_id", "terraform_data", "vault_pki_secret_backend_root_sign_intermediate"}


def rotated_mark(service):
    return f"{service}_owner_rotated"


def run(stage, command, env, *, directory=None, stdin=None, statuses=(0,), pass_fds=()):
    """Capture output and replace every diagnostic with a fixed stage description."""
    try:
        with subprocess.Popen(command, env=env, cwd=directory, start_new_session=True, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              pass_fds=pass_fds) as child:
            try:
                stdout, stderr = child.communicate(stdin)
            except KeyboardInterrupt:
                # One interrupt lets OpenTofu save a checkpoint. The subprocess has its
                # own session, so a terminal interrupt is never forwarded twice.
                if child.poll() is None:
                    child.send_signal(signal.SIGINT)
                try:
                    child.communicate(timeout=25)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.communicate()
                raise
            result = subprocess.CompletedProcess(command, child.returncode, stdout, stderr)
    except (OSError, UnicodeError, ValueError):
        raise InstanceError(f"{stage} could not start or returned invalid output") from None
    if result.returncode not in statuses:
        raise InstanceError(f"{stage} failed (exit {result.returncode}). Child diagnostics were withheld")
    return result


def private_dir(path):
    """Accept an owned directory without symlinks or group or world access."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise InstanceError("OpenTofu state directory must be private, owned and free of symlinks")
    return True


class NoRedirect(HTTPRedirectHandler):
    """Keep root authentication on the exact configured OpenBao origin."""

    def redirect_request(self, *_args, **_kwargs):
        return None


class Backend:
    """Read trusted catalogs and run canonical provisioning only against the named pair."""

    def __init__(self, config, scratch):
        self.config = config
        self.name = config["name"]
        self.database = config["database"]
        self.scratch = scratch
        self.origin = config["openbao"]["origin"]
        self.token = os.environ.get("INSTANCE_BAO_TOKEN", "")
        self.pg_ca = os.environ.get("INSTANCE_PG_CA_FILE")
        self.bao_ca = os.environ.get("INSTANCE_BAO_CA_FILE")
        self.admin_password = os.environ.get("INSTANCE_PG_PASSWORD", "")
        self.encryption = "verify-full"
        if not self.token or any(not 33 <= ord(c) <= 126 for c in self.token):
            raise InstanceError("set INSTANCE_BAO_TOKEN to a root namespace operator token")
        if any(c in self.admin_password for c in "\r\n\0"):
            raise InstanceError("INSTANCE_PG_PASSWORD cannot contain a line break or NUL")
        self.session = None
        self.http = build_opener(ProxyHandler({}), NoRedirect(),
                                 HTTPSHandler(context=ssl.create_default_context(cafile=self.bao_ca)))
        self.env = {"PATH": os.environ["PATH"], "LC_ALL": "C", "TMPDIR": os.fspath(scratch),
                    "HOME": os.fspath(scratch)}
        self.pg_env = self.env | {"PGCONNECT_TIMEOUT": "6", "PGSSLMODE": self.encryption,
                                  "PGHOST": self.database["host"], "PGPORT": str(self.database["port"]),
                                  "PGOPTIONS": "-c search_path=pg_catalog"}
        self.pg_env["PGSSLROOTCERT"] = self.pg_ca or "system"
        state = os.environ.get("INSTANCE_STATE_DIR")
        self.state_root = Path(state) if state else MODULE / ".instance-state"
        if (not self.state_root.is_absolute() or self.state_root != self.state_root.resolve()
                or (self.state_root.is_relative_to(MODULE) and self.state_root != MODULE / ".instance-state")):
            raise InstanceError("INSTANCE_STATE_DIR must be an absolute dedicated path without symlinks")
        self.workspace = self.state_root / self.name
        self.work = self.scratch / "module"
        self.work.mkdir(mode=0o700)
        (self.work / "terraform.tfstate.d").symlink_to(self.state_root, target_is_directory=True)
        for path in (*MODULE.glob("*.tf"), MODULE / ".terraform.lock.hcl", MODULE / "policies"):
            (self.work / path.name).symlink_to(path)
    def db(self, service):
        return f"{self.name}_{service}"

    def openbao_db(self, service):
        """The database OpenBao signs in to. For Genesis it stays outside the limit of its database."""
        return self.db(service) if service == "permesi" else "postgres"

    def owner(self, service):
        return "openbao_" + self.db(service)

    def bao(self, method, path, data=None, *, scoped=True, namespace=None, missing=False):
        headers = {"X-Vault-Token": self.token, "Content-Type": "application/json"}
        if namespace or scoped:
            headers["X-Vault-Namespace"] = namespace or self.name
        request = Request(self.origin + "/v1/" + path, method=method, headers=headers,
                          data=json.dumps(data).encode() if data is not None else None)
        try:
            with self.http.open(request, timeout=60) as response:
                body = response.read(8_000_001)
                if len(body) > 8_000_000:
                    raise InstanceError("OpenBao response exceeds the size limit")
                return json.loads(body) if body else {}
        except HTTPError as error:
            if missing and error.code == 404:
                return None
            raise InstanceError(f"OpenBao {method} {path} failed (HTTP {error.code})") from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise InstanceError(f"OpenBao {method} {path} could not be verified") from None

    @contextmanager
    def passfile(self, logins):
        """Give one psql exactly the logins it uses, in memory where the system allows it."""
        def escape(value):
            return value.replace("\\", "\\\\").replace(":", "\\:")
        host, port = self.database["host"], self.database["port"]
        content = "".join(f"{host}:{port}:*:{user}:{escape(password)}\n"
                          for user, password in logins.items() if password)
        if hasattr(os, "memfd_create") and Path("/proc/self/fd").is_dir():
            fd = os.memfd_create("permesi-instance-pgpass")
            path, fds = f"/proc/self/fd/{fd}", (fd,)
        else:
            path = os.fspath(self.scratch / f"pgpass-{secrets.token_hex(8)}")
            fd, fds = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), ()
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, content.encode())
            yield {"PGPASSFILE": path}, fds
        finally:
            os.close(fd)
            if not fds:
                os.unlink(path)

    def admin_login(self):
        return {self.database["admin"]: self.admin_password}

    def pg_command(self, database, user=None):
        return ["psql", "-X", "--no-password", "-qAt", "-v", "ON_ERROR_STOP=1",
                "-U", user or self.database["admin"], "-d", database]

    def sql(self, sql, database="postgres", *, read=True, owner=None, password=None, statuses=(0,)):
        """Run as the administrator, or as one owner with the password OpenBao does not have yet.

        The administrator may only read system catalogs and cron.job: PostgreSQL runs expressions
        that the owner of a table wrote, for example those of an index, for whoever reads it."""
        user = self.owner(owner) if owner else None
        with self.passfile({user: password} if owner else self.admin_login()) as (passfile, fds):
            env = self.pg_env | passfile
            if read:
                env["PGOPTIONS"] += " -c default_transaction_read_only=on"
            if owner:
                # Without a password question an accepted login says nothing about the password.
                env["PGREQUIREAUTH"] = "scram-sha-256"
            return run("PostgreSQL query", self.pg_command(database, user), env, stdin=sql, statuses=statuses,
                       pass_fds=fds)

    def query(self, sql, database="postgres"):
        return json.loads(self.sql(sql, database).stdout)

    @contextmanager
    def lock(self):
        """Serialize apply across checkouts on this cluster, including the final reprobe."""
        with self.passfile(self.admin_login()) as (passfile, fds):
            env = self.pg_env | passfile
            # The session waits while the other steps run.
            env["PGOPTIONS"] += " -c idle_session_timeout=0"
            child = subprocess.Popen(self.pg_command("postgres"), env=env, text=True,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     pass_fds=fds)
            child.stdin.write(f"SELECT pg_try_advisory_lock(hashtextextended('scripts/instance:{self.name}', 0));\n")
            child.stdin.flush()
            locked = child.stdout.readline() == "t\n"
        try:
            if not locked:
                raise InstanceError("cannot take the provisioning lock for this instance")
            self.session = child
            yield
        finally:
            self.session = None
            try:
                child.stdin.close()
            except OSError:
                pass
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            child.stdout.close()

    def still_locked(self):
        """The lock lives as long as its session. Without it another run may be at work."""
        try:
            self.session.stdin.write("SELECT 'held';\n")
            self.session.stdin.flush()
            if select.select([self.session.stdout], [], [], 15)[0] and self.session.stdout.readline() == "held\n":
                return
        except (AttributeError, OSError):
            pass
        raise InstanceError("the provisioning lock in PostgreSQL is gone")

    def canonical_sql(self, filename, passwords=None):
        """Run a script of db/sql. With passwords it signs in as each owner for the owner's tables."""
        args = self.pg_command("postgres") + ["-v", f"instance={self.name}"]
        env, logins = dict(self.pg_env), self.admin_login()
        if passwords:
            args.extend(["-v", "owner_login=1"])
            logins |= {self.owner(svc): passwords[svc] for svc in SERVICES}
        if filename == "check.sql" and self.database["cleanup"] == "external":
            args.extend(["-v", "external_cleanup=1"])
        if filename == "00_init.sql":
            for svc in SERVICES:
                env[svc.upper() + "_DB_OWNER_PASSWORD"] = passwords[svc]
                args.extend(["-v", f"{svc}_connection_limit={self.config[svc]['database_connections']}"])
        with self.passfile(logins) as (passfile, fds):
            run(filename, args + ["-f", SQL / filename], env | passfile, pass_fds=fds)

    def catalog(self):
        """Collect names and ownership without invoking code in the selected databases."""
        names = ", ".join(f"'{self.db(s)}'" for s in SERVICES)
        return self.query(f"""
            SELECT json_build_object(
              'cluster', (SELECT system_identifier::text FROM pg_control_system()),
              'first', (SELECT count(*) = 2 FROM pg_database WHERE
                  (datname, pg_get_userbyid(datdba)) IN
                  (('permesi', 'openbao_permesi'), ('genesis', 'openbao_genesis'))),
              'shared_connect', EXISTS (SELECT FROM pg_database d,
                  aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
                  WHERE d.datname IN ('postgres','template1') AND a.grantee=0
                    AND a.privilege_type='CONNECT'),
              'cron', EXISTS (SELECT FROM pg_extension WHERE extname='pg_cron')
                  AND 'pg_cron' = ANY(string_to_array(replace(current_setting('shared_preload_libraries'),' ',''),','))
                  AND current_setting('cron.database_name', true)='postgres',
              'dbs', coalesce((SELECT json_object_agg(datname, json_build_object(
                  'owner', pg_get_userbyid(datdba), 'cap', datconnlimit))
                  FROM pg_database WHERE datname IN ({names})), '{{}}'::json),
              'roles', coalesce((SELECT json_object_agg(rolname,
                  NOT (rolsuper OR rolcreatedb OR rolreplication OR rolbypassrls)
                  AND CASE WHEN rolname LIKE 'openbao_%' THEN rolcanlogin AND rolcreaterole
                           ELSE NOT (rolcanlogin OR rolcreaterole) END)
                  FROM pg_roles WHERE rolname IN (
                  '{self.owner("permesi")}', '{self.owner("genesis")}',
                  '{self.db("permesi")}_runtime', '{self.db("genesis")}_runtime',
                  '{self.db("permesi")}_cleanup', '{self.db("genesis")}_cleanup',
                  '{self.db("permesi")}_schema_owner')), '{{}}'::json));
        """)

    def schema(self, service):
        """Look for the tables without reading them. Each bootstrap script commits all or nothing."""
        db = self.db(service)
        tables = ("schema_revisions", *(("users", "user_sessions") if service == "permesi" else ("clients", "tokens")))
        info = self.query(f"""
            SELECT json_build_object(
              'tables', (SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace
                  AND relkind IN ('r','p') AND relname IN ({', '.join(f"'{table}'" for table in tables)})),
              'other', EXISTS (SELECT FROM pg_class
                  WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p','v','m','S','f')),
              'acl', pg_has_role('{self.owner(service)}', '{db}_runtime', 'MEMBER')
                  AND has_database_privilege('{db}_runtime', '{db}', 'CONNECT'));
        """, db)
        if info["tables"] == 0 and not info["other"]:
            return False
        if info["tables"] != len(tables) or not info["acl"]:
            raise InstanceError(f"{db} has an incomplete or unexpected schema")
        return True

    def add_client(self, password):
        """Register the web client as the owner. Running it again changes nothing."""
        client = self.config["web"]["client_id"]
        result = self.sql(f"""
            INSERT INTO public.clients (uuid, name, is_reserved) VALUES ('{client}', 'Permesi web', false)
                ON CONFLICT (uuid) DO NOTHING;
            SELECT count(*) FROM public.clients
                WHERE uuid='{client}'::uuid AND name='Permesi web' AND NOT is_reserved;
        """, self.db("genesis"), read=False, owner="genesis", password=password)
        if result.stdout != "1\n":
            raise InstanceError("the web client UUID is already assigned to another registration")
        self.mark(CLIENT_MARK)

    def jobs(self):
        """Count the cleanup jobs in pg_cron, which is not installed everywhere."""
        if self.query("SELECT to_json(to_regclass('cron.job') IS NULL);"):
            return 0
        names = ", ".join(f"'{self.db(s)}_{JOBS[s][0]}'" for s in SERVICES)
        same = ""
        if self.database["cleanup"] == "external":
            # A job of another name would do the work a second time.
            same = "".join(rf""" OR (database = '{self.db(s)}' AND command ~* '({FUNCTIONS[s]}|daily_cleanup)"?\s*\(')"""
                           for s in SERVICES)
        rows = self.query(f"""
            SELECT coalesce(json_object_agg(coalesce(jobname, jobid::text), json_build_array(
              schedule, command, database, username, active)), '{{}}'::json)
              FROM cron.job WHERE jobname IN ({names}){same};
        """)
        for service, (suffix, schedule, command) in JOBS.items():
            name = self.db(service) + "_" + suffix
            if name in rows and rows[name] != [schedule, command, self.db(service), self.owner(service), True]:
                raise InstanceError(f"scheduled job {name} belongs to another configuration")
        return len(rows)

    def identity(self, cluster):
        # A nonsecret binding to the chosen infrastructure and public identity.
        binding = [cluster, self.name, self.database["host"], self.database["port"], self.origin,
                   *(self.config[s]["host"] for s in (*SERVICES, "web")), self.config["web"]["client_id"]]
        return hashlib.sha256(json.dumps(binding).encode()).hexdigest()

    def credentials(self, identity, metadata=None):
        key = os.environ.get("INSTANCE_BOOTSTRAP_KEY", "")
        if not re.fullmatch(r"[0-9a-f]{64}", key) or len(set(key)) < 8:
            raise InstanceError("set INSTANCE_BOOTSTRAP_KEY to the original 32 random bytes in lowercase hex")
        def derive(label):
            return hmac.new(bytes.fromhex(key), f"Permesi instance v1/{identity}/{label}".encode(),
                            hashlib.sha256).hexdigest()
        proof = derive("bootstrap key check")
        if metadata is not None and not hmac.compare_digest(proof, metadata.get("key_check", "")):
            raise InstanceError("INSTANCE_BOOTSTRAP_KEY does not match the namespace")
        return proof, {service: derive(service) for service in SERVICES}

    def namespace(self, identity):
        if self.bao("GET", "sys/mounts/database", scoped=False, missing=True) is None:
            raise InstanceError("OpenBao does not have the first pair's database mount")
        root_mounts = self.bao("GET", "sys/mounts", scoped=False)["data"]
        root_auth = self.bao("GET", "sys/auth", scoped=False)["data"]
        if any(item.split("/")[0] == self.name for item in (*root_mounts, *root_auth)):
            raise InstanceError("instance name is already used by a root mount")
        listed = self.bao("GET", "sys/namespaces?list=true", scoped=False, missing=True)
        others = {key.rstrip("/") for key in listed["data"]["keys"]} - {self.name} if listed else set()
        for other in (None, *sorted(others)):
            for svc in SERVICES:
                role = self.bao("GET", f"pki-int/roles/{svc}-runtime", scoped=False, namespace=other, missing=other is not None)
                hosts = set(role["data"].get("allowed_domains") or []) if role else set()
                if hosts & {self.config[s]["host"] for s in (*SERVICES, "web")}:
                    raise InstanceError("another pair already uses a requested host")
        namespace = self.bao("GET", f"sys/namespaces/{self.name}", scoped=False, missing=True)
        if namespace is None:
            return None
        data = namespace["data"]
        metadata = data.get("custom_metadata", {})
        if (data.get("path") != self.name + "/" or data.get("locked")
                or metadata.get("permesi_instance") != identity
                or not re.fullmatch(r"[0-9a-f]{64}", metadata.get("key_check", ""))):
            raise InstanceError("OpenBao namespace already exists with another identity")
        return metadata

    def claim(self, identity, proof):
        """Take the name in OpenBao. The request itself would also change a namespace that exists."""
        self.still_locked()
        if self.bao("GET", f"sys/namespaces/{self.name}", scoped=False, missing=True) is not None:
            raise InstanceError("the OpenBao namespace appeared while this run was starting")
        self.bao("POST", f"sys/namespaces/{self.name}", scoped=False, data={
            "custom_metadata": {"permesi_instance": identity, "key_check": proof},
        })
        if self.namespace(identity).get("key_check") != proof:
            raise InstanceError("OpenBao did not persist the instance identity")

    def mark(self, name):
        """Remember a verified step. The caller has just checked the step."""
        self.still_locked()
        path = f"sys/namespaces/{self.name}"
        metadata = self.bao("GET", path, scoped=False)["data"]["custom_metadata"] | {name: "done"}
        self.bao("POST", path, {"custom_metadata": metadata}, scoped=False)
        if self.bao("GET", path, scoped=False)["data"]["custom_metadata"] != metadata:
            raise InstanceError("OpenBao did not keep the progress of the instance")

    def transit(self):
        mounts = self.bao("GET", "sys/mounts")["data"]
        mount = mounts.get("transit/opentofu/")
        if mount is None:
            return False, False
        if mount["type"] != "transit":
            raise InstanceError("the OpenTofu mount has another purpose")
        key = self.bao("GET", STATE_KEY, missing=True)
        if key is not None:
            data = key["data"]
            if (data.get("type") != "aes256-gcm96" or data.get("exportable")
                    or data.get("allow_plaintext_backup") or data.get("deletion_allowed")):
                raise InstanceError("the OpenTofu encryption key has unexpected settings")
        return True, key is not None

    def tofu_env(self, passwords=None):
        env = self.env | {
            "BAO_ADDR": self.origin, "BAO_TOKEN": self.token, "BAO_NAMESPACE": self.name,
            "VAULT_ADDR": self.origin, "VAULT_TOKEN": self.token,
            "BAO_DISABLE_REDIRECTS": "true", "VAULT_DISABLE_REDIRECTS": "true",
            "TF_IN_AUTOMATION": "1", "TF_INPUT": "0", "TF_WORKSPACE": self.name,
            "TF_VAR_instance": self.name, "TF_VAR_database_host": self.database["host"],
            "TF_VAR_database_port": str(self.database["port"]),
            "TF_VAR_database_sslmode": self.encryption,
        }
        if self.bao_ca:
            env.update(BAO_CACERT=self.bao_ca, VAULT_CACERT=self.bao_ca,
                       SSL_CERT_FILE=self.bao_ca)
        for service in SERVICES:
            env[f"TF_VAR_{service}_dns_sans"] = json.dumps([self.config[service]["host"]])
            env[f"TF_VAR_{service}_database_password"] = (passwords or {}).get(service, "unused")
        for mount, variable in (("pki-root", "pki_root"), ("pki-int", "pki_int")):
            for endpoint, flag in (("ca", "issuing_certificates"), ("crl", "crl_distribution_points")):
                env[f"TF_VAR_{variable}_{flag}_url"] = f"{self.origin}/v1/{self.name}/{mount}/{endpoint}"
        return env

    def tofu(self, arguments, passwords=None, *, statuses=(0,)):
        return run("OpenTofu " + arguments[0], ["tofu", *arguments], self.tofu_env(passwords),
                   directory=self.work, statuses=statuses)

    def state(self, key):
        """Reject other or plaintext workspaces before using the module's encryption provider."""
        original = MODULE / "terraform.tfstate.d" / self.name
        if original.exists() or original.is_symlink():
            raise InstanceError("a workspace with that name already exists in the manual OpenTofu directory")
        if not private_dir(self.state_root) or not private_dir(self.workspace):
            return {}
        path = self.workspace / "terraform.tfstate"
        if not path.exists() and not path.is_symlink():
            if any(self.workspace.iterdir()):
                raise InstanceError("workspace has files but no current encrypted state")
            return {}
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or not key:
            raise InstanceError("workspace must be an owned encrypted state with its original OpenBao key")
        envelope = json.loads(path.read_text())
        if not isinstance(envelope.get("encrypted_data"), str):
            raise InstanceError("workspace is not encrypted")
        result = self.tofu(["state", "pull"], statuses=(0, 1))
        if result.returncode:
            # Test isolated local read versus an initialized module without allowing a migration.
            self.tofu(["init", "-backend=false", "-no-color", "-lockfile=readonly"])
            result = self.tofu(["state", "pull"])
        state = json.loads(result.stdout)
        return self.state_resources(state)

    def state_resources(self, state):
        resources = {(resource["type"], resource["name"]): resource for resource in state["resources"]}
        markers = resources.get(("terraform_data", "instance"), {}).get("instances", [])
        if len(markers) != 1:
            raise InstanceError("OpenTofu state has no unique instance identity")
        marker = markers[0]["attributes"].get("triggers_replace")
        if isinstance(marker, dict) and marker.get("type") == "string":
            marker = marker.get("value")
        if marker != self.name:
            raise InstanceError("OpenTofu state belongs to a different instance")
        for resource in resources.values():
            kind = resource["type"]
            if kind.startswith("vault_"):
                provider = resource["provider"]
                expected = 'provider["registry.opentofu.org/hashicorp/vault"]'
                if kind == "vault_quota_rate_limit":
                    expected += ".cluster"
                if provider != expected:
                    raise InstanceError("OpenTofu state refers to an unexpected provider scope")
            if kind == "vault_quota_rate_limit":
                for instance in resource["instances"]:
                    quota = instance["attributes"]
                    if not (quota["name"].startswith(self.name + "-genesis-")
                            and quota["path"].startswith(self.name + "/")):
                        raise InstanceError("OpenTofu state contains a quota outside the named instance")
        return resources

    def tofu_complete(self, resources):
        required = set()
        for path in MODULE.glob("*.tf"):
            required.update(re.findall(r'^resource "([^"]+)" "([^"]+)"', path.read_text(), re.M))
        if not (required - OPTIONAL_RESOURCES).issubset(resources):
            return False
        quotas = resources["vault_quota_rate_limit", "genesis"]["instances"]
        return {entry["index_key"] for entry in quotas} == QUOTAS

    def database_connection(self, service):
        result = self.bao("GET", f"database/config/{service}", missing=True)
        if result is None:
            return False
        data = result["data"]
        details = data["connection_details"]
        host, port = self.database["host"], self.database["port"]
        url = f"postgresql://{{{{username}}}}:{{{{password}}}}@{host}:{port}/{self.openbao_db(service)}?sslmode={self.encryption}"
        expected = f'ALTER ROLE "{self.owner(service)}" WITH PASSWORD \'{{{{password}}}}\';'
        rotation = data.get("root_credentials_rotate_statements", data.get("root_rotation_statements"))
        if (details.get("username") != self.owner(service) or details.get("connection_url") != url
                or rotation != [expected]):
            raise InstanceError(f"OpenBao {service} connection addresses another database or role")
        return True

    def database_role(self, service):
        role = self.bao("GET", f"database/roles/{service}", missing=True)
        if role is None:
            return False
        data = role["data"]
        runtime = self.db(service) + "_runtime"
        creation = data.get("creation_statements", [])
        login = r'CREATE ROLE "\{\{name\}\}" WITH LOGIN'
        if service == "genesis":
            login += r" CONNECTION LIMIT [1-9][0-9]*"
        login += r" PASSWORD '\{\{password\}\}' VALID UNTIL '\{\{expiration\}\}';"
        revoke = [
            "SELECT pg_terminate_backend(pg_stat_activity.pid) FROM pg_stat_activity WHERE pg_stat_activity.usename = '{{name}}';",
            f'REVOKE {runtime} FROM "{{{{name}}}}";',
            'DROP ROLE IF EXISTS "{{name}}";',
        ]
        if (data.get("db_name") != service or len(creation) != 2
                or not re.fullmatch(login, creation[0])
                or creation[1] != f'GRANT {runtime} TO "{{{{name}}}}";'
                or data.get("revocation_statements") != revoke):
            raise InstanceError(f"OpenBao {service} credential role has an unexpected target")
        return True

    def verify_bootstrap_login(self, service, password):
        """Whether the owner still has its first password. Only an answer to SCRAM counts.

        Each database can have a login rule of its own, so ask where OpenBao signs in as well."""
        accepted = set()
        for database in sorted({self.db(service), self.openbao_db(service)}):
            result = self.sql("SELECT 1;", database, owner=service, password=password, statuses=(0, 2))
            if result.returncode == 0 and result.stdout == "1\n":
                accepted.add(True)
            elif re.search(r'password authentication failed for user "' + self.owner(service) + '"', result.stderr):
                accepted.add(False)
            else:
                # TLS, a missing login rule, a rule without a password and server errors never imply rotation.
                raise InstanceError(f"PostgreSQL must ask {self.owner(service)} for its password with"
                                    f" scram-sha-256 in {database}, and refuse a wrong one in English"
                                    " (lc_messages = 'C')")
        if len(accepted) != 1:
            raise InstanceError(f"PostgreSQL gives different answers to {self.owner(service)} in its databases")
        return accepted.pop()

    def require_first_passwords(self, passwords):
        """Stop early when a login proves nothing or its password is not the one of this run."""
        for service in SERVICES:
            if not self.verify_bootstrap_login(service, passwords[service]):
                raise InstanceError(f"{self.owner(service)} does not accept its first password: restore the"
                                    " encrypted OpenTofu state, or see the recovery in docs/second-instance.md")
            self.require_clear_refusal(service)

    def require_clear_refusal(self, service):
        """A changed password is recognized by how PostgreSQL refuses the old one. Try that first with a
        password nobody has, because after the change there would be no way back."""
        if self.verify_bootstrap_login(service, secrets.token_hex(32)):
            raise InstanceError(f"PostgreSQL accepts any password of {self.owner(service)}")

    def require_psql(self):
        """An older psql ignores the demand for SCRAM without a word."""
        version = re.match(r"psql \(PostgreSQL\) (\d+)", run("psql", ["psql", "--version"], self.env).stdout)
        if not version or int(version[1]) < 19:
            raise InstanceError("the script needs psql of PostgreSQL 19 or later")

    def refuse_foreign_quotas(self, resources):
        """Quotas live in the root namespace, and writing one replaces another of the same name."""
        recorded = resources.get(("vault_quota_rate_limit", "genesis"), {}).get("instances", [])
        ours = {entry["attributes"]["name"] for entry in recorded}
        for key in QUOTAS:
            name = f"{self.name}-genesis-{key}"
            if name not in ours and self.bao("GET", "sys/quotas/rate-limit/" + name, scoped=False, missing=True):
                raise InstanceError(f"the rate limit quota {name} exists in OpenBao but not in this instance's state")

    def refuse_occupied(self, kind, after):
        """Look at the live target of one planned create. Each type must be known here."""
        if kind in WRITES_NOTHING:
            return
        template = "{path}" if kind in MOUNTS else WRITE_PATHS.get(kind, "")
        fields = {field: after.get(field) for _, field, _, _ in Formatter().parse(template) if field}
        # A value that OpenTofu does not know yet is absent or null here.
        if not fields or not all(isinstance(value, str) and value for value in fields.values()):
            raise InstanceError(f"cannot tell what OpenTofu would write for {kind}")
        for where in template.format_map(fields).split():
            if kind in MOUNTS:
                taken = where.strip("/") + "/" in self.bao("GET", MOUNTS[kind])["data"]
            else:
                found = self.bao("GET", where, scoped=kind != "vault_quota_rate_limit", missing=True)
                taken = found is not None
                if taken and kind == "vault_pki_secret_backend_config_urls":
                    taken = any(value for name, value in found["data"].items() if name != "enable_templating")
            if taken:
                raise InstanceError(f"{where.split('?')[0]} exists in OpenBao but not in this instance's state")

    def refuse_changed_connection(self, after):
        """Before a connection is written again: OpenBao must have exactly what the module writes."""
        live = self.bao("GET", f"{after['backend']}/config/{after['name']}")["data"]
        def given(settings):
            return {name: value for name, value in settings.items() if value}
        planned = {name: value for name, value in given(after["postgresql"][0]).items()
                   if name not in ("password_wo", "password_wo_version")}
        planned["max_connection_lifetime"] = f"{planned['max_connection_lifetime']}s"
        if given(live | {"connection_details": given(live["connection_details"])}) != {
            "plugin_name": "postgresql-database-plugin",
            "allowed_roles": after["allowed_roles"],
            "root_credentials_rotate_statements": after["root_rotation_statements"],
            "connection_details": planned,
        }:
            raise InstanceError(f"the {after['name']} connection in OpenBao differs from the module")

    def refuse_plan(self, changes, rewrite):
        """Accept a plan that only creates, inside this instance, and at places that are free now."""
        creates = []
        for item in changes.get("resource_changes", []):
            change = item["change"]
            if item["mode"] == "data" or change["actions"] == ["no-op"]:
                continue
            if change["actions"] != ["create"]:
                raise InstanceError("OpenTofu proposed replacing or updating an existing resource")
            after = change["after"]
            if item["type"] == "vault_quota_rate_limit" and not (
                    after["name"].startswith(self.name + "-genesis-") and after["path"].startswith(self.name + "/")):
                raise InstanceError("OpenTofu proposed a quota outside the named instance")
            creates.append((item["type"], after))
        # Others can also write to the root namespace, so look there last.
        for kind, after in sorted(creates, key=lambda create: create[0] == "vault_quota_rate_limit"):
            if kind == "vault_database_secret_backend_connection" and after["name"] in rewrite:
                self.refuse_changed_connection(after)
            else:
                self.refuse_occupied(kind, after)
        return {after["name"] for kind, after in creates if kind == "vault_database_secret_backend_connection"}

    def provision_tofu(self, passwords, connections):
        for directory in (self.state_root, self.workspace):
            if not private_dir(directory):
                directory.mkdir(mode=0o700)
        self.tofu(["init", "-no-color", "-lockfile=readonly"])
        resources = self.state(True)
        if not resources:
            # The state says whose it is before anything else can be in it.
            self.still_locked()
            self.tofu(["apply", "-no-color", "-auto-approve", "-target=terraform_data.instance"])
            resources = self.state(True)
        rewrite = set()
        for service in SERVICES:
            if connections[service] and ("vault_database_secret_backend_connection", service) not in resources:
                # OpenBao took the connection, but the run ended before the state had it. Writing
                # it again is safe only while the owner still has the first password.
                if not passwords or not self.verify_bootstrap_login(service, passwords[service]):
                    raise InstanceError(f"restore the encrypted state that holds the {service} database connection")
                rewrite.add(service)
        plan = self.scratch / "provision.tfplan"
        self.tofu(["plan", "-no-color", "-parallelism=1", "-out=" + str(plan)])
        new = self.refuse_plan(json.loads(self.tofu(["show", "-json", str(plan)]).stdout), rewrite)
        if new and not passwords:
            raise InstanceError("restore the OpenBao database connections and their encrypted state")
        self.still_locked()
        self.tofu(["apply", "-no-color", "-parallelism=1", str(plan)], {service: passwords[service] for service in new})

    def drift(self):
        """Compare the recorded resources with OpenBao. Returns addresses and actions, never values."""
        self.tofu(["init", "-no-color", "-lockfile=readonly"])
        plan = self.scratch / "drift.tfplan"
        self.tofu(["plan", "-no-color", "-lock=false", "-out=" + str(plan)])
        changes = json.loads(self.tofu(["show", "-json", str(plan)]).stdout)
        return [(item["address"], "/".join(item["change"]["actions"])) for item in changes.get("resource_changes", [])
                if item["change"]["actions"] not in (["no-op"], ["read"])]

    def initialize_admission(self, version):
        env = self.env | {"BAO_ADDR": self.origin, "BAO_TOKEN": self.token, "BAO_NAMESPACE": self.name}
        env["BAO_DISABLE_REDIRECTS"] = "true"
        if self.bao_ca:
            env["BAO_CACERT"] = self.bao_ca
        run("admission-authority initialize", [ROOT / "scripts/admission-authority", "initialize",
                                              str(version)], env)

    def initialize_outbox(self):
        key = base64.b64encode(secrets.token_bytes(32)).decode()
        self.bao("POST", "secret/permesi/data/email-outbox", {"options": {"cas": 0},
                 "data": {"active_kid": "initial", "keys": {"initial": key}}})
