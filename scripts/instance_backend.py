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
import signal
import ssl
import stat
import subprocess
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request

from instance_config import InstanceError, ROOT, SERVICES

MODULE = ROOT / "openbao/contrib/opentofu"
SQL = ROOT / "db/sql"
STATE_KEY = "transit/opentofu/keys/permesi-state"
AUTHORITY = "secret/permesi/metadata/admission-authority"
OUTBOX = "secret/permesi/metadata/email-outbox"
JOBS = {
    "genesis": ("tokens_rollover", "5 0 * * *", "SELECT genesis_tokens_rollover(7, 2);"),
    "permesi": ("cleanup_expired_tokens", "15 0 * * *", "SELECT cleanup_expired_tokens();"),
}
# The keys of quotas.tf when the script uses the AppRole Agents.
QUOTAS = {"signing", "credentials", "pki", "bootstrap", "cert", "approle", "approle-agent"}
# These resources are conditional and are absent when the script uses the AppRole Agents.
OPTIONAL_RESOURCES = {
    ("vault_kubernetes_auth_backend_role", "permesi_agent"),
    ("vault_kubernetes_auth_backend_role", "genesis_agent"),
    ("vault_kubernetes_auth_backend_role", "permesi_upgrade"),
    ("vault_policy", "permesi_upgrade"),
    ("vault_database_secret_backend_role", "permesi_upgrade"),
}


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
        self.passfile = self.scratch / "pgpass"
        self.pass_fds = ()
        if hasattr(os, "memfd_create") and Path("/proc/self/fd").is_dir():
            fd = os.memfd_create("permesi-instance-pgpass")
            os.fchmod(fd, 0o600)
            self.pass_fds = (fd,)
            self.passfile = Path(f"/proc/self/fd/{fd}")

    def close(self):
        """Close the in-memory credentials on Linux. The caller removes the fallback directory."""
        for fd in self.pass_fds:
            os.close(fd)
        self.pass_fds = ()

    def db(self, service):
        return f"{self.name}_{service}"

    def owner(self, service):
        return "openbao_" + self.db(service)

    def bao(self, method, path, data=None, *, scoped=True, missing=False):
        headers = {"X-Vault-Token": self.token, "Content-Type": "application/json"}
        if scoped:
            headers["X-Vault-Namespace"] = self.name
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

    def prepare_passfile(self, passwords=None):
        """Make libpq credentials available only to psql, including its reconnects."""
        def escape(value):
            return value.replace("\\", "\\\\").replace(":", "\\:")
        host, port = self.database["host"], self.database["port"]
        entries = [(self.database["admin"], self.admin_password)]
        if passwords:
            entries.extend((self.owner(svc), pw) for svc, pw in passwords.items())
        if self.pass_fds:
            fd = os.dup(self.pass_fds[0])
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
        else:
            fd = os.open(self.passfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            for user, password in entries:
                if password:
                    print(f"{host}:{port}:*:{user}:{escape(password)}", file=handle)

    def pg_command(self, database, user=None):
        return ["psql", "-X", "--no-password", "-qAt", "-v", "ON_ERROR_STOP=1",
                "-U", user or self.database["admin"], "-d", database]

    def sql(self, sql, database="postgres", *, read=True, user=None, statuses=(0,)):
        env = self.pg_env | {"PGPASSFILE": os.fspath(self.passfile)}
        if read:
            env["PGOPTIONS"] += " -c default_transaction_read_only=on"
        return run("PostgreSQL query", self.pg_command(database, user), env, stdin=sql, statuses=statuses,
                   pass_fds=self.pass_fds)

    def query(self, sql, database="postgres"):
        return json.loads(self.sql(sql, database).stdout)

    def read_tables(self, database, tables, sql):
        """Read application tables as the administrator without running anything of their owner.

        A view, a foreign or inherited table, or a column of a user-defined type could run code
        with the administrator's rights. The lock keeps each table what it was when checked."""
        checks = []
        for table, columns in tables.items():
            types = " AND ".join(
                [f"(SELECT count(*) = {len(columns)} FROM pg_attribute WHERE attrelid=c.oid AND NOT attisdropped"
                 f" AND (attname::text, atttypid) IN ({', '.join(f'({chr(39)}{name}{chr(39)}, {chr(39)}{kind}{chr(39)}::regtype::oid)' for name, kind in columns.items())}))"]
                if columns else ["true"])
            checks.append(f"""EXISTS (SELECT FROM pg_class c WHERE c.oid='public.{table}'::regclass
                AND c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relhassubclass AND NOT c.relispartition
                AND {types})""")
        locks = ", ".join(f"public.{table}" for table in tables)
        return json.loads(self.sql(f"""
            BEGIN;
            LOCK TABLE ONLY {locks} IN ACCESS SHARE MODE;
            DO $check$ BEGIN
                IF NOT ({' AND '.join(checks)}) THEN RAISE EXCEPTION 'unexpected table'; END IF;
            END $check$;
            {sql}
            COMMIT;
        """, database).stdout)

    @contextmanager
    def lock(self):
        """Serialize apply across checkouts on this cluster, including the final reprobe."""
        env = self.pg_env | {"PGPASSFILE": os.fspath(self.passfile)}
        child = subprocess.Popen(self.pg_command("postgres"), env=env, text=True,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, pass_fds=self.pass_fds)
        try:
            child.stdin.write(f"SELECT pg_try_advisory_lock(hashtextextended('scripts/instance:{self.name}', 0));\n")
            child.stdin.flush()
            if child.stdout.readline() != "t\n":
                raise InstanceError("cannot take the provisioning lock for this instance")
            yield
        finally:
            child.stdin.close()
            child.wait(timeout=10)
            child.stdout.close()

    def canonical_sql(self, filename, passwords=None):
        env = self.pg_env | {"PGPASSFILE": os.fspath(self.passfile)}
        if passwords:
            self.prepare_passfile(passwords)
            env.update(PERMESI_DB_OWNER_PASSWORD=passwords["permesi"],
                       GENESIS_DB_OWNER_PASSWORD=passwords["genesis"])
        args = self.pg_command("postgres") + ["-v", f"instance={self.name}"]
        for svc in SERVICES:
            args.extend(["-v", f"{svc}_connection_limit={self.config[svc]['database_connections']}"])
        run(filename, args + ["-f", SQL / filename], env, pass_fds=self.pass_fds)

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
                  '{self.db("permesi")}_schema_owner')), '{{}}'::json));
        """)

    def schema(self, service):
        db = self.db(service)
        info = self.query("""
            SELECT json_build_object('schema', to_regclass('public.schema_revisions') IS NOT NULL,
              'other', EXISTS (SELECT FROM pg_class
                  WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p','v','m','S')));
        """, db)
        if not info["schema"]:
            if info["other"]:
                raise InstanceError(f"{db} contains an unexpected schema")
            return False
        ready = self.read_tables(db, {"schema_revisions": {"revision": "integer"}}, f"""
            SELECT json_build_object(
                'version', (SELECT max(revision) FROM public.schema_revisions),
                'acl', pg_has_role('{self.owner(service)}', '{db}_runtime', 'MEMBER')
                    AND has_database_privilege('{db}_runtime', '{db}', 'CONNECT'),
                'tables', to_regclass('public.{"users" if service == "permesi" else "clients"}') IS NOT NULL
                    AND to_regclass('public.{"user_sessions" if service == "permesi" else "tokens"}') IS NOT NULL);
        """)
        if (type(ready["version"]) is not int or ready["version"] < 1
                or not (ready["acl"] and ready["tables"])):
            raise InstanceError(f"{db} has an incomplete or unexpected schema")
        return True

    def client_present(self, database):
        client = self.config["web"]["client_id"]
        columns = {"uuid": "uuid", "name": "text", "is_reserved": "boolean"}
        match = self.read_tables(database, {"clients": columns}, f"""
          SELECT coalesce((SELECT json_build_object('name', name, 'reserved', is_reserved)
                 FROM public.clients WHERE uuid='{client}'::uuid), 'null'::json);
        """)
        if database == "genesis" and match is not None:
            raise InstanceError("the web client UUID is already used by the first pair")
        if match is not None and match != {"name": "Permesi web", "reserved": False}:
            raise InstanceError("the web client UUID is already assigned to another registration")
        return match is not None

    def add_client(self, passwords):
        self.prepare_passfile(passwords)
        client = self.config["web"]["client_id"]
        self.sql(f"INSERT INTO public.clients (uuid, name, is_reserved) VALUES ('{client}', 'Permesi web', false);",
                 self.db("genesis"), read=False, user=self.owner("genesis"))

    def has_mail_history(self):
        """Require restoration of an old outbox key ring if the pair has already been used."""
        return self.read_tables(self.db("permesi"), {"users": {}, "email_outbox": {}}, """
            SELECT to_json(EXISTS (SELECT FROM public.users)
                OR EXISTS (SELECT FROM public.email_outbox));
        """)

    def jobs(self):
        names = ", ".join(f"'{self.db(s)}_{JOBS[s][0]}'" for s in SERVICES)
        rows = self.query(f"""
            SELECT coalesce(json_object_agg(jobname, json_build_array(
              schedule, command, database, username, active)), '{{}}'::json)
              FROM cron.job WHERE jobname IN ({names});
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
        self.bootstrap = {service: derive(service) for service in SERVICES}
        return proof, dict(self.bootstrap)

    def namespace(self, identity):
        if self.bao("GET", "sys/mounts/database", scoped=False, missing=True) is None:
            raise InstanceError("OpenBao does not have the first pair's database mount")
        root_mounts = self.bao("GET", "sys/mounts", scoped=False)["data"]
        root_auth = self.bao("GET", "sys/auth", scoped=False)["data"]
        if any(item.split("/")[0] == self.name for item in (*root_mounts, *root_auth)):
            raise InstanceError("instance name is already used by a root mount")
        for svc in SERVICES:
            role = self.bao("GET", f"pki-int/roles/{svc}-runtime", scoped=False)["data"]
            if set(role.get("allowed_domains", [])) & {self.config[s]["host"] for s in (*SERVICES, "web")}:
                raise InstanceError("the first pair already uses a requested host")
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
        self.bao("POST", f"sys/namespaces/{self.name}", scoped=False, data={
            "custom_metadata": {"permesi_instance": identity, "key_check": proof},
        })
        if self.namespace(identity).get("key_check") != proof:
            raise InstanceError("OpenBao did not persist the instance identity")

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
        db = self.db(service) if service == "permesi" else "postgres"
        host, port = self.database["host"], self.database["port"]
        url = f"postgresql://{{{{username}}}}:{{{{password}}}}@{host}:{port}/{db}?sslmode={self.encryption}"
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

    def verify_bootstrap_login(self, service):
        result = self.sql("SELECT 1;", self.db(service), user=self.owner(service), statuses=(0, 2))
        if result.returncode == 0 and result.stdout == "1\n":
            return True
        # TLS, a missing login rule, a down database and server errors never imply rotation.
        if re.search(r'password authentication failed for user "' + self.owner(service) + '"', result.stderr):
            return False
        raise InstanceError(f"could not check the {service} bootstrap login")

    def refuse_foreign_quotas(self, resources):
        """Quotas live in the root namespace, and writing one replaces another of the same name."""
        recorded = resources.get(("vault_quota_rate_limit", "genesis"), {}).get("instances", [])
        ours = {entry["attributes"]["name"] for entry in recorded}
        for key in QUOTAS:
            name = f"{self.name}-genesis-{key}"
            if name not in ours and self.bao("GET", "sys/quotas/rate-limit/" + name, scoped=False, missing=True):
                raise InstanceError(f"the rate limit quota {name} exists in OpenBao but not in this instance's state")

    def provision_tofu(self, passwords, connections):
        if not private_dir(self.state_root):
            self.state_root.mkdir(mode=0o700)
        if not private_dir(self.workspace):
            self.workspace.mkdir(mode=0o700)
        self.tofu(["init", "-no-color", "-lockfile=readonly"])
        resources = self.state(True)
        if not resources:
            # The state says whose it is before anything else can be in it.
            self.tofu(["apply", "-no-color", "-auto-approve", "-target=terraform_data.instance"], passwords)
            resources = self.state(True)
        recorded = resources.get(("vault_database_secret_backend_connection", "permesi")), \
            resources.get(("vault_database_secret_backend_connection", "genesis"))
        connections = dict(connections)
        for service, record in zip(("permesi", "genesis"), recorded):
            if connections[service] and record is None:
                # OpenBao took the connection, but the run ended before the state had it. Writing
                # it again is safe only while the owner still has the first password.
                if not self.verify_bootstrap_login(service):
                    raise InstanceError(f"restore the encrypted state that holds the {service} database connection")
                connections[service] = False
                passwords[service] = self.bootstrap[service]
        plan = self.scratch / "provision.tfplan"
        self.tofu(["plan", "-no-color", "-parallelism=1", "-out=" + str(plan)], passwords)
        changes = json.loads(self.tofu(["show", "-json", str(plan)]).stdout)
        for item in changes.get("resource_changes", []):
            change = item["change"]
            if item["mode"] == "data" or change["actions"] == ["no-op"]:
                continue
            if change["actions"] != ["create"]:
                raise InstanceError("OpenTofu proposed replacing or updating an existing resource")
            if item["type"] == "vault_database_secret_backend_connection" and connections[item["name"]]:
                raise InstanceError("OpenTofu would overwrite an existing database connection")
            if item["type"] == "vault_quota_rate_limit":
                after = change["after"]
                if not (after["name"].startswith(self.name + "-genesis-")
                        and after["path"].startswith(self.name + "/")):
                    raise InstanceError("OpenTofu proposed a quota outside the named instance")
        self.refuse_foreign_quotas(resources)
        self.tofu(["apply", "-no-color", "-parallelism=1", str(plan)], passwords)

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
