#!/usr/bin/env python3
"""Exercise the instance CLI and interrupt each provisioning stage in isolation."""

from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from instance_backend import CLIENT_MARK, OPTIONAL_RESOURCES, OUTBOX_MARK, Backend, rotated_mark, run
from instance_config import InstanceError, ROOT

CLI = ROOT / "scripts/instance"
EXAMPLE = ROOT / "docs/second-instance.example.toml"
loader = SourceFileLoader("instance_cli", str(CLI))
spec = spec_from_loader(loader.name, loader)
instance = module_from_spec(spec)
sys.modules[spec.name] = instance
loader.exec_module(instance)

SECRET = "must-not-appear-anywhere-457286134"
STAGES = ("claim", "bootstrap", "client", "cron", "transit", "key", "tofu", "admission",
          "rotate-permesi", "rotate-genesis", "outbox")
ROTATED = {rotated_mark(service) for service in ("permesi", "genesis")}


class Offline(unittest.TestCase):
    def command(self, *args, source=None):
        with tempfile.TemporaryDirectory() as path:
            file = Path(path) / "named.toml"
            file.write_text(EXAMPLE.read_text() if source is None else source)
            return subprocess.run([CLI, *args, file], capture_output=True, text=True,
                                  env={"PATH": os.environ["PATH"]}, check=False)

    def test_check_and_values_from_checkout(self):
        result = self.command("check")
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.command("values")
        self.assertEqual(output.returncode, 0, output.stderr)
        values = json.loads(output.stdout)
        self.assertEqual(set(values), {"permesi", "genesis", "web"})
        self.assertEqual(values["permesi"]["openbao"]["namespace"], "shop")
        self.assertEqual(values["permesi"]["admission"], values["genesis"]["admission"])
        self.assertEqual(values["permesi"]["auth"]["opaqueServerId"], values["web"]["runtimeConfig"]["opaqueServerId"])
        self.assertIn("/shop_permesi?", values["permesi"]["database"]["dsn"]["value"])

    def test_default_command_is_plan(self):
        result = self.command()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("INSTANCE_BAO_TOKEN", result.stderr)

    def test_shows_the_servers_before_it_signs_in(self):
        # No server answers here, and the output still says where the credentials would go.
        text = (EXAMPLE.read_text().replace("https://openbao.example.net", "https://localhost:1")
                .replace("postgres.example.net", "localhost"))
        with tempfile.TemporaryDirectory() as path:
            file = Path(path) / "named.toml"
            file.write_text(text)
            result = subprocess.run([CLI, "plan", file], capture_output=True, text=True, check=False, env={
                "PATH": os.environ["PATH"], "INSTANCE_BAO_TOKEN": SECRET, "INSTANCE_STATE_DIR": path + "/state"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("PostgreSQL localhost:5432, OpenBao https://localhost:1", result.stdout)
        self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_rejects_unknown_keys_bad_types_reserved_names_and_secrets(self):
        text = EXAMPLE.read_text()
        for modified in (
            f'password = "{SECRET}"\n' + text,
            f'# token = "{SECRET}"\n' + text,
            text + f'\n[unexpected]\n{SECRET} = "content"\n',
            text.replace('"shop"', '"genesis"', 1),
            text.replace('"shop"', '"--shop"', 1),
            text.replace("port = 5432", "port = true"),
            text.replace('admin = "postgres"', 'admin = "postgres"\ncleanup = "none"'),
            text.replace("replicas = 2", "replicas = 999", 1),
            text.replace("postgres.example.net", "postgres.example.net:5432"),
            text.replace("https://openbao.example.net", f"https://user:{SECRET}@openbao.example.net"),
            text.replace("accounts@shop.example.net", f"sk_live_{SECRET}@shop.example.net"),
            text.replace("fc130395-2580-4f5b-b8a1-be6f979ca55a", "00000000-0000-0000-0000-000000000000"),
            text.replace("genesis.shop.example.net", "auth.shop.example.net"),
            text.replace('"public"', '"restricted"'),
            f"name = \"{SECRET}",
        ):
            with self.subTest(data=modified[:25]):
                result = self.command("check", source=modified)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_diagnostics_never_include_subprocess_payloads(self):
        with self.assertRaises(InstanceError) as error:
            run("dependency", [sys.executable, "-c",
                "import os,sys; print(os.environ['EXAMPLE_SECRET']); sys.exit(2)"],
                {"EXAMPLE_SECRET": SECRET})
        self.assertNotIn(SECRET, str(error.exception))
        self.assertIn("exit 2", str(error.exception))


class Stopped(Exception):
    pass


@dataclass
class Fake:
    """Catalog-backed fake. A new caller sees only the state its predecessors committed."""

    workspace: Path
    stop: str = ""
    completed: list = field(default_factory=list)
    foreign: str = ""
    marks: dict = field(default_factory=dict)
    proved: bool = False
    clear: set = field(default_factory=set)
    name: str = "shop"
    pg_cron: bool = True
    external: bool = False

    def __post_init__(self):
        self.config = instance.load(EXAMPLE)
        self.state_root = self.workspace.parent
        self.database = self.config["database"]
        if self.external:
            self.database["cleanup"] = "external"
        self.origin = self.config["openbao"]["origin"]

    def persist(self, step):
        if step in self.completed:
            raise AssertionError(f"duplicate mutation at {step}")
        self.completed.append(step)
        if self.stop == step:
            raise Stopped

    def catalog(self):
        dbs = ({f"shop_{s}": {"owner": f"openbao_shop_{s}", "cap": self.config[s]["database_connections"]}
                for s in ("permesi", "genesis")} if "bootstrap" in self.completed else {})
        if self.foreign in ("db", "foreign owner"):
            dbs["shop_permesi"] = {"owner": "another_role", "cap": 11}
        roles = {"openbao_shop_permesi": True} if self.foreign == "role" else {}
        return {"cluster": "1", "first": self.foreign != "first", "shared_connect": self.foreign == "acl",
                "cron": self.pg_cron, "dbs": dbs, "roles": roles}

    def identity(self, cluster):
        return cluster

    def namespace(self, _identity):
        if self.foreign == "namespace":
            raise InstanceError("already exists with another identity")
        return {"key_check": "expected"} | self.marks if "claim" in self.completed else None

    def mark(self, name):
        self.marks[name] = "done"

    def jobs(self):
        return 2 if "cron" in self.completed else 0

    def db(self, name):
        return f"shop_{name}"

    def owner(self, name):
        return f"openbao_shop_{name}"

    def schema(self, _service):
        return "bootstrap" in self.completed

    def transit(self):
        return "transit" in self.completed, "key" in self.completed

    def state(self, _key):
        if self.foreign == "workspace":
            raise InstanceError("another workspace")
        return {("vault_kv_secret_v2", "config"): True} if "tofu" in self.completed else {}

    def refuse_foreign_quotas(self, _resources):
        if self.foreign == "quota":
            raise InstanceError("the quota belongs to something else")

    def tofu_complete(self, resources):
        return bool(resources)

    def database_connection(self, _service):
        return "tofu" in self.completed

    database_role = database_connection

    def bao(self, method, path, body=None, **_options):
        if path == "transit/genesis/keys/genesis-signing":
            return {"data": {"type": "ed25519", "keys": {"1": {}}}}
        if path == "secret/permesi/metadata/config":
            return None
        if path in (instance.AUTHORITY, instance.OUTBOX):
            stage = "admission" if path == instance.AUTHORITY else "outbox"
            return {"data": {"current_version": 1, "versions": {"1": {"destroyed": False}}}} if stage in self.completed else None
        if path.startswith("database/rotate-root/"):
            if path.split("/")[-1] not in self.clear:
                raise AssertionError("a refused password must be readable before the change")
            self.persist("rotate-" + path.split("/")[-1])
        elif path == "transit/opentofu/keys/permesi-state":
            self.persist("key")
        elif path == "sys/mounts/transit/opentofu":
            self.persist("transit")
        elif path.startswith("database/creds/"):
            return {"lease_id": "only-used-in-memory"}
        elif not (path.startswith("database/reset/") or path == "sys/leases/revoke"):
            raise AssertionError((method, path, body))

    def credentials(self, identity, metadata=None):
        return "expected", {"permesi": "one", "genesis": "two"}

    def claim(self, _identity, _proof):
        self.persist("claim")

    def still_locked(self):
        pass

    def require_first_passwords(self, _passwords):
        if self.marks.keys() & ROTATED:
            raise AssertionError("an owner has a new password already")
        self.proved = True

    def canonical_sql(self, script, passwords=None):
        if script == "00_init.sql":
            self.persist("bootstrap")
        elif not self.proved:
            raise AssertionError("the first passwords must be proven right after the bootstrap")
        elif script == "cron_jobs.sql":
            self.persist("cron")
        elif script != "check.sql" or not passwords or self.marks.keys() & ROTATED:
            raise AssertionError("the owners check their tables with their first passwords")

    def add_client(self, password):
        self.mark(CLIENT_MARK)
        self.persist("client")

    def provision_tofu(self, _passwords, _connections):
        self.persist("tofu")

    def initialize_admission(self, version):
        if version != 1:
            raise AssertionError(version)
        self.persist("admission")

    def require_clear_refusal(self, service):
        self.clear.add(service)

    def verify_bootstrap_login(self, service, _password):
        return "rotate-" + service not in self.completed

    def initialize_outbox(self):
        if not all("rotate-" + svc in self.completed for svc in ("permesi", "genesis")):
            raise AssertionError("outbox completion before rotation")
        self.persist("outbox")


class Online(unittest.TestCase):
    def test_plan_reads_only_apply_is_ordered_and_second_apply_empty(self):
        with tempfile.TemporaryDirectory() as work:
            fake = Fake(Path(work) / "shop")
            plan = instance.inspect(fake)
            self.assertEqual(fake.completed, [])
            self.assertFalse(any(done for _, done in plan.steps()))
            instance.apply(fake, plan)
            self.assertEqual(fake.completed, list(STAGES))
            plan = instance.inspect(fake)
            self.assertTrue(all(done for _, done in plan.steps()))
            instance.apply(fake, plan)
            self.assertEqual(fake.completed, list(STAGES))

    def test_finishes_after_every_committed_step(self):
        with tempfile.TemporaryDirectory() as work:
            for index, step in enumerate(STAGES, 1):
                with self.subTest(step=step):
                    fake = Fake(Path(work) / "shop", stop=step)
                    with self.assertRaises(Stopped):
                        instance.apply(fake, instance.inspect(fake))
                    self.assertEqual(fake.completed, list(STAGES[:index]))
                    restarted = Fake(fake.workspace, completed=fake.completed.copy(), marks=fake.marks.copy())
                    instance.apply(restarted, instance.inspect(restarted))
                    self.assertEqual(restarted.completed, list(STAGES))

    def test_external_cleanup_needs_no_pg_cron_and_registers_no_job(self):
        stages = [stage for stage in STAGES if stage != "cron"]
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaisesRegex(InstanceError, "install pg_cron"):
                instance.inspect(Fake(Path(work) / "shop", pg_cron=False))
            for pg_cron in (False, True):
                fake = Fake(Path(work) / "shop", pg_cron=pg_cron, external=True)
                plan = instance.inspect(fake)
                self.assertNotIn("Schedule database jobs", dict(plan.steps()))
                instance.apply(fake, plan)
                self.assertEqual(fake.completed, stages)
                self.assertTrue(all(done for _, done in instance.inspect(fake).steps()))
            output = io.StringIO()
            with redirect_stdout(output):
                instance.manual(fake.config)
            self.assertNotIn("cron.host", output.getvalue())
            self.assertIn("shop_permesi: SELECT public.daily_cleanup();", output.getvalue())
            self.assertIn("shop_genesis: SELECT public.daily_cleanup();", output.getvalue())
            del fake.marks[CLIENT_MARK]
            with self.assertRaisesRegex(InstanceError, "lost its record of the web client"):
                instance.inspect(fake)
            fake.mark(CLIENT_MARK)
            # Both would clean up.
            fake.completed.append("cron")
            with self.assertRaisesRegex(InstanceError, "cron.unschedule"):
                instance.inspect(fake)

    def test_rotation_is_not_inferred_from_the_outbox(self):
        with tempfile.TemporaryDirectory() as work:
            fake = Fake(Path(work) / "shop", stop="admission")
            with self.assertRaises(Stopped):
                instance.apply(fake, instance.inspect(fake))
            # Somebody restored the outbox record, but the owners still have their first passwords.
            fake.completed.append("outbox")
            fake.stop = ""
            steps = dict(instance.inspect(fake).steps())
            self.assertFalse(steps["Rotate the database owner passwords"])
            instance.apply(fake, instance.inspect(fake))
            self.assertIn("rotate-genesis", fake.completed)
            self.assertEqual(fake.marks.keys(), {CLIENT_MARK, OUTBOX_MARK} | ROTATED)

    def test_only_the_exact_mark_counts_and_a_lost_one_is_named(self):
        with tempfile.TemporaryDirectory() as work:
            fake = Fake(Path(work) / "shop")
            instance.apply(fake, instance.inspect(fake))
            fake.marks[rotated_mark("genesis")] = "pending"
            self.assertFalse(dict(instance.inspect(fake).steps())["Rotate the database owner passwords"])
            fake.marks[CLIENT_MARK] = ""
            with self.assertRaisesRegex(InstanceError, "lost its record of the web client"):
                instance.inspect(fake)

    def test_a_lost_outbox_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as work:
            fake = Fake(Path(work) / "shop")
            instance.apply(fake, instance.inspect(fake))
            fake.completed.remove("outbox")
            with self.assertRaisesRegex(InstanceError, "restore the email outbox"):
                instance.inspect(fake)

    def test_refuses_unclaimed_names_and_foreign_owners(self):
        with tempfile.TemporaryDirectory() as work:
            for reason in ("db", "role", "first", "acl", "namespace", "workspace", "foreign owner", "quota"):
                with self.subTest(reason=reason):
                    fake = Fake(Path(work) / "shop", foreign=reason)
                    if reason == "foreign owner":
                        fake.completed.append("claim")
                    before = fake.completed.copy()
                    with self.assertRaises(InstanceError):
                        instance.inspect(fake)
                    self.assertEqual(fake.completed, before)

    def backend(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        variables = patch.dict(os.environ, {
            "INSTANCE_BAO_TOKEN": SECRET, "INSTANCE_STATE_DIR": work.name + "/state",
            "TF_LOG": "TRACE", "TF_CLI_ARGS": "-var=instance=permesi", "VAULT_NAMESPACE": "foreign",
            "INSTANCE_PG_PASSWORD": SECRET,
        })
        variables.start()
        self.addCleanup(variables.stop)
        scratch = Path(work.name) / "scratch"
        scratch.mkdir()
        return Backend(instance.load(EXAMPLE), scratch)

    def test_tofu_environment_does_not_inherit_overrides_and_state_requires_encryption(self):
        backend = self.backend()
        clean = backend.tofu_env({"permesi": "private-owner-password"})
        self.assertEqual(clean["TF_WORKSPACE"], "shop")
        self.assertEqual(clean["BAO_NAMESPACE"], "shop")
        self.assertEqual(clean["TF_VAR_permesi_database_password"], "private-owner-password")
        self.assertTrue({"TF_LOG", "TF_CLI_ARGS", "VAULT_NAMESPACE", "INSTANCE_PG_PASSWORD"}.isdisjoint(clean))
        backend.state_root.mkdir(mode=0o700)
        backend.workspace.mkdir(mode=0o700)
        (backend.workspace / "terraform.tfstate").write_text('{"version":4}')
        with self.assertRaisesRegex(InstanceError, "not encrypted"):
            backend.state(True)

    def test_every_child_gets_only_the_logins_it_uses(self):
        backend = self.backend()
        passwords = {"permesi": "first-permesi", "genesis": "first-genesis"}
        calls = []

        def record(_stage, command, env, **_options):
            calls.append((command, env, Path(env["PGPASSFILE"]).read_text()))
            self.assertEqual(Path(env["PGPASSFILE"]).stat().st_mode & 0o777, 0o600)
            return subprocess.CompletedProcess(command, 0, "1\n", "")

        for memory in (True, False):
            with self.subTest(memory=memory), patch("instance_backend.run", record), \
                    patch.object(Path, "is_dir", lambda _path, memory=memory: memory):
                calls.clear()
                backend.sql("SELECT 1;")
                self.assertTrue(backend.verify_bootstrap_login("genesis", passwords["genesis"]))
                backend.canonical_sql("cron_jobs.sql")
                backend.canonical_sql("check.sql", passwords)
                backend.canonical_sql("00_init.sql", passwords)
                admin, owner, other, cron, check, bootstrap = calls
                databases = {owner[0][-1], other[0][-1]}
                for _command, env, passfile in (admin, cron):
                    self.assertEqual(passfile, f"postgres.example.net:5432:*:postgres:{SECRET}\n")
                    self.assertNotIn("first-", repr(env))
                self.assertEqual(databases, {"postgres", "shop_genesis"})
                self.assertEqual(owner[2], "postgres.example.net:5432:*:openbao_shop_genesis:first-genesis\n")
                self.assertEqual(owner[1]["PGREQUIREAUTH"], "scram-sha-256")
                self.assertNotIn("first-", repr(check[1]))
                self.assertIn("owner_login=1", check[0])
                self.assertEqual(bootstrap[1]["PERMESI_DB_OWNER_PASSWORD"], "first-permesi")
        self.assertEqual(list(backend.scratch.glob("pgpass*")), [])
        with patch("instance_backend.run", record):
            calls.clear()
            backend.canonical_sql("check.sql")
            backend.database["cleanup"] = "external"
            backend.canonical_sql("check.sql")
            self.assertEqual(["external_cleanup=1" in call[0] for call in calls], [False, True])

    def test_password_answers_must_be_readable_before_anything_depends_on_them(self):
        backend = self.backend()
        first = {"permesi": "first-permesi", "genesis": "first-genesis"}
        for refusal, readable in (("password authentication failed for user", True),
                                  ("Passwort-Authentifizierung fehlgeschlagen für Benutzer", False)):
            def server(_stage, command, env, refusal=refusal, **_options):
                user = command[command.index("-U") + 1]
                if "first-" in Path(env["PGPASSFILE"]).read_text():
                    return subprocess.CompletedProcess(command, 0, "1\n", "")
                return subprocess.CompletedProcess(command, 2, "", f'{refusal} "{user}"')
            with self.subTest(refusal=refusal), patch("instance_backend.run", server):
                if readable:
                    backend.require_first_passwords(first)
                else:
                    with self.assertRaisesRegex(InstanceError, "lc_messages"):
                        backend.require_first_passwords(first)

    def test_an_old_psql_is_refused(self):
        backend = self.backend()
        for version, accepted in (("19.0", True), ("20beta1", True), ("15.9", False), ("18.1", False)):
            answer = subprocess.CompletedProcess([], 0, f"psql (PostgreSQL) {version}\n", "")
            with self.subTest(version=version), patch("instance_backend.run", return_value=answer):
                if accepted:
                    backend.require_psql()
                else:
                    with self.assertRaisesRegex(InstanceError, "psql"):
                        backend.require_psql()

    def test_state_of_another_instance_is_refused(self):
        marker = {"type": "terraform_data", "name": "instance",
                  "instances": [{"attributes": {"triggers_replace": "other"}}]}
        with self.assertRaisesRegex(InstanceError, "different instance"):
            self.backend().state_resources({"resources": [marker]})

    def test_knows_the_target_of_every_resource_of_the_module(self):
        backend = self.backend()
        after = {"path": "p", "name": "n", "role_name": "r", "backend": "b", "mount": "m"}
        kinds = set()
        for path in backend.work.glob("*.tf"):
            kinds |= set(re.findall(r'^resource "([^"]+)" "([^"]+)"', path.read_text(), re.M))
        kinds = {kind for kind, _ in kinds - OPTIONAL_RESOURCES}
        # Endpoint and whether it is in the namespace of the pair, written down apart from the script.
        targets = {
            "vault_mount": [("sys/mounts", True)],
            "vault_auth_backend": [("sys/auth", True)],
            "vault_policy": [("sys/policies/acl/n", True)],
            "vault_approle_auth_backend_role": [("auth/b/role/r", True)],
            "vault_cert_auth_backend_role": [("auth/b/certs/n", True)],
            "vault_database_secret_backend_connection": [("b/config/n", True)],
            "vault_database_secret_backend_role": [("b/roles/n", True)],
            "vault_pki_secret_backend_role": [("b/roles/n", True)],
            "vault_pki_secret_backend_root_cert": [("b/issuers?list=true", True), ("b/keys?list=true", True)],
            "vault_pki_secret_backend_intermediate_cert_request": [("b/issuers?list=true", True), ("b/keys?list=true", True)],
            "vault_pki_secret_backend_intermediate_set_signed": [("b/issuers?list=true", True)],
            "vault_pki_secret_backend_config_urls": [("b/config/urls", True)],
            "vault_transit_secret_backend_key": [("b/keys/n", True)],
            "vault_kv_secret_v2": [("m/metadata/n", True)],
            "vault_quota_rate_limit": [("sys/quotas/rate-limit/n", False)],
            "random_id": [], "terraform_data": [], "vault_pki_secret_backend_root_sign_intermediate": [],
        }
        self.assertEqual(kinds, targets.keys())
        for kind, expected in targets.items():
            asked, occupied = [], None

            def bao(_method, path, *, scoped=True, **_options):
                asked.append((path, scoped))
                if path in ("sys/mounts", "sys/auth"):
                    return {"data": {"p/": {}} if path == occupied else {}}
                return {"data": {"keys": ["one"]}} if path == occupied else None

            with self.subTest(kind=kind), patch.object(backend, "bao", bao):
                backend.refuse_occupied(kind, after)
                self.assertEqual(asked, expected)
                for occupied, _ in expected:
                    with self.assertRaisesRegex(InstanceError, "exists in OpenBao"):
                        backend.refuse_occupied(kind, after)
                for gone in ({}, dict.fromkeys(after), dict.fromkeys(after, "")):
                    if expected:
                        with self.assertRaisesRegex(InstanceError, "cannot tell"):
                            backend.refuse_occupied(kind, gone)
        with self.assertRaisesRegex(InstanceError, "cannot tell"):
            backend.refuse_occupied("vault_identity_group", after)

    def test_addresses_of_a_new_pki_mount_are_empty(self):
        backend = self.backend()
        after = {"backend": "b"}
        for urls, free in (({"issuing_certificates": [], "ocsp_servers": [], "enable_templating": False}, True),
                           ({"issuing_certificates": ["https://ca.example.net"]}, False)):
            with patch.object(backend, "bao", lambda *_args, urls=urls, **_options: {"data": urls}):
                if free:
                    backend.refuse_occupied("vault_pki_secret_backend_config_urls", after)
                else:
                    with self.assertRaises(InstanceError):
                        backend.refuse_occupied("vault_pki_secret_backend_config_urls", after)

    def test_claim_and_marks_need_the_lock_and_a_free_name(self):
        backend = self.backend()
        written = []

        def bao(method, _path, *_args, **_options):
            if method == "POST":
                written.append(method)
            return {"data": {"custom_metadata": {}}}

        with patch.object(backend, "bao", bao):
            for change in (lambda: backend.claim("identity", "proof"), lambda: backend.mark(CLIENT_MARK)):
                with self.assertRaisesRegex(InstanceError, "lock in PostgreSQL is gone"):
                    change()
            with patch.object(backend, "still_locked"), self.assertRaisesRegex(InstanceError, "appeared"):
                backend.claim("identity", "proof")
        self.assertEqual(written, [])

    def test_refuses_a_host_of_any_other_pair(self):
        backend = self.backend()

        def bao(_method, path, *_args, namespace=None, **_options):
            if path == "sys/namespaces?list=true":
                return {"data": {"keys": ["empty/", "other/", "shop/"]}}
            if path.startswith("pki-int/roles/"):
                if namespace == "empty":
                    return None
                return {"data": {"allowed_domains": ["genesis.shop.example.net"] if namespace == "other" else []}}
            return {"data": {}}

        with patch.object(backend, "bao", bao), self.assertRaisesRegex(InstanceError, "another pair"):
            backend.namespace("identity")

    def test_plan_may_only_create(self):
        backend = self.backend()
        for actions in (["update"], ["delete"], ["delete", "create"], ["read"], ["forget"]):
            plan = {"resource_changes": [{"type": "vault_policy", "name": "x", "mode": "managed",
                                          "change": {"actions": actions, "after": {"name": "x"}}}]}
            with self.assertRaisesRegex(InstanceError, "replacing or updating"):
                backend.refuse_plan(plan, set())

    def test_bootstrap_key_is_required_and_never_accepted_for_another_identity(self):
        backend = object.__new__(Backend)
        key = "f8e7becc1a2a11a2f1037c24bf4c1430f9ce48baa240f6526cd06dbae44fbd3d"
        with patch.dict(os.environ, INSTANCE_BOOTSTRAP_KEY=key):
            proof, passwords = backend.credentials("one")
            self.assertNotIn(key, repr(passwords) + proof)
            self.assertNotEqual(passwords["permesi"], passwords["genesis"])
            with self.assertRaises(InstanceError):
                backend.credentials("another", {"key_check": proof})


if __name__ == "__main__":
    unittest.main()
