#!/usr/bin/env python3
"""Exercise the instance CLI and interrupt each provisioning stage in isolation."""

from dataclasses import dataclass, field
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from instance_backend import Backend, run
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

    def test_rejects_unknown_keys_bad_types_reserved_names_and_secrets(self):
        text = EXAMPLE.read_text()
        for modified in (
            f'password = "{SECRET}"\n' + text,
            f'# token = "{SECRET}"\n' + text,
            text + f'\n[unexpected]\n{SECRET} = "content"\n',
            text.replace('"shop"', '"genesis"', 1),
            text.replace('"shop"', '"--shop"', 1),
            text.replace("port = 5432", "port = true"),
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
    name: str = "shop"

    def __post_init__(self):
        self.config = instance.load(EXAMPLE)
        self.state_root = self.workspace.parent
        self.database = self.config["database"]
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
                "cron": True, "dbs": dbs, "roles": roles}

    def client_present(self, database):
        return database == "shop_genesis" and "client" in self.completed

    def identity(self, cluster):
        return cluster

    def namespace(self, _identity):
        if self.foreign == "namespace":
            raise InstanceError("already exists with another identity")
        return {"key_check": "expected"} if "claim" in self.completed else None

    def has_mail_history(self):
        return False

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

    def prepare_passfile(self, _passwords):
        pass

    def canonical_sql(self, script, _passwords=None):
        if script == "00_init.sql":
            self.persist("bootstrap")
        elif script == "cron_jobs.sql":
            self.persist("cron")
        elif script != "check.sql":
            raise AssertionError(script)

    def add_client(self, _passwords):
        self.persist("client")

    def provision_tofu(self, _passwords, _connections):
        self.persist("tofu")

    def initialize_admission(self, version):
        if version != 1:
            raise AssertionError(version)
        self.persist("admission")

    def verify_bootstrap_login(self, service):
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
                    restarted = Fake(fake.workspace, completed=fake.completed.copy())
                    instance.apply(restarted, instance.inspect(restarted))
                    self.assertEqual(restarted.completed, list(STAGES))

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

    def test_tofu_environment_does_not_inherit_overrides_and_state_requires_encryption(self):
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, {
            "INSTANCE_BAO_TOKEN": SECRET, "INSTANCE_STATE_DIR": work + "/state",
            "TF_LOG": "TRACE", "TF_CLI_ARGS": "-var=instance=permesi", "VAULT_NAMESPACE": "foreign",
            "INSTANCE_PG_PASSWORD": SECRET,
        }):
            scratch = Path(work) / "scratch"
            scratch.mkdir()
            backend = Backend(instance.load(EXAMPLE), scratch)
            self.addCleanup(backend.close)
            clean = backend.tofu_env({"permesi": "private-owner-password"})
            self.assertEqual(clean["TF_WORKSPACE"], "shop")
            self.assertEqual(clean["BAO_NAMESPACE"], "shop")
            self.assertEqual(clean["TF_VAR_permesi_database_password"], "private-owner-password")
            self.assertTrue({"TF_LOG", "TF_CLI_ARGS", "VAULT_NAMESPACE", "INSTANCE_PG_PASSWORD"}.isdisjoint(clean))
            backend.prepare_passfile()
            self.assertEqual(backend.passfile.stat().st_mode & 0o777, 0o600)
            self.assertIn(SECRET, backend.passfile.read_text())
            backend.state_root.mkdir(mode=0o700)
            backend.workspace.mkdir(mode=0o700)
            (backend.workspace / "terraform.tfstate").write_text('{"version":4}')
            with self.assertRaisesRegex(InstanceError, "not encrypted"):
                backend.state(True)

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
