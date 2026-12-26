#!/usr/bin/env python3
"""Run the shell of both web builds and check which Genesis client ID each one gets."""

import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
PROD = "01a2b3b7-14af-71cc-8fbb-3ce7b17c726c"
DEV = "01a2b3fc-cd02-7c2d-85d9-826af8dd5f3d"
ZERO = "00000000-0000-0000-0000-000000000000"
ENV_STEP = "Set Frontend Env"
GUARD_STEP = "Check the production client ID"


def run_step(workflow, step, ref="refs/heads/develop", prod=PROD, dev=DEV):
    """Run one step as GitHub does; unset variables arrive as empty strings."""
    source = (ROOT / ".github/workflows" / workflow).read_text()
    body = source.split(f"      - name: {step}\n", 1)[1].split("\n      - name:", 1)[0]
    body = body.split("\n\n  ", 1)[0]
    environment, script = body.split("        run: |\n", 1)
    values = {"PERMESI_CLIENT_ID": prod, "PERMESI_CLIENT_ID_DEV": dev}
    given = {
        name: value
        for name, value in values.items()
        if f"          {name}: ${{{{ vars.{name} }}}}\n" in environment
    }
    with tempfile.TemporaryDirectory(prefix="permesi-client-id-") as directory:
        output = Path(directory) / "environment"
        output.touch()
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", textwrap.dedent(script)],
            capture_output=True,
            text=True,
            check=False,
            cwd=ROOT,
            env={
                "PATH": os.environ["PATH"],
                "GITHUB_REF": ref,
                "GITHUB_ENV": str(output),
                **given,
            },
        )
        written = dict(line.split("=", 1) for line in output.read_text().splitlines())
    return result, written


class FrontendClientIdTests(unittest.TestCase):
    def accepted(self, workflow, expected, domain, **case):
        result, written = run_step(workflow, ENV_STEP, **case)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written["PERMESI_CLIENT_ID"], expected)
        self.assertEqual(written["PERMESI_TOKEN_BASE_URL"], f"https://genesis.{domain}")

    def refused(self, workflow, step, **case):
        result, written = run_step(workflow, step, **case)
        self.assertNotEqual(result.returncode, 0, case)
        self.assertIn("::error::", result.stderr)
        self.assertEqual(written, {})

    def test_each_branch_builds_with_the_id_of_its_environment(self):
        self.accepted("build.yml", PROD, "permesi.com", ref="refs/heads/main")
        self.accepted("build.yml", DEV, "permesi.dev", ref="refs/heads/develop")

    def test_other_branches_use_the_test_id_and_need_no_variables(self):
        for branch in ("sandbox", "feature", "main-fix", "develop2"):
            for ids in ({}, {"prod": "", "dev": ""}):
                with self.subTest(branch=branch, ids=ids):
                    ref = f"refs/heads/{branch}"
                    self.accepted("build.yml", ZERO, "permesi.dev", ref=ref, **ids)

    def test_a_missing_id_never_falls_back_to_the_other_environment(self):
        self.refused("build.yml", ENV_STEP, ref="refs/heads/main", prod="")
        self.refused("build.yml", ENV_STEP, ref="refs/heads/develop", dev="")

    def test_a_release_is_production_whatever_the_branch(self):
        for ref in ("refs/heads/develop", "refs/heads/main"):
            with self.subTest(ref=ref):
                self.accepted("release.yml", PROD, "permesi.com", ref=ref)

    def test_a_release_refuses_the_development_id_before_building(self):
        self.assertEqual(run_step("release.yml", GUARD_STEP)[0].returncode, 0)
        for step in (GUARD_STEP, ENV_STEP):
            for dev in (PROD, PROD.upper()):
                with self.subTest(step=step, dev=dev):
                    self.refused("release.yml", step, dev=dev)

    def test_unusable_ids_are_refused(self):
        for bad in ("", ZERO, "not-a-uuid", PROD[:-1], f"{PROD}0", f" {PROD}", f"{PROD}\nX=1"):
            with self.subTest(id=bad):
                self.refused("build.yml", ENV_STEP, dev=bad)
                self.refused("build.yml", ENV_STEP, ref="refs/heads/main", prod=bad)
                self.refused("release.yml", GUARD_STEP, prod=bad)
                self.refused("release.yml", ENV_STEP, prod=bad)


if __name__ == "__main__":
    unittest.main()
