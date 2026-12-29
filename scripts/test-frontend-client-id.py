#!/usr/bin/env python3
"""Run the steps that write config.js and check which servers and client ID each site gets."""

import json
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
GUARD_STEP = "Check the production client ID"
# Workflow, the step that writes config.js there, and the host names it writes.
PREVIEW = ("frontend.yml", "'Deploy: Write config.js'", "permesi.dev")
RELEASE = ("publish-console.yml", "Write config.js", "permesi.com")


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
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", textwrap.dedent(script)],
            capture_output=True,
            text=True,
            check=False,
            cwd=ROOT,
            env={
                "PATH": os.environ["PATH"],
                "GITHUB_REF": ref,
                "RUNNER_TEMP": directory,
                "SITE": directory,
                **given,
            },
        )
        config = Path(directory) / "config.js"
        written = {}
        if config.exists():
            written = json.loads(config.read_text().removeprefix("window.PERMESI_CONFIG = ").removesuffix(";\n"))
    return result, written


class FrontendClientIdTests(unittest.TestCase):
    def accepted(self, site, expected, **case):
        workflow, step, domain = site
        result, written = run_step(workflow, step, **case)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, {
            "api_base_url": f"https://auth.{domain}",
            "token_base_url": f"https://genesis.{domain}",
            "client_id": expected,
            "opaque_server_id": f"auth.{domain}",
        })

    def refused(self, workflow, step, **case):
        result, written = run_step(workflow, step, **case)
        self.assertNotEqual(result.returncode, 0, case)
        self.assertIn("::error::", result.stderr)
        self.assertEqual(written, {})

    def test_develop_gets_the_id_of_its_environment(self):
        self.accepted(PREVIEW, DEV)
        self.refused(*PREVIEW[:2], dev="")

    def test_other_branches_use_the_test_id_and_need_no_variables(self):
        for branch in ("sandbox", "feature", "main-fix", "develop2"):
            for ids in ({}, {"prod": "", "dev": ""}):
                with self.subTest(branch=branch, ids=ids):
                    self.accepted(PREVIEW, ZERO, ref=f"refs/heads/{branch}", **ids)

    def test_a_release_is_production_whatever_the_branch(self):
        for ref in ("refs/heads/develop", "refs/heads/main"):
            with self.subTest(ref=ref):
                self.accepted(RELEASE, PROD, ref=ref)

    def test_a_release_refuses_the_development_id(self):
        self.assertEqual(run_step("release.yml", GUARD_STEP)[0].returncode, 0)
        for workflow, step in (("release.yml", GUARD_STEP), RELEASE[:2]):
            for dev in (PROD, PROD.upper()):
                with self.subTest(step=step, dev=dev):
                    self.refused(workflow, step, dev=dev)

    def test_unusable_ids_are_refused(self):
        for bad in ("", ZERO, "not-a-uuid", PROD[:-1], f"{PROD}0", f" {PROD}", f"{PROD}\nX=1"):
            with self.subTest(id=bad):
                self.refused(*PREVIEW[:2], dev=bad)
                self.refused("release.yml", GUARD_STEP, prod=bad)
                self.refused(*RELEASE[:2], prod=bad)

    def test_builds_know_no_instance(self):
        for workflow in ("build.yml", "release.yml"):
            source = (ROOT / ".github/workflows" / workflow).read_text()
            build = source.split("\n  frontend-build:", 1)[1].split("frontend-dist", 1)[0]
            self.assertNotIn("PERMESI_", build)


if __name__ == "__main__":
    unittest.main()
