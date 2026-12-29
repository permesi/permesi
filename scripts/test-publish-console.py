#!/usr/bin/env python3
"""Check when the production console may be published: after its API, and only from main."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"


def check(answer, version="0.10.0", status=200):
    """Run the version check against a server that gives this answer."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(answer.encode())

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            return run(version, f"http://127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()


def run(version, origin):
    return subprocess.run(
        ["bash", str(ROOT / "scripts/check-api-version"), version, origin],
        capture_output=True, text=True, check=False,
    )


class PublishConsoleTests(unittest.TestCase):
    def test_an_older_api_stops_the_console(self):
        for version in ({}, {"version": None}, {"version": "0.9.9"}, {"version": "0.2.0"}):
            for status in (200, 503):
                with self.subTest(version=version, status=status):
                    result = check(json.dumps({"commit": "abc", **version}), status=status)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("Upgrade the API first", result.stderr)

    def test_the_same_or_a_newer_api_is_accepted(self):
        for version in ("0.10.0", "0.10.1", "1.0.0"):
            with self.subTest(version=version):
                result = check(json.dumps({"commit": "abc", "version": version}))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("::", result.stdout)

    def test_no_usable_answer_warns_only(self):
        for answer in ("", "<html>blocked</html>", "[]", "{}", '"text"'):
            with self.subTest(answer=answer):
                result = check(answer)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("::warning::", result.stdout)
        result = run("0.10.0", "http://127.0.0.1:1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::", result.stdout)

    def test_only_this_workflow_reaches_the_production_site(self):
        for path in WORKFLOWS.glob("*.yml"):
            deploys = "--project-name permesi --branch main" in path.read_text()
            self.assertEqual(deploys, path.name == "publish-console.yml", path.name)

    def test_every_check_comes_before_the_deployment(self):
        source = (WORKFLOWS / "publish-console.yml").read_text()
        self.assertIn("if: github.ref == 'refs/heads/main'", source)
        order = [
            source.index(part)
            for part in (
                "ref: refs/tags/${{ inputs.version }}",
                "uses: ./.github/actions/release-is-latest",
                "bash scripts/check-api-version",
                "gh attestation verify",
                "tar -xzf",
                "CLOUDFLARE_API_TOKEN",
            )
        ]
        self.assertEqual(order, sorted(order))
        self.assertNotIn("continue-on-error", source)


if __name__ == "__main__":
    unittest.main()
