#!/usr/bin/env python3
"""Check watcher recovery with a stub GitHub CLI and no network."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

WATCHER = Path(__file__).resolve().with_name("watch-action-run.sh")
GH = """#!/usr/bin/env bash
set -eu
printf '%s\\n' "$2" >> "$CALLS"
case "$2" in
    watch)
        count=$(grep -c '^watch$' "$CALLS")
        if [[ "$count" == 2 && "$OUTCOME" == active ]]; then exit 0; fi
        echo 'failed to get jobs: HTTP 502' >&2
        exit 1
        ;;
    view)
        if [[ "$OUTCOME" == unreachable ]]; then exit 1; fi
        printf '%s\\n' "$OUTCOME"
        ;;
    *) exit 99 ;;
esac
"""


class ReleaseWatch(unittest.TestCase):
    def watch(self, outcome):
        """Return the exit status and recorded actions for a simulated 502."""
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for name, contents in (
                ("gh", GH),
                ("sleep", "#!/bin/sh\nexit 0\n"),
            ):
                command = folder / name
                command.write_text(contents)
                command.chmod(0o700)
            calls = folder / "calls"
            result = subprocess.run(
                ["bash", str(WATCHER), "42"],
                env=os.environ | {
                    "PATH": f"{folder}:{os.environ['PATH']}",
                    "CALLS": str(calls),
                    "OUTCOME": outcome,
                },
                text=True, capture_output=True, check=False, timeout=10,
            )
            return result, calls.read_text().splitlines()

    def test_reconnects_to_an_active_run(self):
        result, calls = self.watch("active")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["watch", "view", "watch"])

    def test_accepts_success_reported_by_the_run_endpoint(self):
        result, calls = self.watch("success")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["watch", "view"])

    def test_preserves_the_hosted_failure(self):
        result, calls = self.watch("failure")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("finished with failure", result.stderr)
        self.assertEqual(calls, ["watch", "view"])

    def test_stops_after_repeated_api_errors(self):
        result, calls = self.watch("unreachable")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not follow Actions run 42", result.stderr)
        self.assertEqual(calls, ["watch", "view"] * 5)


if __name__ == "__main__":
    unittest.main()
