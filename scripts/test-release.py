#!/usr/bin/env python3
"""Exercise release recovery against scripted GitHub CLI responses."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RELEASE = Path(__file__).resolve().with_name("release.sh")
SHA = "1" * 40
CLI = r"""
import json
import os
from pathlib import Path
import subprocess
import sys

command = Path(sys.argv[0]).name
args = sys.argv[1:]
with Path(os.environ["CALLS"]).open("a") as calls:
    print(json.dumps([command, *args]), file=calls)

if command == "git":
    if args[0] == "rev-parse":
        print(os.environ["RELEASE_SHA"])
    sys.exit(0)
if command in ("sleep", "python3"):
    sys.exit(0)

responses_path = Path(os.environ["RESPONSES"])
responses = json.loads(responses_path.read_text())
key = " ".join(args[:2])
if key == "run list":
    key = f"list:{args[args.index('--workflow') + 1]}"
if key in ("run watch", "run view"):
    key = f"{key}:{args[2]}"
if key not in responses or not responses[key]:
    print(f"Unexpected command: {args}", file=sys.stderr)
    sys.exit(99)
response = responses[key].pop(0)
responses_path.write_text(json.dumps(responses))
if isinstance(response, int):
    sys.exit(response)
if "--jq" in args:
    sys.exit(subprocess.run(
        ["jq", "-r", args[args.index("--jq") + 1]],
        input=json.dumps(response), text=True, check=False,
    ).returncode)
print(json.dumps(response))
"""


def release_run(
    run_id=42, status="completed", conclusion="failure", attempt=1
):
    return dict(
        databaseId=run_id,
        status=status,
        conclusion=conclusion,
        attempt=attempt,
    )


class Release(unittest.TestCase):
    def run_release(self, responses, *args):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for name in ("git", "gh", "sleep", "python3"):
                command = folder / name
                command.write_text(f"#!{sys.executable}\n{CLI}")
                command.chmod(0o700)
            calls_path = folder / "calls"
            responses_path = folder / "responses"
            responses_path.write_text(json.dumps({
                "list:build.yml": [[{"databaseId": 99}]],
                "run watch:42": [0],
                "run watch:99": [0],
            } | responses))
            result = subprocess.run(
                ["bash", str(RELEASE), *args],
                env=os.environ | {
                    "PATH": f"{folder}:{os.environ['PATH']}",
                    "CALLS": str(calls_path),
                    "RESPONSES": str(responses_path),
                    "RELEASE_SHA": SHA,
                },
                text=True, capture_output=True, check=False, timeout=15,
            )
            calls = [
                json.loads(line)
                for line in calls_path.read_text().splitlines()
            ]
            return result, calls

    def assert_released(self, result, calls, run_id="42"):
        self.assertEqual(result.returncode, 0, result.stderr)
        discovery = calls[2]
        self.assertEqual(discovery[:3], ["gh", "run", "list"])
        for flag, value in (
            ("--commit", SHA),
            ("--branch", "develop"),
            ("--event", "workflow_dispatch"),
        ):
            self.assertEqual(discovery[discovery.index(flag) + 1], value)
        self.assertLess(
            calls.index(["gh", "run", "watch", run_id, "--exit-status"]),
            calls.index(["gh", "run", "watch", "99", "--exit-status"]),
        )
        self.assertEqual(
            calls[-1], ["git", "push", "origin", f"{SHA}:refs/heads/main"]
        )

    def test_dispatches_once_when_no_release_exists(self):
        result, calls = self.run_release({
            "list:release.yml": [
                [],
                [],
                [release_run(status="queued", conclusion="")],
            ],
            "workflow run": [0],
        })
        self.assert_released(result, calls)
        self.assertEqual(
            calls.count(
                ["gh", "workflow", "run", "release.yml", "--ref", "develop"]
            ),
            1,
        )

    def test_follows_an_active_release(self):
        result, calls = self.run_release({
            "list:release.yml": [
                [release_run(status="in_progress", conclusion="")]
            ],
        })
        self.assert_released(result, calls)

    def test_reuses_success_even_after_a_redundant_release_failed(self):
        result, calls = self.run_release({
            "list:release.yml": [
                [release_run(run_id=43), release_run(conclusion="success")]
            ],
        })
        self.assert_released(result, calls)

    def test_waits_for_the_new_attempt_before_watching(self):
        result, calls = self.run_release({
            "list:release.yml": [[release_run(attempt=2)]],
            "run rerun": [0],
            "run view:42": [{"attempt": 2}, {"attempt": 3}],
        })
        self.assert_released(result, calls)
        retry = calls.index(["gh", "run", "rerun", "42", "--failed"])
        self.assertEqual(
            calls[retry + 1:retry + 5],
            [
                [
                    "gh",
                    "run",
                    "view",
                    "42",
                    "--json",
                    "attempt",
                    "--jq",
                    ".attempt",
                ],
                ["sleep", "2"],
                [
                    "gh",
                    "run",
                    "view",
                    "42",
                    "--json",
                    "attempt",
                    "--jq",
                    ".attempt",
                ],
                ["gh", "run", "watch", "42", "--exit-status"],
            ],
        )

    def test_fresh_dispatch_skips_the_failed_run(self):
        result, calls = self.run_release(
            {
                "list:release.yml": [
                    [release_run(run_id=41)],
                    [release_run(run_id=41)],
                    [release_run()],
                ],
                "workflow run": [0],
            },
            "fresh",
        )
        self.assert_released(result, calls)
        self.assertIn(
            ["gh", "workflow", "run", "release.yml", "--ref", "develop"], calls
        )

    def test_fresh_dispatch_refuses_an_active_or_successful_release(self):
        for run in (
            release_run(status="queued", conclusion=""),
            release_run(conclusion="success"),
        ):
            with self.subTest(run=run):
                result, calls = self.run_release(
                    {"list:release.yml": [[run]]}, "fresh"
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn(
                    "active or successful Release run", result.stderr
                )
                self.assertEqual(len(calls), 3)

    def test_lookup_error_stops_before_dispatching(self):
        result, calls = self.run_release({"list:release.yml": [1]})
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(calls), 3)

    def test_explicit_run_must_match_the_develop_commit(self):
        result, calls = self.run_release(
            {
                "api repos/{owner}/{repo}/actions/runs/42": [{
                    "path": ".github/workflows/release.yml",
                    "event": "workflow_dispatch",
                    "head_branch": "develop",
                    "head_sha": "2" * 40,
                }],
            },
            "42",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "must be a Release dispatch for the current develop commit",
            result.stderr,
        )
        self.assertEqual(len(calls), 3)

    def test_failed_retry_stops_without_advancing_main(self):
        result, calls = self.run_release({
            "list:release.yml": [[release_run()]],
            "run rerun": [0],
            "run view:42": [
                {"attempt": 2},
                {"status": "completed", "conclusion": "failure"},
            ],
            "run watch:42": [1],
        })
        self.assertEqual(result.returncode, 1)
        self.assertIn("finished with failure", result.stderr)
        self.assertEqual(
            calls.count(["gh", "run", "rerun", "42", "--failed"]), 1
        )
        self.assertFalse(any(call[:2] == ["git", "push"] for call in calls))

    def test_failed_develop_ci_stops_without_advancing_main(self):
        result, calls = self.run_release({
            "list:release.yml": [[release_run(conclusion="success")]],
            "run watch:99": [1],
            "run view:99": [{"status": "completed", "conclusion": "failure"}],
        })
        self.assertEqual(result.returncode, 1)
        self.assertIn("Check Test & Build", result.stderr)
        self.assertFalse(any(call[:2] == ["git", "push"] for call in calls))


if __name__ == "__main__":
    unittest.main()
