#!/usr/bin/env python3
"""Exercise changelog bumping and release note extraction with fixture files.
"""

from pathlib import Path
import subprocess
import tempfile
import unittest

HELPER = Path(__file__).resolve().with_name("release-changelog.sh")
VERSION = "0.7.0"
HISTORY = "## [0.6.2] - 2026-12-08\n\n- Older notes.\n"
FALLBACK = "- Updated the workspace version and OpenAPI specs.\n"


class ReleaseChangelog(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.changelog = Path(directory) / "CHANGELOG.md"

    def run_helper(self, command):
        return subprocess.run(
            ["bash", HELPER, command, VERSION], cwd=self.changelog.parent,
            text=True, capture_output=True, check=False, timeout=10,
        )

    def test_bump_dates_pending_notes_and_preserves_history(self):
        notes = "### Added\n\n- Release note with `code`.\n"
        prefix = "# Changelog\n\n"
        self.changelog.write_text(
            prefix + "## Unreleased\n\n" + notes + "\n" + HISTORY
        )

        result = self.run_helper("release")
        self.assertEqual(result.returncode, 0, result.stderr)
        contents = self.changelog.read_text()
        self.assertRegex(
            contents, r"^# Changelog\n\n## \[0\.7\.0\] - \d{4}-\d{2}-\d{2}\n\n"
        )
        self.assertTrue(contents.endswith(notes + "\n" + HISTORY), contents)

        result = self.run_helper("notes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, notes)

    def test_bump_supplies_notes_without_pending_content(self):
        for contents in (
            "# Changelog\n",
            HISTORY,
            "## Unreleased\n\n",
            "## Unreleased\n\n" + HISTORY,
        ):
            with self.subTest(contents=contents):
                self.changelog.write_text(contents)
                result = self.run_helper("release")
                self.assertEqual(result.returncode, 0, result.stderr)

                result = self.run_helper("notes")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, FALLBACK)

    def test_bump_refuses_existing_version_or_misplaced_pending_notes(self):
        for contents in (
            "## [0.7.0]\n\n- Current notes.\n",
            HISTORY + "\n## Unreleased\n",
        ):
            with self.subTest(contents=contents):
                self.changelog.write_text(contents)
                result = self.run_helper("release")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.changelog.read_text(), contents)

    def test_notes_refuse_missing_empty_or_duplicate_version(self):
        for contents in (
            HISTORY,
            "## [0.7.0]\n\n",
            "## [0.7.0]\n\n- Notes.\n\n## 0.7.0\n",
        ):
            with self.subTest(contents=contents):
                self.changelog.write_text(contents)
                result = self.run_helper("notes")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
