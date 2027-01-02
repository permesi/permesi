#!/usr/bin/env python3
"""Prove that the parts of the workspace lose no test target and no count."""

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "parts", Path(__file__).with_name("workspace-parts.py")
)
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)


def report(**lines):
    """An LCOV report with one function per file."""
    return "".join(
        f"SF:/src/{name}.rs\nFN:1,{name}\nFNDA:{max(counts.values())},{name}\n"
        "FNF:1\nFNH:1\n"
        + "".join(f"DA:{line},{count}\n" for line, count in counts.items())
        + "LF:1\nLH:1\nend_of_record\n"
        for name, counts in lines.items()
    )


class Parts(unittest.TestCase):
    def test_every_target_of_the_workspace_is_in_exactly_one_part(self):
        metadata = json.loads(
            subprocess.run(
                [
                    "cargo",
                    "metadata",
                    "--no-deps",
                    "--locked",
                    "--format-version",
                    "1",
                ],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
        targets = P.integration_targets(metadata)
        chosen = [
            word
            for part in ("mail", "integration")
            for word in P.select(part, targets)
            if word != "--test"
        ]
        self.assertEqual(sorted(chosen), sorted(targets))
        self.assertEqual(P.select("units", targets), ["--lib", "--bins"])
        # Cargo runs no other kind by default. Documentation tests are not
        # part of coverage, and an example with tests would need a part.
        for package in metadata["packages"]:
            for target in package["targets"]:
                if target["test"]:
                    self.assertIn(
                        target["kind"],
                        (["lib"], ["cdylib", "rlib"], ["bin"], ["test"]),
                        target["name"],
                    )

    def test_a_new_target_needs_no_edit(self):
        targets = {*P.MAIL, "brand_new"}
        self.assertEqual(
            P.select("integration", targets), ["--test", "brand_new"]
        )

    def test_a_renamed_mail_target_stops_every_part(self):
        for part in P.PARTS:
            with self.assertRaises(SystemExit):
                P.select(part, {"brand_new", *P.MAIL[1:]})


class Merge(unittest.TestCase):
    def write(self, **reports):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        for part, text in reports.items():
            path = Path(directory.name) / f"coverage-part-{part}"
            path.mkdir()
            (path / f"{part}.lcov").write_text(text)
        return directory.name

    def test_counts_add_up_and_a_hit_of_one_part_is_kept(self):
        joined = P.merge_directory(
            self.write(
                units=report(a={1: 0, 2: 3}, b={1: 1}),
                mail=report(a={1: 2, 2: 0}),
                integration=report(a={2: 1, 3: 0}, c={9: 0}),
            )
        )
        files = P.read_report(joined)
        self.assertEqual(files["/src/a.rs"][2], {1: 2, 2: 4, 3: 0})
        self.assertEqual(files["/src/a.rs"][1], {"a": 6})
        self.assertEqual(files["/src/b.rs"][2], {1: 1})
        self.assertEqual(files["/src/c.rs"][2], {9: 0})
        self.assertIn("FNF:1\nFNH:1\nDA:1,2\nDA:2,4\nDA:3,0\nLF:3\nLH:2\n", joined)

    def test_a_missing_empty_or_foreign_part_is_refused(self):
        one = report(a={1: 1})
        for reports in (
            {"units": one, "mail": one},
            {"units": one, "mail": one, "integration": ""},
            {"units": one, "mail": one, "integration": one, "other": one},
        ):
            with self.assertRaises(SystemExit):
                P.merge_directory(self.write(**reports))

    def test_an_unknown_record_is_refused(self):
        with self.assertRaises(ValueError):
            P.read_report("SF:/a\nBRDA:1,0,0,1\nend_of_record\n")


if __name__ == "__main__":
    unittest.main()
