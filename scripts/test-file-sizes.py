#!/usr/bin/env python3
"""Tests of check-file-sizes.py."""
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("sizes", Path(__file__).with_name("check-file-sizes.py"))
sizes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sizes)


class FileSizes(unittest.TestCase):
    def test_inline_tests_do_not_count_as_code(self):
        text = "fn a() {}\n\n#[cfg(test)]\nmod tests {\n    fn b() {}\n}\n"
        self.assertEqual(sizes.measure("src/a.rs", text), ("code", 2))

    def test_a_declared_test_module_does_not_hide_the_code_after_it(self):
        text = "#[cfg(test)]\nmod tests;\n" + "fn a() {}\n" * 600
        self.assertEqual(sizes.measure("src/a.rs", text), ("code", 602))

    def test_test_files_are_recognized(self):
        for path in ("src/a/tests.rs", "src/a/tests/b.rs", "src/a/integration_tests.rs", "crates/test_support/src/lib.rs"):
            self.assertEqual(sizes.measure(path, "x\n")[0], "tests", path)
        for path in ("src/attestation.rs", "src/latest.rs", "src/contests/a.rs"):
            self.assertEqual(sizes.measure(path, "x\n")[0], "code", path)

    def test_a_new_large_file_and_a_growing_one_are_refused(self):
        self.assertEqual(len(sizes.problems({"a.rs": ("code", 501)}, {})), 1)
        self.assertEqual(len(sizes.problems({"a.rs": ("code", 736)}, {"a.rs": (700, "")})), 1)

    def test_a_listed_file_may_shrink_or_grow_a_little(self):
        for lines in (735, 700, 600):
            self.assertEqual(sizes.problems({"a.rs": ("code", lines)}, {"a.rs": (700, "")}), [])

    def test_an_entry_that_is_no_longer_needed_is_named(self):
        self.assertEqual(len(sizes.problems({"a.rs": ("code", 400)}, {"a.rs": (700, ""), "gone.rs": (900, "")})), 2)

    def test_a_file_listed_twice_is_refused(self):
        with self.assertRaises(ValueError):
            sizes.read_list("600 a.rs\n700 a.rs one reason\n")


if __name__ == "__main__":
    unittest.main()
