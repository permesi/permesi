#!/usr/bin/env python3
"""Keep Rust files from growing past the size where somebody should ask whether they mix subjects.

Production lines are counted without the inline test modules at the end of a file. Files over a limit are
listed in scripts/file-sizes.txt with their size. They may shrink, and grow by five percent of that number for a
fix or its test. More needs a change of the list, which a reviewer sees. Run with --update after a file shrank;
it never raises a number.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIST = ROOT / "scripts/file-sizes.txt"
LIMITS = {"code": 500, "tests": 800}
ROOM = 20  # One part in twenty of the listed size.
TEST_FILE = re.compile(r"(^|/)(tests?|[a-z_]*_tests?)(/|\.rs$)|^crates/test_support/|^tools/")
INLINE = re.compile(r"(?m)^#\[cfg\((?:test|all\(test,.*\))\)\]\n(?:#\[.*\]\n)*mod \w+ \{$")


def measure(path, text):
    """Return the kind of a file and the lines that count for it."""
    if TEST_FILE.search(path):
        return "tests", text.count("\n")
    inline = INLINE.search(text)
    return "code", text[:inline.start() if inline else len(text)].count("\n")


def read_list(text):
    """Return the allowed size and the reason of each listed file."""
    allowed = {}
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            size, path, *reason = line.split(maxsplit=2)
            if path in allowed:
                raise ValueError(f"{path} is listed twice")
            allowed[path] = int(size), " ".join(reason)
    return allowed


def problems(sizes, allowed):
    """Compare what the files measure with what the list allows."""
    found = []
    for path, (kind, lines) in sorted(sizes.items()):
        limit = LIMITS[kind]
        size, _ = allowed.get(path, (0, ""))
        most = max(size + size // ROOM, limit)
        if lines > most:
            found.append(f"{path}: {lines} lines of {kind}, allowed are {most}. Split it by subject, "
                         f"or raise its number in {LIST.name} and say why there.")
    found += [f"{path}: listed in {LIST.name}, but it is gone or within the limit. Run this script with --update."
              for path in sorted(allowed) if path not in sizes or sizes[path][1] <= LIMITS[sizes[path][0]]]
    return found


def main():
    paths = subprocess.run(["git", "-C", ROOT, "ls-files", "-z", "*.rs"], check=True, capture_output=True, text=True).stdout
    sizes = {path: measure(path, (ROOT / path).read_text()) for path in paths.split("\0") if path and (ROOT / path).is_file()}
    text = LIST.read_text()
    allowed = read_list(text)
    if sys.argv[1:] == ["--update"]:
        header = [line for line in text.splitlines() if line.startswith("#")]
        rows = [(min(size, sizes[path][1]), path, reason) for path, (size, reason) in allowed.items()
                if path in sizes and sizes[path][1] > LIMITS[sizes[path][0]]]
        LIST.write_text("\n".join(header + [" ".join(map(str, row)).rstrip() for row in sorted(rows, key=lambda row: row[1])]) + "\n")
        allowed = read_list(LIST.read_text())
    found = problems(sizes, allowed)
    print("\n".join(found) or f"{len(sizes)} Rust files, {len(allowed)} over the limit and none of them grew too much.")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())
