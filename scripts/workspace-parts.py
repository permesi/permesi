#!/usr/bin/env python3
"""Split the tests of the workspace into parts and join their coverage.

Flow Overview: `select` prints the cargo arguments of one part. The mail targets
are named here, all other integration targets come from `cargo metadata` and
belong to `integration`, and libraries and binaries are chosen by kind. A new test
target is therefore in exactly one part without an edit of this file. `merge` adds
the line and function counts of the parts up to one LCOV report. It refuses a
missing or empty part, so a report never looks complete without one.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# The contract of email-qualification.py counts these in one run.
MAIL = ("email_fresh_deploy", "email_reliability", "mailpit_auth")
PARTS = ("units", "mail", "integration")


def integration_targets(metadata):
    """The names of all targets that `--test '*'` runs."""
    return {
        target["name"]
        for package in metadata["packages"]
        for target in package["targets"]
        if target["kind"] == ["test"] and target["test"]
    }


def select(part, targets):
    """Cargo arguments that run exactly the targets of `part`."""
    missing = set(MAIL) - targets
    if missing:
        raise SystemExit(f"No such test target: {', '.join(sorted(missing))}")
    if part == "units":
        return ["--lib", "--bins"]
    names = MAIL if part == "mail" else sorted(targets - set(MAIL))
    if not names:
        raise SystemExit(f"The part {part} has no test target")
    return [word for name in names for word in ("--test", name)]


def read_report(text):
    """Counts of one LCOV report: file -> (functions, hits, lines)."""
    files = {}
    current = None
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key == "SF":
            current = files.setdefault(value, ({}, {}, {}))
        elif key == "end_of_record":
            current = None
        elif key in ("FN", "FNDA", "DA"):
            if current is None:
                raise ValueError(f"{key} outside of a file")
            first, _, second = value.partition(",")
            if key == "FN":
                current[0][second] = int(first)
            elif key == "FNDA":
                current[1][second] = current[1].get(second, 0) + int(first)
            else:
                number, count = int(first), int(second.split(",")[0])
                current[2][number] = current[2].get(number, 0) + count
        elif key not in ("TN", "FNF", "FNH", "LF", "LH", "BRF", "BRH"):
            raise ValueError(f"unexpected LCOV record {key}")
    return files


def merge(reports):
    """One LCOV report with the sum of `reports`."""
    total = {}
    for report in reports:
        for name, parts in read_report(report).items():
            functions, hits, lines = total.setdefault(name, ({}, {}, {}))
            functions.update(parts[0])
            for into, counts in ((hits, parts[1]), (lines, parts[2])):
                for key, count in counts.items():
                    into[key] = into.get(key, 0) + count
    out = []
    for name, (functions, hits, lines) in sorted(total.items()):
        out.append(f"SF:{name}")
        out += [f"FN:{line},{function}" for function, line in functions.items()]
        out += [f"FNDA:{count},{function}" for function, count in hits.items()]
        out.append(f"FNF:{len(functions)}")
        out.append(f"FNH:{sum(1 for count in hits.values() if count)}")
        out += [f"DA:{line},{count}" for line, count in sorted(lines.items())]
        out.append(f"LF:{len(lines)}")
        out.append(f"LH:{sum(1 for count in lines.values() if count)}")
        out.append("end_of_record")
    return "\n".join(out) + "\n"


def merge_directory(directory):
    """Join `<part>.lcov` of every part below `directory`, and nothing else."""
    found = {path.name: path for path in Path(directory).rglob("*.lcov")}
    wanted = {f"{part}.lcov" for part in PARTS}
    if set(found) != wanted:
        raise SystemExit(
            f"Expected {sorted(wanted)}, found {sorted(found)}"
        )
    reports = [found[name].read_text() for name in sorted(wanted)]
    for name, report in zip(sorted(wanted), reports):
        if not any(parts[2] for parts in read_report(report).values()):
            raise SystemExit(f"{name} covers no line")
    return merge(reports)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="action", required=True)
    chosen = commands.add_parser("select", help="cargo arguments of one part")
    chosen.add_argument("part", choices=PARTS)
    joined = commands.add_parser("merge", help="join the reports of the parts")
    joined.add_argument("directory", type=Path)
    joined.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    if args.action == "merge":
        args.output.write_text(merge_directory(args.directory))
        return 0
    metadata = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    print(*select(args.part, integration_targets(json.loads(metadata))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
