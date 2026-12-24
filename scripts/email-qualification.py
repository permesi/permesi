#!/usr/bin/env python3
"""Count-gated native mail qualification for the durable SMTP outbox.

Flow Overview: `run` first checks that the declared test functions of each
target equal the fixed contract below, builds the candidate's own Genesis and
scenario runner from the same checkout, proves the exact case names with a
`--list` pass, and then accepts only exact per-target counts from the real run
(no failure, ignore or filter). `--nocapture` interleaves test output with
libtest's own lines, so counts come from the last `test result:` line of each
section and names never come from the interleaved run. `verify-log` applies
the same counts and the exact `ok` names to a captured coverage log, and
`verify-browser` accepts only the exact receipts of the packaged browser
cases. Receipts are built from the verified contract and the candidate
identity, never copied from logs, so they hold counts, names and hashes only.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import assert_never

ROOT = Path(__file__).resolve().parents[1]
TESTS = Path("services/permesi/tests")

TARGETS = {
    "mailpit_auth": ("mailpit_signup", "mailpit_resend", "mailpit_reset"),
    "email_reliability": (
        "outage_signup",
        "outage_reset",
        "restart_pending",
        "recover_dead_worker",
        "dual_replica_claim",
        "lost_positive_reply",
        "crash_after_positive_before_ack",
        "expiry_and_revocation",
        "stage_scoped_551_disposition",
        "stage_scoped_550_disposition",
        "atomic_rollback_and_capacity",
        "relay_outage_iam_ready",
        "retry_past_removed_attempt_limits",
        "delayed_rcpt_success_preserves_original",
        "backlog_recovery_under_load",
    ),
    "email_fresh_deploy": (
        "fresh_deploy_restarts_and_delivers_original",
        "fresh_deploy_refuses_invalid_inputs",
    ),
}
GROUPS = {
    "mailpit": ("mailpit_auth",),
    "reliability": ("email_reliability",),
    "fresh-deploy": ("email_fresh_deploy",),
    "required": tuple(TARGETS),
}
# Exact receipts of the packaged browser cases; only secret-free counts are
# accepted.
BROWSER = {
    "oidc-prefixed": (
        "mailpit_signup_oidc_prefixed_link",
        {
            "passed": 1,
            "fragmentRetained": True,
            "fragmentCleared": True,
            "verifyBeforeClick": 0,
            "verifyPosts": 2,
            "verified": 204,
            "replay": 400,
            "externalAttempts": 0,
            "blockedNegative": 1,
            "packagedAliasChecks": 2,
            "canonicalDiscovery": True,
        },
    ),
    "reset": (
        "mailpit_password_reset_dev_link",
        {
            "passed": 1,
            "externalAttempts": 0,
            "blockedNegative": 1,
            "packagedAliasChecks": 3,
            "canonicalDiscovery": True,
        },
    ),
}
STACK = {"stage": "passed", "cleanup": True, "exit": 0}

FUNCTION = re.compile(r"(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?fn\s+(\w+)")
# Cargo's own header only: a test printing "Running ..." must not open a
# section.
BOUNDARY = re.compile(
    r"^[ \t]*(?:Running (?:unittests )?\S+ \([^)\n]*\)|Doc-tests \S+)$", re.M
)
TARGET_PATH = re.compile(r"tests/(\w+)\.rs\b")
RESULT = re.compile(
    r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored; \d+"
    r" measured; (\d+) filtered out",
    re.M,
)
# Unanchored: unterminated test output can precede libtest's own `test X ...
# ok`.
PASSED_LINE = re.compile(r"test (\S+) \.\.\. ok$", re.M)
LISTED = re.compile(r"^(\S+): test$", re.M)
SHA256 = re.compile(r"[0-9a-f]{64}")


def declared_tests(target, root=ROOT):
    """Names of enabled (#[test] or #[tokio::test], not ignored) functions of
    one target.
    """
    base = root / TESTS
    names = set()
    for path in [
        base / f"{target}.rs",
        *sorted((base / target).rglob("*.rs")),
    ]:
        if not path.is_file():
            continue
        attributes = []
        for line in path.read_text().splitlines():
            text = line.strip()
            if text.startswith("#["):
                attributes.append(text)
            elif text and not text.startswith("//"):
                found = FUNCTION.match(text)
                enabled = any(
                    re.match(r"#\[(?:tokio::)?test\b", a) for a in attributes
                )
                if (
                    found
                    and enabled
                    and not any(a.startswith("#[ignore") for a in attributes)
                ):
                    names.add(found[1])
                attributes = []
    return names


def check_sources(targets, root=ROOT):
    """Fail early when a target does not declare exactly the contract's cases.
    """
    errors = []
    for target in targets:
        declared, wanted = declared_tests(target, root), set(TARGETS[target])
        errors += [
            f"{target}: missing required case {n}"
            for n in sorted(wanted - declared)
        ]
        errors += [
            f"{target}: unexpected case {n}" for n in sorted(declared - wanted)
        ]
    return errors


def bodies_by_target(output):
    """Text of each `Running tests/<target>.rs` section, up to the next cargo
    header.
    """
    marks = list(BOUNDARY.finditer(output))
    found = {}
    for index, mark in enumerate(marks):
        end = (
            marks[index + 1].start() if index + 1 < len(marks) else len(output)
        )
        target = TARGET_PATH.search(mark[0])
        if target:
            found.setdefault(target[1], []).append(output[mark.end():end])
    return found


def wanted_cases(target, only):
    return TARGETS[target] if only is None else (only,)


def verify_output(output, targets, only=None, names=False):
    """Exact executed counts per target; `names` also needs one clean `ok` line
    per case.
    """
    found = bodies_by_target(output)
    errors = []
    for target in targets:
        bodies = found.get(target, [])
        results = RESULT.findall(bodies[0]) if len(bodies) == 1 else []
        if len(bodies) != 1 or not results:
            errors.append(
                f"{target}: expected one executed run with a result, saw"
                f" {len(bodies)}"
            )
            continue
        wanted = wanted_cases(target, only)
        status, passed, failed, ignored, filtered = results[-1]
        actual = (
            status,
            int(passed),
            int(failed),
            int(ignored),
            int(filtered),
        )
        expected = (
            "ok",
            len(wanted),
            0,
            0,
            len(TARGETS[target]) - len(wanted),
        )
        if actual != expected:
            errors.append(
                f"{target}: counts (status, passed, failed, ignored, filtered)"
                f" {actual} != {expected}"
            )
        ran = sorted(
            name.rsplit("::", 1)[-1] for name in PASSED_LINE.findall(bodies[0])
        )
        if names and ran != sorted(wanted):
            errors.append(f"{target}: passed cases differ from the contract")
    return errors


def verify_listing(output, targets, only=None):
    """`--list` names (module path dropped) must equal the contract, each
    exactly once.
    """
    found = bodies_by_target(output)
    errors = []
    for target in targets:
        bodies = found.get(target, [])
        listed = (
            sorted(n.rsplit("::", 1)[-1] for n in LISTED.findall(bodies[0]))
            if len(bodies) == 1
            else None
        )
        if listed != sorted(wanted_cases(target, only)):
            errors.append(f"{target}: listed cases differ from the contract")
    return errors


def failed_start_recipe(lines):
    """Identify the first failing startup recipe without disclosing child
    process output.
    """
    known = {
        "_dev-session",
        "_prebuild",
        "_mailpit-guard",
        "setup-network",
        "mailpit",
        "rustfs",
        "postgres",
        "postgres-wait",
        "openbao-persist",
        "openbao-wait",
        "openbao-init",
        "openbao-unseal",
        "openbao-tofu-apply",
        "dev-tls-certs",
        "jaeger",
        "haproxy-start",
        "dev-start-infra",
        "dev-envrc",
    }
    for line in lines:
        match = re.match(r"^error: [Rr]ecipe `([a-z_-]+)` failed\b", line)
        if match and match[1] in known:
            return match[1]
    return "unknown"


def verify_browser(case, text, sha256):
    """One driver receipt, one build identity record and one clean stack
    teardown per case.
    """
    if not SHA256.fullmatch(sha256 or ""):
        return [f"{case}: the expected build identity is not a sha256 digest"]
    records = []
    for line in text.splitlines():
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    records = [r for r in records if isinstance(r, dict)]
    driver_case, fields = BROWSER[case]
    driver = [r for r in records if r.get("case") == driver_case]
    stack = [r for r in records if r.get("case") == case]
    builds = [r["build_sha256"] for r in records if "build_sha256" in r]
    errors = []

    def exact(got, want):
        return got == want and type(got) is type(want)

    if len(driver) != 1 or not all(
        exact(driver[0].get(k), v) for k, v in fields.items()
    ):
        errors.append(
            f"{case}: browser receipt is missing, repeated or different"
        )
    if len(stack) != 1 or not all(
        exact(stack[0].get(k), v) for k, v in STACK.items()
    ):
        errors.append(f"{case}: stack did not pass and clean up exactly once")
    if builds != [sha256]:
        errors.append(f"{case}: built frontend identity is missing or differs")
    return errors


def git_source_files(root):
    """Tracked working-tree paths and unignored untracked paths, in byte order.
    """
    listing = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "ls-files",
            "-z",
            "-co",
            "--exclude-standard",
        ],
        check=True,
        capture_output=True,
    ).stdout
    return sorted(set(filter(None, listing.split(b"\0"))))


def load_identity(root, kind):
    """Bind load evidence to a clean commit or the path/mode/size/content
    snapshot manifest.
    """
    root = Path(root).resolve()
    top = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
        capture_output=True,
    )
    checkout = (
        top.returncode == 0
        and Path(os.fsdecode(top.stdout.rstrip(b"\n"))).resolve() == root
    )
    if kind == "git":
        if not checkout or subprocess.check_output(
            [
                "git",
                "-c",
                "core.filemode=true",
                "status",
                "--porcelain",
                "--untracked-files=all",
            ],
            cwd=root,
        ):
            raise ValueError("git identity requires a clean Git worktree")
        return (
            "git:"
            + subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True
            ).strip()
        )
    if checkout:
        paths = git_source_files(root)
    else:
        # Source-only archives have no Git ignore rules. Every materialized
        # entry is an input.
        if (root / ".git").exists():
            raise ValueError("cannot verify the Git worktree")
        paths = sorted(
            os.fsencode(p.relative_to(root))
            for p in root.rglob("*")
            if p.is_symlink() or not p.is_dir()
        )
    entries = []
    for relative in paths:
        path = root / os.fsdecode(relative)
        if not path.resolve().is_relative_to(root):
            raise ValueError("snapshot path resolves outside the source tree")
        if path.is_symlink():
            mode, data = "120000", os.fsencode(os.readlink(path))
        elif path.is_file():
            mode = "100755" if path.stat().st_mode & 0o111 else "100644"
            data = path.read_bytes()
        elif not path.exists():
            # A tracked file deleted from the worktree has no materialized
            # entry.
            continue
        else:
            raise ValueError("unsupported snapshot entry")
        entries.append([
            base64.b64encode(relative).decode("ascii"),
            mode,
            len(data),
            hashlib.sha256(data).hexdigest(),
        ])
    manifest = json.dumps(entries, separators=(",", ":")).encode("ascii")
    return "snapshot-sha256:" + hashlib.sha256(manifest).hexdigest()


def identity(root, binaries):
    """Source digest of the tracked and unignored files plus the exact fixture
    binaries.
    """
    tree = hashlib.sha256()
    for relative in git_source_files(root):
        path = root / os.fsdecode(relative)
        if path.is_file() and not relative.startswith(b".omo/"):
            tree.update(
                relative + b"\0" + hashlib.sha256(path.read_bytes()).digest()
            )
    head = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return {
        "head": head,
        "tree_sha256": tree.hexdigest(),
        "binaries": {
            b.name: hashlib.sha256(b.read_bytes()).hexdigest()
            for b in binaries
        },
    }


def write_receipt(path, record):
    """Persist a receipt that was assembled only from verified contract values.
    """
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(record, indent=2) + "\n")


def group_record(group, only, binaries, root):
    """Named, counted and identified evidence for a group that has just been
    verified.
    """
    cases = {
        t: {
            "count": len(wanted_cases(t, only)),
            "names": sorted(wanted_cases(t, only)),
        }
        for t in GROUPS[group]
    }
    return {
        "group": group,
        "cases": cases,
        "passed": sum(c["count"] for c in cases.values()),
        "identity": identity(root, binaries),
    }


def prepare(root=ROOT):
    """Build the candidate's Genesis and scenario runner; the test owns its own
    journal.
    """
    target_dir = Path(
        os.environ.get("CARGO_TARGET_DIR") or root / "target"
    ).resolve()
    env = os.environ | {"CARGO_TARGET_DIR": str(target_dir)}
    subprocess.run(
        [
            "cargo",
            "build",
            "--locked",
            "-p",
            "genesis",
            "-p",
            "permesi-oauth-scenario",
        ],
        cwd=root,
        env=env,
        check=True,
    )
    runner = target_dir / "debug" / "permesi-oauth-scenario"
    binaries = (runner, runner.with_name("genesis"))
    if not all(os.access(binary, os.X_OK) for binary in binaries):
        raise SystemExit("The candidate fixture binaries were not built.")
    return {
        "CARGO_TARGET_DIR": str(target_dir),
        "PERMESI_MAILPIT_SCENARIO_BIN": str(runner),
    }, binaries


def exec_with_fixture(argv, root=ROOT):
    """Build the candidate fixture, then replace this process with `argv` (no
    shell, same exit status).

    The runner path is always the freshly built binary: a value already in the
    environment is
    overwritten, a failed or incomplete build stops here, and there is no
    fallback binary.
    """
    if not argv:
        raise SystemExit("A command to run is required.")
    try:
        fixture, _ = prepare(root)
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode) from None
    try:
        os.execvpe(
            argv[0],
            argv,
            os.environ | {
                k: v for k, v in fixture.items() if k.startswith("PERMESI_")
            },
        )
    except OSError:
        raise SystemExit(f"Cannot execute {argv[0]}.") from None


def command(targets, only=None, listing=False):
    """The counted cargo invocation (or its `--list` twin); a single case keeps
    libtest's exact filter.
    """
    cmd = ["cargo", "test", "--locked", "-p", "permesi"]
    for target in targets:
        cmd += ["--test", target]
    flags = (["--list", "--format", "terse"] if listing else []) + (
        ["--exact"] if only else []
    )
    return (
        cmd
        + ([only] if only else [])
        + ["--"]
        + flags
        + ([] if listing else ["--nocapture"])
    )


def stream(cmd, cwd, env):
    """Run `cmd`, echo its output as it arrives, and return (output, exit
    status).
    """
    lines = []
    with subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    ) as process:
        for line in process.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            lines.append(line)
    return "".join(lines), process.returncode


def run(group, only=None, receipt=None, root=ROOT):
    """Run a group of native targets and return a failure list (empty means
    counted success).
    """
    targets = GROUPS[group]
    if only is not None and (
        group != "mailpit" or only not in TARGETS["mailpit_auth"]
    ):
        return [f"{only} is not a case of the {group} group"]
    errors = check_sources(targets, root)
    if errors:
        return errors
    fixture, binaries = prepare(root)
    env = os.environ | fixture
    for listing in (True, False):
        output, status = stream(command(targets, only, listing), root, env)
        errors = ([f"cargo test exited with {status}"] if status else []) + (
            verify_listing(output, targets, only)
            if listing
            else verify_output(output, targets, only)
        )
        if errors:
            return errors
    record = group_record(group, only, binaries, root)
    if receipt:
        write_receipt(receipt, record)
    print(
        f"email-qualification: group={group} targets={len(record['cases'])}"
        f" passed={record['passed']} head={record['identity']['head'][:12]}"
        f" tree={record['identity']['tree_sha256'][:12]}"
    )
    return []


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="action", required=True)
    runner = commands.add_parser(
        "run", help="build prerequisites and run one counted group"
    )
    runner.add_argument("group", choices=GROUPS)
    runner.add_argument("--only")
    runner.add_argument("--receipt")
    setup = commands.add_parser(
        "prepare", help="build prerequisites and export them to GITHUB_ENV"
    )
    setup.add_argument("--github-env", action="store_true", required=True)
    forward = commands.add_parser(
        "exec", help="build prerequisites, then exec the given argv unchanged"
    )
    forward.add_argument("argv", nargs=argparse.REMAINDER)
    log = commands.add_parser(
        "verify-log", help="count a captured cargo log without filters"
    )
    log.add_argument("group", choices=GROUPS)
    log.add_argument("log", type=Path)
    log.add_argument("--receipt")
    browser = commands.add_parser(
        "verify-browser",
        help="accept only the exact packaged browser receipts",
    )
    browser.add_argument("case", choices=BROWSER)
    browser.add_argument("log", type=Path)
    browser.add_argument("--sha256", required=True)
    browser.add_argument("--receipt")
    startup = commands.add_parser(
        "start-failure", help="identify the failing dev stack recipe"
    )
    startup.add_argument("log", type=Path)
    load_id = commands.add_parser(
        "load-id", help="compute the load witness source identity"
    )
    load_id.add_argument("kind", choices=["git", "snapshot-sha256"])
    args = parser.parse_args(argv)
    match args.action:
        case "run":
            errors = run(args.group, args.only, args.receipt)
        case "prepare":
            fixture, _ = prepare()
            with open(os.environ["GITHUB_ENV"], "a") as handle:
                handle.writelines(
                    f"{k}={v}\n"
                    for k, v in fixture.items()
                    if k.startswith("PERMESI_")
                )
            errors = []
        case "exec":
            exec_with_fixture(
                args.argv[1:] if args.argv[:1] == ["--"] else args.argv
            )
            errors = []
        case "verify-log":
            errors = check_sources(GROUPS[args.group]) + verify_output(
                args.log.read_text(errors="replace"),
                GROUPS[args.group],
                names=True,
            )
            if not errors and args.receipt:
                write_receipt(
                    args.receipt, group_record(args.group, None, (), ROOT)
                )
        case "load-id":
            try:
                print(load_identity(ROOT, args.kind))
            except (
                ValueError,
                OSError,
                subprocess.CalledProcessError,
            ) as error:
                raise SystemExit(
                    f"Cannot verify load source ({type(error).__name__})"
                ) from None
            errors = []
        case "start-failure":
            with args.log.open(errors="replace") as handle:
                print(
                    json.dumps({"start_recipe": failed_start_recipe(handle)})
                )
            errors = []
        case "verify-browser":
            errors = verify_browser(
                args.case, args.log.read_text(errors="replace"), args.sha256
            )
            if not errors and args.receipt:
                write_receipt(
                    args.receipt,
                    {
                        "case": args.case,
                        "driver_case": BROWSER[args.case][0],
                        "receipt": BROWSER[args.case][1],
                        "stack": STACK,
                        "build_sha256": args.sha256,
                        "identity": identity(ROOT, ()),
                    },
                )
        case unreachable:
            assert_never(unreachable)
    for error in errors:
        print(f"email-qualification: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
