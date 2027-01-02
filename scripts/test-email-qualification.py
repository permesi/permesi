#!/usr/bin/env python3
"""Exercise the mail qualification counts, receipts and workflow contract with
synthetic inputs.

Nothing here starts real cargo, Podman, a browser or a network connection; the
`exec` path runs
the helper against a fake `cargo` that only records argv and environment. The
libtest samples
below were captured from a real throwaway Cargo test target (see `MINI_*`); the
workflow checks
read the real checked-in files and then apply negative controls to in-memory
copies.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
HELPER = Path(__file__).with_name("email-qualification.py")
SPEC = importlib.util.spec_from_file_location("qualification", HELPER)
Q = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(Q)

LLVM_COV = (
    "cargo llvm-cov --workspace ${targets} --lcov --output-path"
    ' "${PART}.lcov"'
)
SELECT_PART = (
    'targets="$(python3 scripts/workspace-parts.py select "${PART}")"'
)
# The three mail targets ran counted before it, and this selector leaves out
# only them; test-workspace-parts.py proves that.
SELECT_BROAD = (
    'targets="$(python3 scripts/workspace-parts.py select integration)"'
)
BROAD = "cargo test --locked --workspace ${targets} --no-fail-fast"
PREPARE = "email-qualification.py prepare --github-env"
PODMAN_RUNTIME = (
    "      - uses: ./.github/actions/ensure-container-runtime\n"
    "        env:\n          PERMESI_TEST_REQUIRE_PODMAN: '1'\n"
)
CONSUMER = re.compile(r"cargo (?:test|llvm-cov)\b[^\n]*")
HEADER = (
    "     Running tests/mini.rs"
    " (t/debug/build/probe/c30f75bc6122a767/out/mini-c30f75bc6122a767)\n"
)
MINI = ("alpha", "beta", "gamma", "nested_case")
# Real `cargo test -- --nocapture` samples. gamma and the module test print a
# line that looks like
# libtest's summary and cargo's header; threads interleave partial lines with
# libtest's own.
MINI_THREADS = HEADER + """
running 4 tests
partial-no-newlineRunning fake line
stderr line
test result: ok. 99 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
test modular::nested_case ... ok
test gamma ... ok
alpha: selected=1 passed=1
test alpha ... ok
 ...done
test beta ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\
 finished in 0.06s
"""
MINI_THREADS_SPLIT = HEADER + """
running 4 tests
partial-no-newlinestderr line
test result: ok. 99 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
Running fake line
test gamma ... ok
test modular::nested_case ... ok
alpha: selected=1 passed=1
test alpha ... ok
 ...done
test beta ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\
 finished in 0.06s
"""
MINI_SERIAL = HEADER + """
running 4 tests
test alpha ... alpha: selected=1 passed=1
ok
test beta ... partial-no-newline ...done
ok
test gamma ... stderr line
test result: ok. 99 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
ok
test modular::nested_case ... Running fake line
ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\
 finished in 0.09s
"""
MINI_LIST = (
    HEADER
    + "alpha: test\nbeta: test\ngamma: test\nmodular::nested_case: test\n"
)


def job(text, name):
    """The body of one workflow job, found by its two-space header."""
    found = re.search(
        rf"^  {re.escape(name)}:\n(.*?)(?=^  [\w-]+:\n|\Z)", text, re.S | re.M
    )
    return found[1] if found else ""


def jobs(text):
    """Every job of a workflow as (name, body)."""
    body = text.split("\njobs:\n", 1)[-1]
    return [
        (m[1], job(text, m[1]))
        for m in re.finditer(r"^  ([\w-]+):\n", body, re.M)
    ]


def in_order(text, *needles):
    """Each needle exists, in the given order."""
    positions = [text.find(needle) for needle in needles]
    return all(p >= 0 for p in positions) and positions == sorted(positions)


def consumer_errors(label, text):
    """Every step that can execute the mail targets must follow the
    prerequisite build in its job.
    """
    errors = []
    for name, body in jobs(text):
        for line in CONSUMER.finditer(body):
            if any(
                skip in line[0] for skip in ("--no-run", "--version", "--lib")
            ):
                continue
            if body.find(PREPARE) < 0 or body.find(PREPARE) > line.start():
                errors.append(
                    f"{label}:{name} runs `{line[0].strip()}` without the"
                    " same-candidate prerequisites"
                )
            if PODMAN_RUNTIME not in body[: line.start()]:
                errors.append(
                    f"{label}:{name} runs the mail targets without their"
                    " private Podman API"
                )
    return errors


def workflow_errors(test, coverage, recipes, core, others=()):
    """Everything the local contract requires of the workflows and the just
    recipes.
    """
    errors = consumer_errors("test.yml", test) + consumer_errors(
        "coverage.yml", coverage
    )
    forward = 'python3 "{{root}}/scripts/email-qualification.py" exec -- '
    for header, argv in (
        ("test: fmt clippy web-build", "cargo test --workspace"),
        ("coverage:", "cargo llvm-cov --all-features --workspace"),
    ):
        if (
            f"{header}\n  {forward}{argv}\n" not in core
            or f"\n  {argv}\n" in core
        ):
            errors.append(
                f"core.just `{header.split(':')[0]}` must forward exactly"
                f" `{argv}` through the prerequisite helper"
            )
    for label, text in others:
        errors += consumer_errors(label, text)
    browser, integration, unit = (
        job(test, "mail-browser"),
        job(test, "integration"),
        job(test, "test"),
    )
    if (
        "    name: Mail browser\n" not in browser
        or "runs-on: ubuntu-24.04" not in browser
    ):
        errors.append("mail-browser must be the hosted job named Mail browser")
    for needle in (
        "./.github/actions/ensure-browser-runtime",
        "./.github/actions/ensure-container-runtime",
        "node-version: 26",
        "wasm32-unknown-unknown",
        "just@1.60.0",
        "scripts/install-trunk",
        "cargo install --locked --version 8.5.3 cargo-watch",
        "npm ci",
        'verify-browser oidc-prefixed "${log}"',
        'verify-browser reset "${log}"',
        '--receipt "${RUNNER_TEMP}/mail-browser/oidc-prefixed.json"',
        '--receipt "${RUNNER_TEMP}/mail-browser/reset.json"',
    ):
        if needle not in browser:
            errors.append(f"mail-browser lacks {needle}")
    packages = re.search(
        r"(?m)^ +sudo apt-get install -y ([a-z0-9+ -]+)$", browser
    )
    if not packages or "ripgrep" not in packages[1].split():
        errors.append(
            "mail-browser must install ripgrep for the OpenBao readiness probe"
        )
    commands = browser.replace(packages[0], "", 1) if packages else browser
    if (
        browser.count('--sha256 "${PERMESI_WEB_TEST_DIST_SHA256}"') != 2
        or "grep" in commands
    ):
        errors.append(
            "mail-browser must pass the pinned digest and publish only checker"
            " receipts"
        )
    if not in_order(
        browser,
        "test-email-dev-stack origins",
        'just web-build "${MAIL_BROWSER_DIST}"',
        "PERMESI_WEB_TEST_DIST_SHA256=",
        "name: Required prefixed mail browser",
        "name: Required reset mail browser",
    ):
        errors.append(
            "mail-browser must allocate origins, build and hash, then run both"
            " cases"
        )
    if "llvm-cov" in browser:
        errors.append("mail-browser must not be a coverage job")
    tofu = re.findall(r"tofu_version: (\S+)", test)
    if (
        len(tofu) != 2
        or tofu[0] != tofu[1]
        or "tofu_wrapper: false" not in browser
        or (
            "opentofu/setup-opentofu@"
            "a1320f892987e89d278cc92dc5adc984fb93aca4 # v2.0.2"
        )
        not in browser
    ):
        errors.append(
            "mail-browser must use the OpenTofu job's pinned setup action and"
            " version, without the wrapper"
        )
    if not in_order(
        browser,
        "./.github/actions/ensure-container-runtime",
        "opentofu/setup-opentofu@",
        "stage-email-fixture-tools stage-bao",
        "stage-email-fixture-tools stage-providers",
        "stage-email-fixture-tools prove",
        "TF_CLI_CONFIG_FILE=${tools}/tofurc",
        "CHECKPOINT_DISABLE=1",
        '"${tools}/bin" >> "${GITHUB_PATH}"',
        "test-email-dev-stack origins",
        "name: Required prefixed mail browser",
        "name: Required reset mail browser",
    ):
        errors.append(
            "mail-browser must stage OpenBao and OpenTofu offline inputs"
            " before any case"
        )
    if (
        "stage-email-fixture-tools" in test.replace(browser, "")
        or "stage-email-fixture-tools" in coverage
    ):
        errors.append(
            "offline fixture tools must not be staged in broad native or"
            " coverage jobs"
        )
    if (
        not in_order(unit, PREPARE, "--all-features --no-fail-fast")
        or "if: matrix.group == 'permesi'\n        run: python3 scripts/"
        + PREPARE
        not in unit
    ):
        errors.append(
            "the Permesi unit matrix must build the prerequisites before"
            " --all-features"
        )
    if not in_order(
        integration,
        PREPARE,
        "name: Required mail qualification",
        "email-qualification.py run required --receipt",
        SELECT_BROAD,
        BROAD,
    ):
        errors.append(
            "integration must prepare, count the required mail targets, then"
            " run the broad selector"
        )
    for selector in (
        "cargo test --locked ${{ matrix.packages }} --lib --bins\n",
        (
            "cargo test --locked ${{ matrix.packages }} --all-features"
            " --no-fail-fast\n"
        ),
    ):
        if selector not in test:
            errors.append(f"broad selector was weakened: {selector.strip()}")
    outside = test.replace(browser, "")
    if "test-email-dev-stack" in outside or "oidc-prefixed" in outside:
        errors.append("a browser case leaked outside the mail-browser job")
    if (
        coverage.count(LLVM_COV) != 1
        or f"{LLVM_COV} --" in coverage
        or coverage.count(SELECT_PART) != 1
        or "        part: [units, mail, integration]\n" not in coverage
    ):
        errors.append(
            "coverage must run the unfiltered cargo llvm-cov command exactly"
            " once for every part"
        )
    part, joined = job(coverage, "part"), job(coverage, "coverage")
    if "-- '*.profraw'" not in part or "if:" in part.split(
        "name: Verify that no coverage escaped", 1
    )[-1].split("run:", 1)[0]:
        errors.append("every part must look for coverage that escaped")
    if (
        "    name: Coverage\n" not in joined
        or "    needs: [reuse, part]\n" not in joined
        or "    if: ${{ !cancelled() }}\n" not in joined
        or '[[ "${PARTS}" != success ]]' not in joined
        or "workspace-parts.py merge parts coverage.lcov" not in joined
    ):
        errors.append("Coverage must fail without every part")
    reuse = job(coverage, "reuse")
    if (
        "if: github.event_name == 'push' && github.ref =="
        " 'refs/heads/develop'\n" not in reuse
        or not all(
            needle in reuse
            for needle in (
                ".head_sha == $sha",
                '.head_branch == "sandbox"',
                '.event == "push"',
                '.conclusion == "success"',
                '.path == ".github/workflows/build.yml"',
                ".head_repository.full_name == $repository",
            )
        )
    ):
        errors.append(
            "only a successful sandbox push of this commit may supply the"
            " report of develop"
        )
    if not in_order(
        part,
        PREPARE,
        SELECT_PART,
        LLVM_COV,
        "email-qualification.py verify-log required",
        "name: Upload redacted mail coverage receipt",
    ):
        errors.append(
            "coverage must prepare, run llvm-cov, count names and save a"
            " receipt"
        )
    if (
        '--receipt "${RUNNER_TEMP}/email-qualification/coverage.json"'
        not in coverage
        or coverage.count("llvm-cov.log") != 2
    ):
        errors.append(
            "coverage must publish only the checker's receipt, never the"
            " raw log"
        )
    if any(
        word in coverage
        for word in ("mail-browser", "chromium", "oidc-prefixed", "trunk")
    ):
        errors.append("coverage must not run a browser")
    if (
        "codecov/codecov-action" not in coverage
        or "coverallsapp/github-action" not in coverage
    ):
        errors.append("coverage publication was removed")
    for needle in (
        "test-email-mailpit case:",
        "run mailpit ;;",
        "run mailpit --only",
        "test-email-reliability:",
        "run reliability",
        "test-email-fresh-deploy:",
        "run fresh-deploy",
        "test-email-load mode:",
        "scripts/test-email-load",
        'bash "$load" compare',
    ):
        if needle not in recipes:
            errors.append(f"recipes lack {needle}")
    return errors


def section(
    target, passed, failed=0, ignored=0, filtered=0, names=(), status="ok"
):
    """One synthetic `cargo test` target section."""
    lines = [
        f"     Running tests/{target}.rs (target/debug/deps/{target}-1a2b)",
        f"running {passed} tests",
    ]
    lines += [f"test {name} ... ok" for name in names]
    lines.append(
        f"test result: {status}. {passed} passed; {failed} failed; {ignored}"
        f" ignored; 0 measured; {filtered} filtered out; finished in 1.00s"
    )
    return "\n".join(lines) + "\n\n"


def good(targets=Q.GROUPS["required"]):
    return "".join(
        section(t, len(Q.TARGETS[t]), names=Q.TARGETS[t]) for t in targets
    )


def listing(targets=Q.GROUPS["required"]):
    return "".join(
        f"     Running tests/{t}.rs (target/debug/deps/{t}-1a2b)\n"
        + "".join(f"{n}: test\n" for n in Q.TARGETS[t])
        for t in targets
    )


class Counts(unittest.TestCase):
    def test_contract_has_twenty_cases(self):
        self.assertEqual([len(v) for v in Q.TARGETS.values()], [3, 15, 2])

    def test_exact_counts_pass_and_names_match(self):
        self.assertEqual(
            Q.verify_output(good(), Q.GROUPS["required"], names=True), []
        )

    def test_a_missing_target_is_a_failure(self):
        self.assertTrue(
            Q.verify_output(
                good(("mailpit_auth", "email_reliability")),
                Q.GROUPS["required"],
            )
        )

    def test_short_ignored_failed_filtered_and_repeated_runs_fail(self):
        n = len(Q.TARGETS["email_reliability"])
        for bad in (
            section("email_reliability", n - 1, filtered=1),
            section("email_reliability", n - 1, ignored=1),
            section("email_reliability", n - 1, failed=1, status="FAILED"),
            section("email_reliability", n, filtered=1),
            section("email_reliability", 0),
        ):
            self.assertTrue(Q.verify_output(bad, ("email_reliability",)), bad)
        twice = good(("email_reliability",)) * 2
        self.assertTrue(Q.verify_output(twice, ("email_reliability",)))

    def test_one_case_run_requires_two_filtered_and_one_passed(self):
        single = section("mailpit_auth", 1, filtered=2)
        self.assertEqual(
            Q.verify_output(single, ("mailpit_auth",), only="mailpit_reset"),
            [],
        )
        self.assertTrue(
            Q.verify_output(
                section("mailpit_auth", 0, filtered=3),
                ("mailpit_auth",),
                only="mailpit_reset",
            )
        )

    def test_log_names_must_equal_the_contract(self):
        names = Q.TARGETS["mailpit_auth"][:2] + ("other",)
        text = section("mailpit_auth", 3, names=names)
        self.assertTrue(Q.verify_output(text, ("mailpit_auth",), names=True))

    def test_other_targets_and_unit_tests_are_not_counted(self):
        noise = (
            "     Running unittests src/lib.rs (x)\ntest result: ok. 9 passed;"
            " 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        )
        self.assertEqual(
            Q.verify_output(noise + good(), Q.GROUPS["required"]), []
        )

    def test_command_is_the_documented_counted_invocation(self):
        self.assertEqual(
            " ".join(Q.command(Q.GROUPS["required"])),
            "cargo test --locked -p permesi --test mailpit_auth --test"
            " email_reliability --test email_fresh_deploy -- --nocapture",
        )
        self.assertEqual(
            " ".join(Q.command(("mailpit_auth",), "mailpit_reset")),
            "cargo test --locked -p permesi --test mailpit_auth mailpit_reset"
            " -- --exact --nocapture",
        )
        self.assertEqual(
            " ".join(Q.command(("mailpit_auth",), listing=True)),
            "cargo test --locked -p permesi --test mailpit_auth -- --list"
            " --format terse",
        )


class RealLibtest(unittest.TestCase):
    """Samples captured from a real mini Cargo target must never be falsely
    rejected or accepted.
    """

    def check(self, output, **kwargs):
        with mock.patch.dict(Q.TARGETS, {"mini": MINI}):
            return Q.verify_output(output, ("mini",), **kwargs)

    def test_interleaved_output_with_look_alike_lines_keeps_the_real_summary(
        self,
    ):
        for sample in (MINI_THREADS, MINI_THREADS_SPLIT, MINI_SERIAL):
            self.assertEqual(self.check(sample), [], sample)

    def test_names_come_from_clean_lines_only_when_threads_leave_them_intact(
        self,
    ):
        self.assertEqual(self.check(MINI_THREADS, names=True), [])
        self.assertEqual(self.check(MINI_THREADS_SPLIT, names=True), [])
        # Serial --nocapture splits "test X ... <output>" from "ok": names need
        # the --list pass.
        self.assertTrue(self.check(MINI_SERIAL, names=True))

    def test_a_forged_short_summary_is_still_a_failure(self):
        short = MINI_THREADS.replace(
            "4 passed; 0 failed", "3 passed; 1 failed"
        )
        self.assertTrue(self.check(short))

    def test_list_names_are_module_stripped_and_exact(self):
        with mock.patch.dict(Q.TARGETS, {"mini": MINI}):
            self.assertEqual(Q.verify_listing(MINI_LIST, ("mini",)), [])
            self.assertTrue(
                Q.verify_listing(
                    MINI_LIST.replace("beta: test\n", ""), ("mini",)
                )
            )
            self.assertTrue(
                Q.verify_listing(MINI_LIST + "extra: test\n", ("mini",))
            )
            self.assertTrue(
                Q.verify_listing(MINI_LIST + "beta: test\n", ("mini",))
            )
            self.assertTrue(Q.verify_listing("", ("mini",)))
            self.assertEqual(
                Q.verify_listing(
                    HEADER + "alpha: test\n", ("mini",), only="alpha"
                ),
                [],
            )


class Sources(unittest.TestCase):
    def tree(self, files):
        base = Path(tempfile.mkdtemp(prefix="qualification-test-"))
        self.addCleanup(
            lambda: __import__("shutil").rmtree(base, ignore_errors=True)
        )
        for name, text in files.items():
            path = base / Q.TESTS / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return base

    def test_enabled_tests_in_the_target_and_its_directory_count(self):
        root = self.tree({
            "email_fresh_deploy.rs": (
                "#[tokio::test]\n/// doc\nasync fn"
                " fresh_deploy_restarts_and_delivers_original() {}\nasync fn"
                " helper() {}\n"
            ),
            "email_fresh_deploy/more.rs": (
                "#[test]\npub(super) fn fresh_deploy_refuses_invalid_inputs()"
                " {}\n"
            ),
        })
        self.assertEqual(Q.check_sources(("email_fresh_deploy",), root), [])

    def test_ignored_missing_extra_and_absent_targets_fail(self):
        ignored = self.tree({
            "email_fresh_deploy.rs": (
                "#[test]\n#[ignore]\nfn"
                " fresh_deploy_restarts_and_delivers_original()"
                " {}\n#[test]\nfn fresh_deploy_refuses_invalid_inputs() {}\n"
            )
        })
        self.assertTrue(Q.check_sources(("email_fresh_deploy",), ignored))
        extra = self.tree({
            "email_fresh_deploy.rs": (
                "#[test]\nfn fresh_deploy_restarts_and_delivers_original()"
                " {}\n#[test]\nfn fresh_deploy_refuses_invalid_inputs()"
                " {}\n#[test]\nfn unlisted() {}\n"
            )
        })
        self.assertEqual(
            len(Q.check_sources(("email_fresh_deploy",), extra)), 1
        )
        self.assertEqual(
            len(Q.check_sources(("email_fresh_deploy",), self.tree({}))), 2
        )


class Browser(unittest.TestCase):
    SHA = "a" * 64

    def test_missing_rg_stops_before_creating_the_stack(self):
        with tempfile.TemporaryDirectory() as path:
            for tool in (
                "cargo-watch",
                "certutil",
                "chromium",
                "curl",
                "git",
                "ip",
                "jq",
                "node",
                "openssl",
                "podman",
                "rsync",
                "socat",
                "ss",
                "tmux",
                "unshare",
            ):
                (Path(path) / tool).symlink_to("/bin/false")
            result = subprocess.run(
                [
                    "/bin/bash",
                    ROOT / "scripts/test-email-dev-stack",
                    "oidc-prefixed",
                ],
                env={"PATH": path},
                text=True,
                capture_output=True,
            )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(
            result.stderr.strip(), "Missing fixture prerequisite: rg"
        )

    def log(self, case, **changes):
        driver_case, fields = Q.BROWSER[case]
        receipt = {"case": driver_case, **fields, **changes}
        return "\n".join(json.dumps(r) for r in (
            {"build_sha256": self.SHA}, receipt, {"case": case, **Q.STACK}))

    def test_exact_receipts_pass(self):
        for case in Q.BROWSER:
            self.assertEqual(
                Q.verify_browser(case, self.log(case), self.SHA), []
            )

    def test_wrong_counts_egress_types_and_identity_fail(self):
        for case in Q.BROWSER:
            for change in (
                {"externalAttempts": 1},
                {"blockedNegative": 0},
                {"blockedNegative": 2},
                {"passed": True},
                {"packagedAliasChecks": 0},
            ):
                self.assertTrue(
                    Q.verify_browser(case, self.log(case, **change), self.SHA),
                    change,
                )
            self.assertTrue(Q.verify_browser(case, self.log(case), "b" * 64))
            self.assertTrue(
                Q.verify_browser(
                    case, self.log(case) + "\n" + self.log(case), self.SHA
                )
            )
        prefixed = Q.verify_browser(
            "oidc-prefixed",
            self.log("oidc-prefixed", verifyBeforeClick=1),
            self.SHA,
        )
        self.assertTrue(prefixed)

    def test_the_expected_digest_must_be_a_well_formed_sha256(self):
        for bad in (
            "",
            None,
            "a" * 63,
            "A" * 64,
            "g" * 64,
            "a" * 64 + "\n",
            "sha256:" + "a" * 64,
        ):
            self.assertTrue(
                Q.verify_browser("reset", self.log("reset"), bad), bad
            )

    def test_missing_driver_stack_or_build_record_fails(self):
        lines = self.log("reset").splitlines()
        for index in range(3):
            partial = "\n".join(lines[:index] + lines[index + 1:])
            self.assertTrue(
                Q.verify_browser("reset", partial, self.SHA), index
            )
        failed = self.log("reset").replace(
            '"cleanup": true', '"cleanup": false'
        )
        self.assertTrue(Q.verify_browser("reset", failed, self.SHA))

    def test_receipt_holds_only_whitelisted_verified_fields(self):
        directory = Path(tempfile.mkdtemp(prefix="qualification-browser-"))
        self.addCleanup(
            lambda: __import__("shutil").rmtree(directory, ignore_errors=True)
        )
        log = directory / "case.log"
        log.write_text(
            self.log("reset", secret="LEAK-MARKER", callbackChecks=9)
            + "\nLEAK-MARKER not json\n"
        )
        receipt = directory / "r.json"
        with mock.patch.object(
            Q,
            "identity",
            return_value={"head": "h", "tree_sha256": "t", "binaries": {}},
        ), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(
                Q.main([
                    "verify-browser",
                    "reset",
                    str(log),
                    "--sha256",
                    self.SHA,
                    "--receipt",
                    str(receipt),
                ]),
                0,
            )
            self.assertNotIn("LEAK-MARKER", receipt.read_text())
            self.assertEqual(
                set(json.loads(receipt.read_text())),
                {
                    "case",
                    "driver_case",
                    "receipt",
                    "stack",
                    "build_sha256",
                    "identity",
                },
            )
            failing = directory / "bad.json"
            log.write_text(self.log("reset", externalAttempts=1))
            self.assertEqual(
                Q.main([
                    "verify-browser",
                    "reset",
                    str(log),
                    "--sha256",
                    self.SHA,
                    "--receipt",
                    str(failing),
                ]),
                1,
            )
            self.assertFalse(failing.exists())


class Receipts(unittest.TestCase):
    def test_coverage_receipt_names_counts_and_identity_without_log_text(self):
        directory = Path(tempfile.mkdtemp(prefix="qualification-coverage-"))
        self.addCleanup(
            lambda: __import__("shutil").rmtree(directory, ignore_errors=True)
        )
        log, receipt = directory / "llvm-cov.log", directory / "coverage.json"
        log.write_text("LEAK-MARKER\n" + good())
        with mock.patch.object(
            Q, "check_sources", return_value=[]
        ), mock.patch.object(
            Q,
            "identity",
            return_value={"head": "h", "tree_sha256": "t", "binaries": {}},
        ), contextlib.redirect_stderr(
            io.StringIO()
        ):
            self.assertEqual(
                Q.main([
                    "verify-log",
                    "required",
                    str(log),
                    "--receipt",
                    str(receipt),
                ]),
                0,
            )
            record = json.loads(receipt.read_text())
            self.assertNotIn("LEAK-MARKER", receipt.read_text())
            self.assertEqual(record["passed"], 20)
            self.assertEqual(
                record["cases"]["mailpit_auth"],
                {"count": 3, "names": sorted(Q.TARGETS["mailpit_auth"])},
            )
            receipt.unlink()
            log.write_text(good(("mailpit_auth", "email_reliability")))
            self.assertEqual(
                Q.main([
                    "verify-log",
                    "required",
                    str(log),
                    "--receipt",
                    str(receipt),
                ]),
                1,
            )
            self.assertFalse(receipt.exists())


class Run(unittest.TestCase):
    def execute(self, outputs, root=None):
        """Run the `required` group with stream() answering the --list pass,
        then the counted run.
        """
        directory = Path(tempfile.mkdtemp(prefix="qualification-receipt-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        receipt = directory / "r.json"
        with mock.patch.object(
            Q, "check_sources", return_value=[]
        ), mock.patch.object(
            Q, "prepare", return_value=({}, ())
        ), mock.patch.object(
            Q,
            "identity",
            return_value={"head": "h" * 40, "tree_sha256": "t" * 64},
        ), mock.patch.object(
            Q, "stream", side_effect=outputs
        ) as stream, contextlib.redirect_stdout(
            io.StringIO()
        ):
            errors = Q.run("required", receipt=receipt)
        return errors, receipt, stream.call_count

    def test_counted_success_lists_first_then_writes_a_named_receipt(self):
        errors, receipt, calls = self.execute([(listing(), 0), (good(), 0)])
        self.assertEqual((errors, calls), ([], 2))
        record = json.loads(receipt.read_text())
        self.assertEqual(record["passed"], 20)
        self.assertEqual(
            record["cases"]["email_fresh_deploy"]["names"],
            sorted(Q.TARGETS["email_fresh_deploy"]),
        )

    def test_a_wrong_list_stops_before_the_run(self):
        short = listing().replace("outage_signup: test\n", "")
        errors, receipt, calls = self.execute([(short, 0)])
        self.assertTrue(errors)
        self.assertEqual(calls, 1)
        self.assertFalse(receipt.exists())

    def test_failure_or_missing_counts_write_no_receipt(self):
        for outputs in (
            [(listing(), 0), (good(), 101)],
            [(listing(), 0), ("", 0)],
            [(listing(), 0), (good(("mailpit_auth",)), 0)],
            [(listing(), 1)],
        ):
            errors, receipt, _ = self.execute(outputs)
            self.assertTrue(errors)
            self.assertFalse(receipt.exists())

    def test_unknown_single_case_is_refused_before_any_build(self):
        with mock.patch.object(Q, "prepare", side_effect=AssertionError):
            self.assertTrue(Q.run("reliability", only="outage_signup"))
            self.assertTrue(Q.run("mailpit", only="signup"))

    def test_prepare_exports_the_runner_and_no_owned_journal(self):
        with mock.patch.object(Q.subprocess, "run"), mock.patch.object(
            Q.os, "access", return_value=True
        ):
            fixture, binaries = Q.prepare()
        self.assertEqual(
            set(fixture), {"CARGO_TARGET_DIR", "PERMESI_MAILPIT_SCENARIO_BIN"}
        )
        self.assertEqual(
            [b.name for b in binaries], ["permesi-oauth-scenario", "genesis"]
        )


FAKE_CARGO = """#!/usr/bin/env bash
if [[ "$1" == build ]]; then
  [[ -z "${FAKE_BUILD_EXIT:-}" ]] || exit "$FAKE_BUILD_EXIT"
  [[ -z "${FAKE_NO_BINARIES:-}" ]] || exit 0
  mkdir -p "$CARGO_TARGET_DIR/debug"
  for name in genesis permesi-oauth-scenario; do
    printf '#!/bin/sh\\n' > "$CARGO_TARGET_DIR/debug/$name"; chmod +x\
 "$CARGO_TARGET_DIR/debug/$name"
  done
  exit 0
fi
{ printf 'argv:%s\\n' "$@"; printf 'runner:%s\\n'\
 "${PERMESI_MAILPIT_SCENARIO_BIN:-}"; printf 'target:%s\\n'\
 "${CARGO_TARGET_DIR:-}"; } > "$FAKE_LOG"
exit "${FAKE_EXIT:-0}"
"""


class Exec(unittest.TestCase):
    """The broad local recipes: real helper process, fake cargo that records
    argv and environment.
    """

    def invoke(self, *argv, **env):
        directory = Path(
            tempfile.mkdtemp(prefix="qualification-exec-")
        ).resolve()
        self.addCleanup(
            lambda: __import__("shutil").rmtree(directory, ignore_errors=True)
        )
        (directory / "bin").mkdir()
        cargo = directory / "bin" / "cargo"
        cargo.write_text(FAKE_CARGO)
        cargo.chmod(0o755)
        environment = {
            **os.environ,
            "PATH": f"{directory / 'bin'}:{os.environ['PATH']}",
            "CARGO_TARGET_DIR": str(directory / "target"),
            "FAKE_LOG": str(directory / "log"),
            **env,
        }
        done = subprocess.run(
            [sys.executable, "-I", str(HELPER), "exec", "--", *argv],
            env=environment,
            cwd=directory,
            capture_output=True,
            text=True,
        )
        log = directory / "log"
        return (
            done,
            (log.read_text().splitlines() if log.exists() else None),
            directory,
        )

    def test_exec_preserves_argv_and_exports_the_fresh_runner(self):
        for argv in (
            ("cargo", "test", "--workspace"),
            ("cargo", "llvm-cov", "--all-features", "--workspace"),
        ):
            done, log, directory = self.invoke(
                *argv, PERMESI_MAILPIT_SCENARIO_BIN="/stale/runner"
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(
                log,
                [f"argv:{a}" for a in argv[1:]]
                + [
                    (
                        "runner:"
                        f"{directory / 'target/debug/permesi-oauth-scenario'}"
                    ),
                    f"target:{directory / 'target'}",
                ],
            )

    def test_the_exit_status_of_the_forwarded_command_is_the_exit_status(self):
        for status in (0, 1, 101):
            done, _, _ = self.invoke(
                "cargo", "test", "--workspace", FAKE_EXIT=str(status)
            )
            self.assertEqual(done.returncode, status)

    def test_a_failed_or_incomplete_build_never_reaches_the_command(self):
        failed, log, _ = self.invoke(
            "cargo", "test", "--workspace", FAKE_BUILD_EXIT="3"
        )
        self.assertEqual((failed.returncode, log), (3, None))
        missing, log, _ = self.invoke(
            "cargo", "test", "--workspace", FAKE_NO_BINARIES="1"
        )
        self.assertNotEqual(missing.returncode, 0)
        self.assertIsNone(log)
        self.assertIn("were not built", missing.stderr)

    def test_arguments_are_never_interpreted_by_a_shell(self):
        done, log, directory = self.invoke(
            "cargo", "test", "a b;$(touch hit)", "*"
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            log[:3], ["argv:test", "argv:a b;$(touch hit)", "argv:*"]
        )
        self.assertFalse((directory / "hit").exists())

    def test_a_missing_command_or_empty_argv_is_a_failure(self):
        for argv in ((["definitely-missing-command"]), []):
            done, log, _ = self.invoke(*argv)
            self.assertNotEqual(done.returncode, 0)
            self.assertIsNone(log)


STAGE = ROOT / "scripts/stage-email-fixture-tools"
LOCK = ROOT / "openbao/contrib/opentofu/.terraform.lock.hcl"
BAO_PIN = "5c89a3f9548bcde54f33f2c55b7eb378814d100c63a7ce8f332ba9330f9ec04a"
LOCKED = ("registry.opentofu.org/hashicorp/random/3.9.1/linux_amd64",
          "registry.opentofu.org/hashicorp/vault/5.6.0/linux_amd64")
FAKE_DOCKER = """#!/usr/bin/env bash
printf '%s\\n' "$@" > @DIR@/docker.argv
cat @DIR@/bao.bytes
"""
# Fault switches are files in the owned directory, never inherited environment:
# the staging
# script runs tofu under `env -i`, so an environment switch could not reach it
# anyway.
FAKE_TOFU = """#!/usr/bin/env bash
keys="$(env | sed 's/=.*//' | grep -v -x -e PWD -e SHLVL -e _ -e OLDPWD |\
 sort | tr '\\n' ' ')"
config="$(tr '\\n' ' ' < "${TF_CLI_CONFIG_FILE:-/dev/null}")"
printf 'keys=%shome=%s cfg=%s text=%s\\n' "$keys" "${HOME:-}"\
 "${TF_CLI_CONFIG_FILE:-}" "$config" >> @DIR@/tofu.log
[[ "$1" == init && ! -e @DIR@/fault.exit ]] || exit 2
if grep -q 'filesystem_mirror' "$TF_CLI_CONFIG_FILE"; then
  mirror="$(sed -n 's/^ *path *= *"\\(.*\\)"$/\\1/p' "$TF_CLI_CONFIG_FILE")"
  for p in @LOCKED@; do [[ -d "$mirror/$p" ]] || exit 3; done
  mkdir -p .terraform && cp -a "$mirror" .terraform/providers
else
  for p in @LOCKED@ $(cat @DIR@/fault.extra 2>/dev/null); do mkdir -p\
 ".terraform/providers/$p"; done
  [[ ! -e @DIR@/fault.link ]] || ln -s /etc .terraform/providers/link
fi
"""
FAKE_UNSHARE = """#!/usr/bin/env bash
printf '%s\\n' "$1" > @DIR@/unshare.flags
shift
exec "$@"
"""
ALLOWED_ENV = "CHECKPOINT_DISABLE HOME PATH TF_CLI_CONFIG_FILE "
HOSTILE_ENV = {
    "TF_TOKEN_registry_opentofu_org": "LEAK",
    "TF_CLI_ARGS": "-plugin-dir=/evil",
    "TF_CLI_ARGS_init": "-evil",
    "TF_CLI_CONFIG_FILE": "/evil/config",
    "TF_DATA_DIR": "/evil/data",
    "TF_PLUGIN_CACHE_DIR": "/evil/cache",
    "TF_LOG": "TRACE",
    "HTTPS_PROXY": "http://evil:3128",
    "HTTP_PROXY": "http://evil:3128",
    "SSL_CERT_FILE": "/evil/ca",
    "SSL_CERT_DIR": "/evil/certs",
    "VAULT_TOKEN": "LEAK",
    "BAO_TOKEN": "LEAK",
}


class StageTools(unittest.TestCase):
    """The offline OpenBao/OpenTofu staging, with fake engine, tofu and unshare
    around the real script.
    """

    BAO = "#!/bin/sh\necho fake-bao\n"

    def setUp(self):
        self.dir = Path(
            tempfile.mkdtemp(prefix="qualification-stage-")
        ).resolve()
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        module = self.dir / "repo/openbao/contrib/opentofu"
        module.mkdir(parents=True)
        (self.dir / "repo/scripts").mkdir()
        shutil.copy(LOCK, module / ".terraform.lock.hcl")
        (module / "main.tf").write_text("# fixture\n")
        (module / "terraform.tfvars").write_text('local_secret = "x"\n')
        script = STAGE.read_text()
        self.assertEqual(script.count(f"bao_sha256={BAO_PIN}\n"), 1)
        # Only the pin differs from the real script: the fake image cannot
        # carry the real binary.
        pinned = script.replace(
            BAO_PIN, hashlib.sha256(self.BAO.encode()).hexdigest()
        )
        (self.dir / "repo/scripts/stage-email-fixture-tools").write_text(
            pinned
        )
        git = ["git", "-C", str(self.dir / "repo")]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run(
            [
                *git,
                "add",
                "scripts",
                "openbao/contrib/opentofu/main.tf",
                "openbao/contrib/opentofu/.terraform.lock.hcl",
            ],
            check=True,
        )
        (self.dir / "bao.bytes").write_text(self.BAO)
        (self.dir / "bin").mkdir()
        for name, text in (
            ("docker", FAKE_DOCKER),
            ("tofu", FAKE_TOFU),
            ("unshare", FAKE_UNSHARE),
        ):
            path = self.dir / "bin" / name
            path.write_text(
                text.replace("@DIR@", str(self.dir)).replace(
                    "@LOCKED@", " ".join(LOCKED)
                )
            )
            path.chmod(0o755)

    def stage(self, action, dest=None, **env):
        environment = {
            **os.environ,
            "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}",
            "CONTAINER_TOOL": "docker",
            **env,
        }
        return subprocess.run(
            [
                "bash",
                str(self.dir / "repo/scripts/stage-email-fixture-tools"),
                action,
                str(dest or self.dir / "tools"),
            ],
            env=environment,
            capture_output=True,
            text=True,
        )

    def fault(self, name, text="1"):
        (self.dir / f"fault.{name}").write_text(text)

    def test_bao_comes_from_the_fixture_image_and_is_owned_by_the_caller(self):
        done = self.stage("stage-bao")
        self.assertEqual(done.returncode, 0, done.stderr)
        binary = self.dir / "tools/bin/bao"
        self.assertEqual(
            (
                binary.read_text(),
                binary.stat().st_mode & 0o777,
                binary.stat().st_uid,
            ),
            (self.BAO, 0o700, os.getuid()),
        )
        argv = (self.dir / "docker.argv").read_text().split()
        self.assertEqual(
            argv,
            [
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "--entrypoint",
                "cat",
                "docker.io/openbao/openbao:2.7.4",
                "/usr/bin/bao",
            ],
        )

    def test_a_wrong_binary_engine_directory_or_reuse_is_refused(self):
        (self.dir / "bao.bytes").write_text("tampered")
        tampered = self.stage("stage-bao")
        self.assertNotEqual(tampered.returncode, 0)
        self.assertIn("pinned digest", tampered.stderr)
        self.assertFalse((self.dir / "tools/bin").exists())
        (self.dir / "bao.bytes").write_text(self.BAO)
        self.assertNotEqual(
            self.stage("stage-bao", CONTAINER_TOOL="sh").returncode, 0
        )
        for bad in ("relative", "/tmp/a b", "/tmp/../x", "/tmp/\\$HOME"):
            self.assertNotEqual(
                self.stage("stage-bao", dest=bad).returncode, 0, bad
            )
        self.assertEqual(self.stage("stage-bao").returncode, 0)
        self.assertNotEqual(self.stage("stage-bao").returncode, 0)
        loose = self.dir / "loose"
        loose.mkdir(mode=0o755)
        loose.chmod(0o755)
        self.assertNotEqual(self.stage("stage-bao", dest=loose).returncode, 0)

    def test_provider_config_uses_only_the_locked_mirror(self):
        done = self.stage("stage-providers")
        self.assertEqual(done.returncode, 0, done.stderr)
        tools = self.dir / "tools"
        self.assertEqual(
            sorted(p.name for p in tools.iterdir()), ["providers", "tofurc"]
        )
        self.assertEqual(
            (tools / "tofurc").read_text(),
            'provider_installation {\n  filesystem_mirror {\n    path    ='
            f' "{tools}/providers"\n    include ='
            ' ["registry.opentofu.org/hashicorp/random",'
            ' "registry.opentofu.org/hashicorp/vault"]\n  }\n}\n',
        )
        self.assertTrue(
            all((tools / "providers" / p).is_dir() for p in LOCKED)
        )

    def test_the_online_install_inherits_no_home_config_tokens_proxies_or_cas(
        self,
    ):
        hostile = self.dir / "hostile-home"
        (hostile / ".terraform.d/plugins").mkdir(parents=True)
        for name in (
            ".tofurc",
            ".terraformrc",
            ".terraform.d/credentials.tfrc.json",
        ):
            (hostile / name).write_text(
                "provider_installation { network_mirror { url ="
                " \"https://evil/\" } }\n"
            )
        done = self.stage("stage-providers", HOME=str(hostile), **HOSTILE_ENV)
        self.assertEqual(done.returncode, 0, done.stderr)
        tools = self.dir / "tools"
        log = (self.dir / "tofu.log").read_text()
        self.assertEqual(len(log.splitlines()), 1)
        self.assertTrue(
            log.startswith(f"keys={ALLOWED_ENV}home={tools}/scratch."), log
        )
        self.assertNotIn("evil", log.replace("direct {", ""))
        self.assertNotIn("LEAK", log)
        self.assertIn(
            "text=provider_installation {   direct {     include ="
            " [\"registry.opentofu.org/hashicorp/random\","
            " \"registry.opentofu.org/hashicorp/vault\"]   } }",
            log,
        )
        self.assertNotIn("direct", (tools / "tofurc").read_text())
        self.assertEqual(
            sorted(p.name for p in tools.iterdir()), ["providers", "tofurc"]
        )

    def test_extra_versions_links_or_a_failed_install_stage_nothing(self):
        for name, text in (
            (
                "extra",
                "registry.opentofu.org/hashicorp/random/3.9.0/linux_amd64",
            ),
            ("link", "1"),
            ("exit", "1"),
        ):
            self.fault(name, text)
            done = self.stage("stage-providers")
            self.assertNotEqual(done.returncode, 0, name)
            self.assertEqual(
                sorted(p.name for p in (self.dir / "tools").iterdir()),
                [],
                name,
            )
            (self.dir / f"fault.{name}").unlink()
        self.assertEqual(self.stage("stage-providers").returncode, 0)
        self.assertNotEqual(self.stage("stage-providers").returncode, 0)

    def test_prove_uses_the_offline_mirror_and_allowlisted_environment(self):
        self.assertNotEqual(self.stage("prove").returncode, 0)
        self.assertEqual(self.stage("stage-providers").returncode, 0)
        (self.dir / "tofu.log").unlink()
        done = self.stage("prove", HOME=str(self.dir), **HOSTILE_ENV)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((self.dir / "unshare.flags").read_text(), "-Urn\n")
        log = (self.dir / "tofu.log").read_text()
        self.assertTrue(
            log.startswith(
                f"keys={ALLOWED_ENV}home={self.dir}/tools/scratch."
            ),
            log,
        )
        self.assertIn(f"cfg={self.dir}/tools/tofurc ", log)
        self.assertNotIn("LEAK", log)
        shutil.rmtree(self.dir / "tools/providers" / LOCKED[1])
        self.assertNotEqual(self.stage("prove").returncode, 0)


class PackageIdentity(unittest.TestCase):
    """A package run can use only its freshly built oracle and its recorded
    engine objects.
    """

    script = (ROOT / "scripts/test-email-fresh-package").read_text()

    def test_alternate_cargo_target_uses_the_emitted_oracle(self):
        build = (
            self.script.split("# The ordinary recipes", 1)[1]
            .split("\n", 1)[1]
            .split("built=$(identity", 1)[0]
        )
        with tempfile.TemporaryDirectory() as root:
            stale = Path(root) / "target/debug/permesi-oauth-scenario"
            fresh = Path(root) / "alternate/debug/permesi-oauth-scenario"
            for file in (stale, fresh):
                file.parent.mkdir(parents=True)
                file.touch(mode=0o700)
            artifact = {
                "reason": "compiler-artifact",
                "target": {"kind": ["bin"], "name": fresh.name},
                "executable": str(fresh),
            }
            env = {
                "PATH": os.defpath,
                "root": root,
                "fresh": str(fresh),
                "artifact": json.dumps(artifact),
            }
            prelude = (
                'set -eu -o pipefail\njust() { :; }\ncargo() { echo'
                ' "$artifact"; }\ndie() { exit 2; }\n'
            )
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    prelude + build + '[[ "$runner" == "$fresh" ]]',
                ],
                env=env,
            )
            self.assertEqual(result.returncode, 0)

    def test_teardown_requires_ids_and_accounts_for_removed_containers(self):
        release = re.search(
            r"^release_resources\(\) \{.*?^\}$", self.script, re.M | re.S
        ).group()
        prelude = """
set -eu
LABEL=label run_id=run net=network NET_ID= cleanup_failed=0
a=$(printf %064d 1) b=$(printf %064d 2) other=$(printf %064d 3)
CREATED=("db=$a" "genesis=$b")
REMOVED=() CLEAN_NOTES=() CLEAN_REMAINING=() OWNED_VOLUMES=()\
 CLEAN_UNRESOLVED=()
list_run_containers() { LISTED_IDS=("$a" "$b" "$other"); }
owner_label() { echo run; }
track_volumes() { :; }
object_rc() { if [[ $1 == network ]]; then echo 0; else echo 1; fi; }
pm() {
  if [[ "$1 $2" == 'network inspect' ]]; then echo "$other|run"
  elif [[ $1 == rm || "$1 $2" == 'network rm' ]]; then echo "${!#}"\
 >>"$mutations"; fi
}
"""
        with tempfile.TemporaryDirectory() as scratch:
            changes = Path(scratch) / "mutations"
            result = subprocess.run(
                [
                    "bash",
                    "-c",
                    prelude
                    + release
                    + '\nrelease_resources\nprintf "%s\\n" "${REMOVED[@]}"',
                ],
                env={"PATH": os.defpath, "mutations": str(changes)},
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            a, b = (str(i).zfill(64) for i in [1, 2])
            self.assertCountEqual(changes.read_text().splitlines(), [a, b])
            self.assertCountEqual(
                result.stdout.splitlines(), [f"db={a}", f"genesis={b}"]
            )


class FreshPackage(unittest.TestCase):
    """Run the package harness's shell helpers with isolated, synthetic inputs.
    """

    script = (ROOT / "scripts/test-email-fresh-package").read_text()

    def helper(self, name):
        return re.search(
            rf"^{name}\(\) \{{.*?^\}}$", self.script, re.M | re.S
        ).group()

    def test_package_refusal_requires_distinct_tls_failures_in_phase(self):
        job = "11111111-1111-4111-8111-111111111111"
        attempts = [
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ]

        def event(job_id, attempt, outcome="smtp_tls_failure"):
            return (
                f'WARN email delivery attempt, job_id: {job_id}, attempt_id:'
                f' {attempt}, outcome: "{outcome}"'
            )

        current = [event(job, attempt) for attempt in attempts]
        prelude = """
set -eu -o pipefail
declare -A OWNED=([permesi]=candidate)
die() { exit 2; }
owner_sql() { if [[ $(cat) == *'SELECT count('* ]]; then echo 1; else echo\
 "$JOB"; fi; }
pm() {
  [[ "$*" == "logs --since phase-start candidate" ]] || { printf '%s\n'\
 "$PREVIOUS"; return; }
  printf '%s\n' "$CURRENT"
}
"""
        for events, expected in [
            ([], False),
            ([event(attempts[0], attempt) for attempt in attempts], False),
            ([current[0], event(job, attempts[1], "smtp_operational")], False),
            ([current[0], current[0]], False),
            (current, True),
        ]:
            with self.subTest(events=events):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        prelude
                        + self.helper("tls_failures_at_least")
                        + "\ntls_failures_at_least recipient 2 phase-start",
                    ],
                    env={
                        "PATH": os.defpath,
                        "JOB": job,
                        "PREVIOUS": "\n".join(current),
                        "CURRENT": "\n".join(events),
                    },
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    result.returncode, 0 if expected else 1, result.stderr
                )

    def test_tofu_keeps_only_the_validated_provider_config(self):
        command = """
set -eu
tofu_work=$PWD scratch=$PWD bao_addr=test operator_token=test
permesi_owner_pw=test1 genesis_owner_pw=test2
tofu() { [[ $TF_CLI_CONFIG_FILE == /fixture/provider.rc && ! -v TF_CLI_ARGS\
 && ! -v TF_LOG ]]; }
"""
        subprocess.run(
            [
                "bash",
                "-c",
                command + self.helper("tofu_run") + "\ntofu_run init",
            ],
            env={
                "PATH": os.defpath,
                "PERMESI_FRESH_PACKAGE_TOFU_CLI_CONFIG": (
                    "/fixture/provider.rc"
                ),
                "TF_CLI_CONFIG_FILE": "/wrong",
                "TF_CLI_ARGS": "-wrong",
                "TF_LOG": "TRACE",
            },
            check=True,
        )

    def test_unrelated_setup_failure_never_proves_a_package_refusal(self):
        prelude = """
set -eu -o pipefail
die() { exit 1; }
pass() { :; }
catalog() { echo unchanged; }
run_snippet() { echo 'unrelated failure' >&2; return 1; }
neg_port=1 neg_admin=fixture
start_service() { :; }
service_alive() { return 1; }
declare -A OWNED=([test]=fixture)
pm() { if [[ $1 == inspect ]]; then echo 'exited 1'; else echo 'unrelated\
 failure'; fi; }
"""
        for helper, call in [
            (
                "refused_bootstrap",
                "refused_bootstrap equal_owner_passwords equal equal admin",
            ),
            (
                "refuses_to_boot",
                "refuses_to_boot permesi test image 'invalid email key'",
            ),
        ]:
            with self.subTest(
                helper=helper
            ), tempfile.TemporaryDirectory() as scratch:
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        prelude + self.helper(helper) + "\n" + call,
                    ],
                    env={"PATH": os.defpath, "scratch": scratch},
                    capture_output=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"unrelated failure", result.stderr)

    def test_shipped_equal_password_case_records_the_database_refusal(self):
        prelude = """
set -eu -o pipefail
neg_port=5432 neg_admin=fixture other_pw=equal
die() { echo "$*" >&2; exit 1; }
pass() { [[ $1 == bootstrap_refuses_equal_owner_passwords ]]; }
catalog() { echo unchanged; }
run_snippet() {
  [[ $3 == "$4" ]] || exit 2
  echo 'Distinct nonempty non-placeholder database owner passwords are\
 required' >&2
  return 1
}
"""
        invocation = re.search(
            r"^refused_bootstrap equal_.*$", self.script, re.M
        ).group()
        with tempfile.TemporaryDirectory() as scratch:
            subprocess.run(
                [
                    "bash",
                    "-c",
                    prelude
                    + self.helper("refused_bootstrap")
                    + "\n"
                    + invocation,
                ],
                env={"PATH": os.defpath, "scratch": scratch},
                check=True,
                capture_output=True,
            )

    def test_recovery_waits_for_job_during_cooldown_before_reading_capture(
        self,
    ):
        phase = self.script.split("stage=relay-restored\n")[1].split(
            "stage=redemption\n"
        )[0]
        prelude = """
set -eu -o pipefail
relay_api=8025 outbox_id=fixture email=fixture verifier_id=fixture
digest=$(printf '%064d' 1)
ready=0
die() { exit 1; }
start_relay() { :; }
# A healthy worker has 45s of relay cooldown left. The oracle's capture\
 poll lasts 25s.
wait_for() { [[ "$2" -ge 45 && $3 == sent_original ]]; ready=1; }
oracle_send() { [[ $ready == 1 && "$1" == "capture 8025" ]]; }
oracle_read() { printf '{"token_sha256":"%s"}\\n' "$digest"; }
owner_sql() { echo "$digest"; }
pass() { [[ $1 == restored_relay_delivers_original_link ]]; }
"""
        subprocess.run(
            ["bash", "-c", prelude + phase], check=True, capture_output=True
        )

    def test_oracle_first_event_survives_a_pipeline(self):
        command = """
set -eu -o pipefail
die() { exit 1; }
fixture() { echo '{"event":"signed_up","email":"fixture"}'; read -r reply; }
runner=bash
ORACLE_ARGV=(-c "$(declare -f fixture); fixture")
"""
        subprocess.run(
            [
                "bash",
                "-c",
                command
                + self.helper("oracle_read")
                + "\n"
                + self.helper("start_oracle")
                + "\nstart_oracle\n"
                + """value=$(oracle_read signed_up | jq -er .email)
[[ $value == fixture ]]
echo quit >&"${ORACLE[1]}"
"""], check=True, timeout=5)

    def test_service_containers_receive_their_own_generated_tls_bundle(self):
        staging = re.findall(
            r"^publish_dir fx-(?:genesis|permesi) .*?$", self.script, re.M
        )
        self.assertEqual(len(staging), 2)
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            for name in (
                "ca.pem",
                "trust.pem",
                "relay-ca.pem",
                "genesis.bundle.pem",
                "permesi.bundle.pem",
            ):
                (base / name).write_text(name)
            subprocess.run(
                [
                    "bash",
                    "-ec",
                    self.helper("publish_dir") + "\n" + "\n".join(staging),
                ],
                env={"PATH": os.defpath, "scratch": scratch},
                check=True,
                capture_output=True,
            )
            for service in ("genesis", "permesi"):
                self.assertEqual(
                    (base / f"fx-{service}/tls.bundle.pem").read_text(),
                    f"{service}.bundle.pem",
                )


class MailpitOwnership(unittest.TestCase):
    """Exercise the Just guard against inspect records for two checkouts and an
    engine failure.
    """

    def test_guard_binds_the_capture_to_this_checkout_and_image_command(self):
        env_args = re.search(
            r'^mailpit_env := "([^"]+)"',
            (ROOT / ".justfile").read_text(),
            re.M,
        )[1].split()
        container = {
            "Id": "1" * 64,
            "Path": "/mailpit",
            "Args": ["/mailpit"],
            "Config": {
                "Labels": {
                    "io.permesi.stack": "dev",
                    "io.permesi.dev-root": str(ROOT),
                },
                "Env": env_args,
                "Cmd": None,
            },
            "ImageName": "docker.io/axllent/mailpit:v1.35.1",
            "NetworkSettings": {"Networks": {"permesi-net": {}}},
            "Mounts": [],
            "HostConfig": {
                "PortBindings": {
                    f"{p}/tcp": [{"HostIp": "127.0.0.1", "HostPort": p}]
                    for p in ("1025", "8025")
                }
            },
        }
        with tempfile.TemporaryDirectory() as scratch:
            tool = Path(scratch) / "podman"
            tool.write_text(
                '#!/bin/sh\ncase "$1 $2" in "container exists") exit'
                ' "$EXISTS";; "container inspect") cat "$INSPECT";; *) exit'
                ' 125;; esac\n'
            )
            tool.chmod(0o700)
            record = Path(scratch) / "inspect"

            def guard(exists=0):
                record.write_text(json.dumps([container]))
                return subprocess.run(
                    [
                        "sh",
                        str(ROOT / ".justfiles/mailpit-guard.sh"),
                        "permesi-mailpit",
                        str(ROOT),
                        container["ImageName"],
                        "permesi-net",
                        *env_args,
                    ],
                    capture_output=True,
                    text=True,
                    env=dict(
                        os.environ,
                        EXISTS=str(exists),
                        INSPECT=str(record),
                        PATH=f"{scratch}:{os.environ['PATH']}",
                    ),
                )

            self.assertNotEqual(guard(125).returncode, 0)
            self.assertEqual(guard(1).stdout.strip(), "absent")
            for args in (["/mailpit"], []):
                with self.subTest(args=args):
                    container["Args"] = args
                    result = guard()
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), container["Id"])
            container["Args"] = ["/mailpit"]
            container["Config"]["Cmd"] = ["/mailpit"]
            self.assertNotEqual(guard().returncode, 0)
            container["Config"]["Cmd"] = None
            container["Args"] = ["--unexpected"]
            self.assertNotEqual(guard().returncode, 0)
            container["Args"] = []
            container["Config"]["Labels"]["io.permesi.dev-root"] += "-other"
            self.assertNotEqual(guard().returncode, 0)
            container["Config"]["Labels"]["io.permesi.dev-root"] = str(ROOT)
            container["Path"] = "/another-command"
            container["Args"] = [container["Path"]]
            self.assertNotEqual(guard().returncode, 0)


class TeardownEvidence(unittest.TestCase):
    def test_private_engine_errors_and_remaining_resources_fail_the_receipt(
        self,
    ):
        with tempfile.TemporaryDirectory() as scratch:
            tool = Path(scratch) / "podman"
            tool.write_text(
                '#!/bin/sh\nif [ "$*" = "$FAIL" ]; then echo hidden >&2; exit'
                ' 125; fi\nif [ "$*" = "$LEFT" ]; then echo remaining; exit 0;'
                ' fi\nif [ "$1" = network ]; then exit 1; fi\n'
            )
            tool.chmod(0o700)
            for command in (
                "",
                "ps -aq",
                "volume ls -q",
                "images -aq",
                "network exists permesi-net",
            ):
                for variable in ("FAIL", "LEFT"):
                    with self.subTest(command=command, variable=variable):
                        check = subprocess.run(
                            [
                                "sh",
                                str(ROOT / "scripts/verify-email-dev-store"),
                                str(tool),
                            ],
                            capture_output=True,
                            env={**os.environ, variable: command},
                        )
                        self.assertEqual(check.returncode == 0, not command)


class StartupDiagnostic(unittest.TestCase):
    def test_first_known_failure_identifies_the_recipe_without_private_output(
        self,
    ):
        lines = [
            "opaque diagnostic with private content",
            (
                "error: recipe `untrusted-name` failed on line 10 with exit"
                " code 1"
            ),
            "error: recipe `postgres-wait` failed on line 40 with exit code 1",
            "error: recipe `postgres` failed on line 35 with exit code 1",
        ]
        self.assertEqual(Q.failed_start_recipe(lines), "postgres-wait")
        self.assertEqual(Q.failed_start_recipe(lines[:2]), "unknown")


class LoadIdentity(unittest.TestCase):
    """Verify source binding before cargo and after a successful simulated
    workload.
    """

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.repo = self.base / "source"
        scripts = self.repo / "scripts"
        scripts.mkdir(parents=True)
        self.wrapper = scripts / "test-email-load"
        shutil.copy(ROOT / "scripts/test-email-load", self.wrapper)
        shutil.copy(HELPER, scripts / HELPER.name)
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True)
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.test",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "Fixture",
            ],
            cwd=self.repo,
            check=True,
        )
        self.marker = self.base / "called"
        cargo = self.base / "cargo"
        cargo.write_text(
            '#!/bin/sh\ntouch "$MARKER"\necho drift >>'
            ' scripts/test-email-load\necho "test result: ok. 1 passed; 0'
            ' failed"\n'
        )
        cargo.chmod(0o700)

    def run_wrapper(self, candidate):
        return subprocess.run(
            ["bash", str(self.wrapper)],
            cwd=self.repo,
            capture_output=True,
            text=True,
            env=os.environ | {
                "PATH": f"{self.base}:{os.environ['PATH']}",
                "MARKER": str(self.marker),
                "PERMESI_EMAIL_LOAD_CANDIDATE": candidate,
                "PERMESI_EMAIL_LOAD_OUT": str(self.base / "report"),
            },
        )

    def test_supplied_stale_identities_fail_before_cargo(self):
        for candidate in ("git:" + "0" * 40, "snapshot-sha256:" + "0" * 64):
            with self.subTest(candidate=candidate):
                self.assertNotEqual(self.run_wrapper(candidate).returncode, 0)
                self.assertFalse(
                    self.marker.exists(), "stale identity reached cargo"
                )

    def test_snapshot_identifies_archived_bytes_paths_and_executable_modes(
        self,
    ):
        snapshot = Q.load_identity(self.repo, "snapshot-sha256")
        archive = self.base / "archive"
        shutil.copytree(
            self.repo, archive, ignore=shutil.ignore_patterns(".git")
        )
        self.assertEqual(Q.load_identity(archive, "snapshot-sha256"), snapshot)
        with self.assertRaises(ValueError):
            Q.load_identity(archive, "git")
        source = archive / "scripts" / HELPER.name
        source.chmod(source.stat().st_mode ^ 0o111)
        self.assertNotEqual(
            Q.load_identity(archive, "snapshot-sha256"), snapshot
        )
        source.chmod(source.stat().st_mode ^ 0o111)
        source.rename(source.with_suffix(".renamed"))
        self.assertNotEqual(
            Q.load_identity(archive, "snapshot-sha256"), snapshot
        )

    def test_supplied_snapshot_detects_source_drift_after_cargo(self):
        result = self.run_wrapper(
            Q.load_identity(self.repo, "snapshot-sha256")
        )
        self.assertTrue(self.marker.exists())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source identity changed", result.stderr)

    def test_dirty_source_during_build_fails_before_report_verification(self):
        head = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.repo, text=True
        ).strip()
        result = self.run_wrapper("git:" + head)
        self.assertTrue(self.marker.exists())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source identity changed", result.stderr)


class Workflows(unittest.TestCase):
    TEST = (ROOT / ".github/workflows/test.yml").read_text()
    COVERAGE = (ROOT / ".github/workflows/coverage.yml").read_text()
    RECIPES = (ROOT / ".justfiles/email.just").read_text()
    CORE = (ROOT / ".justfiles/core.just").read_text()
    OTHERS = [
        (p.name, p.read_text())
        for p in sorted((ROOT / ".github/workflows").glob("*.yml"))
        if p.name not in ("test.yml", "coverage.yml")
    ]

    def errors(
        self, test=None, coverage=None, recipes=None, core=None, others=None
    ):
        return workflow_errors(
            test or self.TEST,
            coverage or self.COVERAGE,
            recipes or self.RECIPES,
            core or self.CORE,
            self.OTHERS if others is None else others,
        )

    def test_checked_in_workflows_and_recipes_meet_the_contract(self):
        self.assertEqual(self.errors(), [])

    def test_negative_controls_each_fail_for_their_reason(self):
        matrix_step = (
            "      - name: Build same-candidate mail fixture prerequisites\n  "
            "      if: matrix.group == 'permesi'\n        run: python3"
            " scripts/"
            + PREPARE
            + "\n\n"
        )
        controls = {
            "test": (
                ("    name: Mail browser\n", "    name: Mail Browser\n"),
                (
                    "      - uses: ./.github/actions/ensure-browser-runtime\n",
                    "",
                ),
                (
                    (
                        "        run: python3 scripts/email-qualification.py"
                        " run required --receipt"
                    ),
                    "        run: echo skipped # ",
                ),
                ("verify-browser reset", "verify-browser nothing"),
                (
                    BROAD,
                    (
                        "cargo test --locked --workspace --test"
                        " integration_server --no-fail-fast"
                    ),
                ),
                ("select integration)", "select units)"),
                (
                    (
                        "cargo test --locked ${{ matrix.packages }} --lib"
                        " --bins\n"
                    ),
                    "cargo test --locked ${{ matrix.packages }} --lib\n",
                ),
                (
                    (
                        "      - name: Install Frontend Dependencies\n       "
                        " working-directory: apps/web\n        run: npm ci\n\n"
                    ),
                    "",
                ),
                ("cargo install --locked --version 8.5.3 cargo-watch", ""),
                (" ripgrep\n", "\n"),
                (matrix_step, ""),
                (
                    (
                        "          tofu_wrapper: false\n\n      - name: Stage"
                        " offline"
                    ),
                    (
                        "          tofu_wrapper: true\n\n      - name: Stage"
                        " offline"
                    ),
                ),
                (
                    (
                        "      - uses:"
                        " opentofu/setup-opentofu@"
                        "a1320f892987e89d278cc92dc5adc984fb93aca4"
                        " # v2.0.2\n        with:\n          tofu_version:"
                        " 1.13.13\n          tofu_wrapper: false\n\n      -"
                        " name: Stage"
                    ),
                    "      - name: Stage",
                ),
                (
                    (
                        "          bash scripts/stage-email-fixture-tools"
                        " stage-bao \"${tools}\"\n"
                    ),
                    "",
                ),
                (
                    (
                        "          bash scripts/stage-email-fixture-tools"
                        " stage-providers \"${tools}\"\n"
                    ),
                    "",
                ),
                (
                    (
                        "          bash scripts/stage-email-fixture-tools"
                        " prove \"${tools}\"\n"
                    ),
                    "",
                ),
                (
                    (
                        "            echo"
                        " \"TF_CLI_CONFIG_FILE=${tools}/tofurc\"\n"
                    ),
                    "",
                ),
                ("            echo \"CHECKPOINT_DISABLE=1\"\n", ""),
                (
                    "          echo \"${tools}/bin\" >> \"${GITHUB_PATH}\"\n",
                    "",
                ),
                (
                    "      - uses: ./.github/actions/ensure-browser-runtime\n",
                    (
                        "      - run: bash scripts/test-email-dev-stack"
                        " origins\n      - uses:"
                        " ./.github/actions/ensure-browser-runtime\n"
                    ),
                ),
                (
                    "      - name: Required mail qualification\n",
                    (
                        "      - run: bash scripts/stage-email-fixture-tools"
                        " prove /x\n      - name: Required mail"
                        " qualification\n"
                    ),
                ),
                (
                    "if: matrix.group == 'permesi'\n        run: python3"
                    " scripts/"
                    + PREPARE,
                    "run: python3 scripts/" + PREPARE,
                ),
                (" --receipt \"${RUNNER_TEMP}/mail-browser/reset.json\"", ""),
                (
                    (
                        "--sha256 \"${PERMESI_WEB_TEST_DIST_SHA256}\""
                        " --receipt"
                        " \"${RUNNER_TEMP}/mail-browser/oidc-prefixed.json\""
                    ),
                    (
                        "--receipt"
                        " \"${RUNNER_TEMP}/mail-browser/oidc-prefixed.json\""
                    ),
                ),
                (
                    (
                        "          python3 scripts/email-qualification.py"
                        " verify-browser reset"
                    ),
                    (
                        "          grep -E '^[{]' x\n          python3"
                        " scripts/email-qualification.py verify-browser reset"
                    ),
                ),
            ),
            "coverage": (
                (LLVM_COV, LLVM_COV + " --test integration_server"),
                ("[units, mail, integration]", "[units, mail]"),
                ("    needs: [reuse, part]\n", "    needs: [reuse]\n"),
                ('!= success ]]', '== failure ]]'),
                (
                    "      - name: Verify that no coverage escaped\n",
                    (
                        "      - name: Verify that no coverage escaped\n"
                        "        if: matrix.part == 'mail'\n"
                    ),
                ),
                ('.event == "push" and', ""),
                (".head_repository.full_name == $repository", "true"),
                ("github.ref == 'refs/heads/develop'", "true"),
                (
                    "      - name: Run llvm-cov\n",
                    (
                        "      - run: bash scripts/stage-email-fixture-tools"
                        " prove /x\n      - name: Run llvm-cov\n"
                    ),
                ),
                (
                    (
                        "python3 scripts/email-qualification.py verify-log"
                        " required"
                    ),
                    "true",
                ),
                (
                    (
                        "      - name: Build same-candidate mail fixture"
                        " prerequisites\n        if: matrix.part == 'mail'\n"
                        "        run: python3"
                        " scripts/email-qualification.py prepare"
                        " --github-env\n"
                    ),
                    "",
                ),
                ("coverallsapp/github-action", "removed/github-action"),
                (
                    (
                        " --receipt"
                        " \"${RUNNER_TEMP}/email-qualification/coverage.json\""
                    ),
                    "",
                ),
                ("name: Upload redacted mail coverage receipt", "name: Other"),
                (
                    (
                        "path: ${{ runner.temp"
                        " }}/email-qualification/coverage.json"
                    ),
                    "path: ${{ runner.temp }}/llvm-cov.log",
                ),
            ),
            "core": (
                ("exec -- cargo test --workspace", "cargo test --workspace"),
                (
                    "exec -- cargo llvm-cov --all-features --workspace",
                    "exec -- cargo llvm-cov --workspace",
                ),
                ("test: fmt clippy web-build", "test: fmt clippy"),
                (
                    "coverage:\n  python3",
                    (
                        "coverage:\n  cargo llvm-cov --all-features"
                        " --workspace\n  python3"
                    ),
                ),
            ),
            "recipes": (
                ("test-email-reliability:", "test-email-other:"),
                ("run fresh-deploy", "run reliability"),
                ("bash \"$load\" compare", "true"),
            ),
        }
        sources = {
            "test": self.TEST,
            "coverage": self.COVERAGE,
            "recipes": self.RECIPES,
            "core": self.CORE,
        }
        for which, mutations in controls.items():
            for old, new in mutations:
                self.assertIn(old, sources[which], old)
                mutated = sources[which].replace(old, new)
                self.assertTrue(self.errors(**{which: mutated}), (which, old))

    def test_any_unprepared_cargo_consumer_is_caught_in_any_workflow(self):
        extra = (
            "name: Extra\njobs:\n  tests:\n    steps:\n      - run: cargo test"
            " --locked --workspace\n"
        )
        self.assertTrue(self.errors(others=[("extra.yml", extra)]))
        prepared = extra.replace(
            "      - run: cargo test",
            f"      - run: python3 scripts/{PREPARE}\n      - run: cargo test",
        )
        self.assertIn(
            "extra.yml:tests runs the mail targets without their private"
            " Podman API",
            self.errors(others=[("extra.yml", prepared)]),
        )
        self.assertTrue(
            self.errors(others=[("extra.yml", prepared + PODMAN_RUNTIME)])
        )
        with_podman = prepared.replace(
            "    steps:\n", "    steps:\n" + PODMAN_RUNTIME
        )
        self.assertEqual(self.errors(others=[("extra.yml", with_podman)]), [])
        late = extra + f"      - run: python3 scripts/{PREPARE}\n"
        self.assertTrue(self.errors(others=[("extra.yml", late)]))

    def test_a_browser_case_in_a_broad_job_is_caught(self):
        leaked = self.TEST.replace(
            "      - name: integration\n",
            "      - run: just test-email-dev-stack oidc-prefixed\n      -"
            " name: integration\n",
        )
        self.assertTrue(self.errors(test=leaked))


if __name__ == "__main__":
    unittest.main()
