#!/usr/bin/env python3
"""Run prune_transit_versions.sh against a stand-in for the bao command.

The stand-in keeps the versions of one key and refuses what OpenBao refuses.
"""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).parents[1] / "openbao" / "prune_transit_versions.sh"
BAO = r"""
import json, os, sys
path = os.environ["STATE"]
key = json.load(open(path))
if sys.argv[1] == "read":
    print(json.dumps({"data": key}))
    sys.exit(0)
values = dict(a.split("=") for a in sys.argv[3:])
if sys.argv[2].endswith("/config"):
    assert values.pop("deletion_allowed") == "true"
    key.update({name: int(value) for name, value in values.items()})
else:
    floor = int(values["min_available_version"])
    if floor > min(key["min_decryption_version"], key["min_encryption_version"]):
        sys.exit("min available version is above a minimum")
    if floor < key["min_available_version"]:
        sys.exit("min available version cannot be decremented")
    key["min_available_version"] = floor
json.dump(key, open(path, "w"))
"""


class PruneTests(unittest.TestCase):
    def prune(self, latest, minimum=1, encryption=0, available=0, kind="rsa-2048", ages=None, zone=0, **env):
        """Return the exit code, then the minimums and the oldest version left.

        `ages` has seconds since a version was made, a day for all others. OpenBao writes the times
        with the offset `zone`, in minutes, and nine digits after the second.
        """
        now, offset = datetime.now(timezone.utc), timezone(timedelta(minutes=zone))
        def created(version):
            time = now - timedelta(seconds=(ages or {}).get(version, 86_400))
            text = time.astimezone(offset).strftime("%Y-%m-%dT%H:%M:%S.%f789%z")
            return text[:-5] + "Z" if zone == 0 else f"{text[:-2]}:{text[-2:]}"

        with tempfile.TemporaryDirectory() as folder:
            bao, state = Path(folder, "bao"), Path(folder, "state")
            bao.write_text(f"#!{sys.executable}\n{BAO}")
            bao.chmod(0o700)
            state.write_text(json.dumps({
                "type": kind,
                "latest_version": latest,
                "keys": {
                    str(version): {"creation_time": created(version)}
                    for version in range(max(minimum, 1), (latest or 0) + 1)
                },
                "min_decryption_version": minimum,
                "min_encryption_version": encryption,
                "min_available_version": available,
            }))
            clean = {k: v for k, v in os.environ.items() if not k.startswith("OPENBAO_")}
            run = subprocess.run(
                ["bash", SCRIPT],
                env=clean | {
                    "PATH": f"{folder}:{os.environ['PATH']}",
                    "STATE": str(state),
                    "OPENBAO_TRANSIT_KEY": "oidc-signing",
                    "OPENBAO_TRANSIT_SIGNING_ONLY": "true",
                } | env,
                capture_output=True,
                text=True,
            )
            key = json.loads(state.read_text())
            return (
                run.returncode,
                key["min_decryption_version"],
                key["min_encryption_version"],
                key["min_available_version"],
            )

    def test_keeps_the_latest_versions(self):
        self.assertEqual(self.prune(6), (0, 5, 5, 5))
        self.assertEqual(self.prune(6, OPENBAO_TRANSIT_KEEP_VERSIONS="3"), (0, 4, 4, 4))
        self.assertEqual(self.prune(2), (0, 1, 0, 0))

    def test_withdrawn_versions_stay_withdrawn(self):
        self.assertEqual(self.prune(4, minimum=4, encryption=4), (0, 4, 4, 4))
        self.assertEqual(self.prune(4, minimum=4, encryption=4, available=4), (0, 4, 4, 4))
        self.assertEqual(self.prune(6, minimum=3, encryption=6), (0, 5, 6, 5))

    def test_version_in_use_stays(self):
        genesis = {"OPENBAO_TRANSIT_KEY": "genesis-signing", "kind": "ed25519"}
        self.assertEqual(self.prune(4, **genesis), (1, 1, 0, 0))
        for version, minimums in (("1", (0, 1, 0, 0)), ("2", (0, 2, 2, 2)), ("4", (0, 3, 3, 3))):
            with self.subTest(version=version):
                self.assertEqual(
                    self.prune(4, OPENBAO_TRANSIT_VERSION_IN_USE=version, **genesis), minimums
                )

    def test_version_that_still_signs_stays(self):
        one = {"OPENBAO_TRANSIT_KEEP_VERSIONS": "1"}
        for ages, encryption, floor in (
            ({6: 1_000}, 0, 6),
            ({6: 800}, 0, 5),
            ({5: 850, 6: 10}, 0, 4),
            ({5: 850, 6: 10}, 5, 5),
            ({5: 850, 6: 10}, 6, 6),
            ({version: version for version in range(3, 7)}, 0, 2),
        ):
            for zone in (0, 60, -330):
                with self.subTest(ages=ages, encryption=encryption, zone=zone):
                    done = self.prune(6, minimum=2, encryption=encryption, ages=ages, zone=zone, **one)
                    self.assertEqual(done, (0, floor, max(encryption, floor), floor))
        # A leaked key was withdrawn a moment ago: its versions never come back.
        self.assertEqual(self.prune(6, minimum=6, encryption=6, ages={6: 10}, **one), (0, 6, 6, 6))
        self.assertEqual(
            self.prune(6, ages={6: 800}, OPENBAO_TRANSIT_SIGNING_DELAY_SECONDS="700", **one),
            (0, 6, 6, 6),
        )
        for delay in ("x", "-1", "9" * 20):
            self.assertEqual(self.prune(6, OPENBAO_TRANSIT_SIGNING_DELAY_SECONDS=delay), (1, 1, 0, 0))

    def test_impossible_version_changes_nothing(self):
        for version in ("0", "5", "2", "02", "v3", "-3", "9" * 20):
            with self.subTest(version=version):
                self.assertEqual(
                    self.prune(4, minimum=3, OPENBAO_TRANSIT_VERSION_IN_USE=version), (1, 3, 0, 0)
                )

    def test_impossible_number_of_versions_changes_nothing(self):
        for keep in ("0", "08", "two", "3x", "-1", " 3", "9" * 20):
            with self.subTest(keep=keep):
                self.assertEqual(self.prune(4, OPENBAO_TRANSIT_KEEP_VERSIONS=keep), (1, 1, 0, 0))

    def test_keys_that_encrypt_keep_every_version(self):
        self.assertEqual(self.prune(6, kind="aes256-gcm96"), (1, 1, 0, 0))

    def test_unconfirmed_rsa_key_keeps_every_version(self):
        for confirmed in ("", "false", "yes"):
            with self.subTest(confirmed=confirmed):
                self.assertEqual(
                    self.prune(6, OPENBAO_TRANSIT_SIGNING_ONLY=confirmed), (1, 1, 0, 0)
                )

    def test_unreadable_key_changes_nothing(self):
        self.assertEqual(self.prune(None), (1, 1, 0, 0))


if __name__ == "__main__":
    unittest.main()
