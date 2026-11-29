#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check regression boundaries around the exact ALPM recovery readback."""

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest


R = run_path(str(Path(__file__).with_name("asahi629_recovery_rehearsal.py")))
T = R["T"]


class RecoveryReadbackTests(unittest.TestCase):
    def test_namespace_rejects_payload_or_database_lock(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            db = root / R["DB"]
            (db / "local").mkdir(parents=True)
            R["check_namespace"](root)
            for node in (db / "db.lck", root / "bin"):
                with self.subTest(node=node.name):
                    node.touch()
                    with self.assertRaises(ValueError):
                        R["check_namespace"](root)
                    node.unlink()

    def test_only_selected_version_rows_may_change(self):
        freeze = T["encoded"]
        before = {"ALPM_DB_VERSION": T["pin"](b"12\n"), "python-3.14.7-1/desc": T["pin"](b"old"),
                  "bash-1-1/desc": T["pin"](b"untouched")}
        after = before.copy()
        del after["python-3.14.7-1/desc"]
        after["python-3.14.8-1/desc"] = T["pin"](b"new")
        old, new = {"python": "3.14.7-1", "bash": "1-1"}, {"python": "3.14.8-1", "bash": "1-1"}
        R["unchanged_rows"](freeze(before), freeze(after), old, new, {"python"})
        with self.assertRaisesRegex(ValueError, "unrelated"):
            R["unchanged_rows"](freeze(before), freeze(after | {"bash-1-1/desc": T["pin"](b"changed")}),
                                old, new, {"python"})
        with self.assertRaisesRegex(ValueError, "directory identities"):
            R["unchanged_rows"](freeze(before), freeze(after | {"extra-1-1/desc": T["pin"](b"extra")}),
                                old, new, {"python"})

    def test_malformed_gpg_primary_does_not_get_ignored(self):
        with self.assertRaisesRegex(ValueError, "primary fingerprint"):
            R["fingerprints"](b"pub:u:255:22:TheKey:\n")


if __name__ == "__main__":
    unittest.main()
