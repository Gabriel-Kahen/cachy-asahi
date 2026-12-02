#!/usr/bin/env python3
# SPDX-License-Identifier: MIT

from copy import deepcopy
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest

S = run_path(str(Path(__file__).with_name("stage.py")))
T = S["T"]
NAME, VERSION = "cachy-asahi-example", "0.1-1"


class PreparedProjectionTests(unittest.TestCase):
    def setUp(self):
        self.rows = {f"base-{n:03d}": "1-1" for n in range(629)}
        self.before = S["encoded_lock"](self.rows)
        self.after = S["encoded_lock"](self.rows | {NAME: VERSION})
        shape = dict(status="PASS-private-metadata-prepare", prepare_exit=0, final_candidate_exact=True,
                     commit_called=False, hooks_run=False, questions=[], errors=[], callback_errors=[])
        add = dict(shape, add=[{"name": NAME, "version": VERSION, "repo": "transition"}], remove=[])
        remove = dict(shape, add=[], remove=[{"name": NAME, "version": VERSION, "repo": "local"}])
        profile = dict(start_packages=629, planned_packages=630, restored_packages=629,
                       start_lock_identity=T.pin(self.before), projected_lock_identity=T.pin(self.after),
                       restored_lock_identity=T.pin(self.before), phases=dict(add=add, remove=remove))
        self.receipt = {"profiles": {role: deepcopy(profile) for role in ("forward", "restored")}}

    def validate(self):
        return S["prepared_profiles"](self.receipt, NAME, VERSION,
                                      {"forward": self.before, "restored": self.before})

    def test_exact_single_addition_and_exact_inverse(self):
        self.assertEqual(self.validate(), {"forward": self.after, "restored": self.after})

    def test_same_count_wrong_inverse(self):
        restored = self.receipt["profiles"]["restored"]
        restored["restored_lock_identity"] = T.pin(S["encoded_lock"](self.rows | {"base-028": "2-1"}))
        with self.assertRaisesRegex(ValueError, "Changed restored prepared lock"):
            self.validate()

    def test_hidden_removal_is_refused(self):
        self.receipt["profiles"]["forward"]["phases"]["remove"]["remove"].append(
            {"name": "base-001", "version": "1-1", "repo": "local"})
        with self.assertRaisesRegex(ValueError, "Changed forward remove prepare"):
            self.validate()

    def test_committed_evidence_is_refused(self):
        self.receipt["profiles"]["restored"]["phases"]["add"]["commit_called"] = True
        with self.assertRaisesRegex(ValueError, "Changed restored add prepare"):
            self.validate()

    def test_stage_cannot_replace_existing_output(self):
        with TemporaryDirectory() as scratch:
            output = Path(scratch) / "existing"
            output.mkdir()
            original = output / "keep"
            original.write_bytes(b"original")
            with self.assertRaises(FileExistsError):
                S["place"]({"keep": b"wrong"}, output)
            self.assertEqual(original.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
