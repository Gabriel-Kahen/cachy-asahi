# SPDX-License-Identifier: MIT
"""Focused controls for scoped authorization, retained bytes and exact reversal."""

import os
from pathlib import Path
from runpy import run_path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
S = SimpleNamespace(**run_path(str(HERE / "stage.py")))
O = SimpleNamespace(**run_path(str(HERE / "owner.py")))
TX = SimpleNamespace(**run_path(str(HERE / "lifecycle.py")))
I = S.I
L = S.legacy()
T = L.T
NONCE = "72" * 16


def review():
    return dict(fingerprint="E" * 40, not_before=10, not_after=36010,
                certificate=T.pin(b"test"), signatures={k: T.pin(k.encode()) for k in I.PROJECT})


def derive():
    media = {"test": "fixture"}
    original = dict(kind=L.G.BOOT, nonce=NONCE, code=S.S.BASE_CODE, manifest=T.pin(T.encoded(media)), media=media)
    plan, code = S.derive(L, original, review())
    record = dict(authority=None, plan=T.pin(T.encoded(plan)), base_plan=T.pin(T.encoded(original)))
    return original, plan, code, record


class StageControls(unittest.TestCase):
    def test_deterministic_assembly_and_exact_source_binding(self):
        base, plan, code, record = derive()
        self.assertEqual((plan, code), S.derive(L, base, review()))
        O.validate_plan(L, record, plan, base)
        self.assertEqual(set(plan["interpreter_media"]), set(I.media(review())))
        self.assertEqual(plan["code"][I.SCOPE + "alpm_base.py"], S.ALPM_SOURCE)
        self.assertIn(b'interpreter_checkpoint = entry.run', code["asahi-guest.py"])
        self.assertIn(b'extra=selected["interpreter_media"]', code["asahi-guest.py"])
        bad = plan | {"interpreter_media": {}}
        with self.assertRaisesRegex(ValueError, "independently issued base plan"):
            O.validate_plan(L, record, bad, base)

    def test_review_must_cover_exact_candidate_signatures(self):
        current = review()
        for bad in (current | {"signatures": {"perl_candidate": T.pin(b"fixture")}},
                    current | {"not_after": 9}, current | {"fingerprint": "0" * 39}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                I.review(T, bad)
        with self.assertRaisesRegex(ValueError, "current"):
            L.G.current_test(T, current, current["not_after"])

    def test_exact_seam_refuses_drift(self):
        _, plan, _, _ = derive()
        path, _ = L.selection()
        worker = path["asahi-guest.py"].read_bytes().replace(b'        phase = "seal"', b'        phase = "changed"')
        with self.assertRaisesRegex(ValueError, "insertion point"):
            S.extend(T, worker, path["operands.py"].read_bytes(), plan["interpreter_media"])

    def test_separately_issued_matching_authority_required(self):
        base, plan, _, record = derive()
        original = dict(kind=L.KIND, issuer="Root", nonce=NONCE, plan=record["base_plan"], media=base["manifest"])
        pin = T.pin(T.encoded(original))
        selection = dict(kind=O.KIND, issuer="Root", approval_status="UNAPPROVED", nonce=NONCE,
                         authority=pin, stage=T.pin(T.encoded(record)))
        O.validate_authority(L, original, pin, selection, record, plan)
        variants = [{"nonce": "f" * 32}, {"issuer": None}, {"authority": T.pin(b"another")}, {"stage": T.pin(b"another")}]
        for changes in variants:
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "separate exact"):
                O.validate_authority(L, original, pin, selection | changes, record, plan)
        with self.assertRaises(ValueError):
            O.validate_authority(L, original | {"issuer": None}, pin, selection, record, plan)

    def test_capture_keeps_exact_stopped_inode_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            original = out / "scratch.raw"
            original.write_bytes(b"x" * (1 << 20) + b"synthetic stopped bytes")
            size = original.stat().st_size
            inode = original.stat().st_ino
            expected = T.pin(original.read_bytes())
            with self.assertRaisesRegex(ValueError, "exact ordinary"):
                O.preserve_stopped_root(T, out, size + 1)
            with patch.object(O.os, "posix_fadvise", wraps=os.posix_fadvise) as advise:
                self.assertEqual(O.preserve_stopped_root(T, out, size), expected)
            self.assertEqual([call.args[1:] for call in advise.call_args_list], [
                (0, size, os.POSIX_FADV_DONTNEED),
                (0, 0, os.POSIX_FADV_RANDOM),
                (0, 1 << 20, os.POSIX_FADV_DONTNEED),
                (1 << 20, size - (1 << 20), os.POSIX_FADV_DONTNEED),
            ])
            stopped = out / "stopped-root.raw"
            self.assertEqual((stopped.stat().st_mode & 0o777, stopped.stat().st_ino), (0o400, inode))
            self.assertFalse(original.exists())
            original.write_bytes(b"y" * size)
            with self.assertRaisesRegex(ValueError, "exact ordinary"):
                O.preserve_stopped_root(T, out, size)
            self.assertEqual(T.pin(stopped.read_bytes()), expected)


class LifecycleControls(unittest.TestCase):
    def exercise(self, *, probe_failure=None, apply_failure=None, commit=False):
        trace, result = [], {}

        def observe(phase):
            trace.append(("observe", phase))
            return {}

        def probe(phase):
            trace.append(("probe", phase))
            if phase == probe_failure:
                raise ValueError("probe control")
            return {"phase": phase}

        def swap(direction, mark):
            trace.append(("prepare", direction))
            if direction == apply_failure and not commit:
                raise ValueError("prepare control")
            mark({"add": {}, "remove": {}, "questions": []})
            trace.append(("commit", direction))
            if direction == apply_failure:
                raise ValueError("commit control")

        passed = TX.run_lane(I, "python", observe, probe, swap, lambda: "log", result)
        return passed, trace, result

    def test_all_checkpoints_and_both_transactions(self):
        passed, trace, report = self.exercise()
        self.assertTrue(passed)
        self.assertEqual(tuple(report["phases"]), I.PHASES)
        self.assertEqual(tuple(report["transactions"]), ("forward", "inverse"))
        self.assertEqual(trace[-1], ("probe", "restored"))

    def test_failed_candidate_probe_still_reverses_and_preserves_first_failure(self):
        passed, trace, report = self.exercise(probe_failure="candidate")
        self.assertFalse(passed)
        self.assertIn(("commit", "inverse"), trace)
        self.assertIn(("probe", "restored"), trace)
        self.assertEqual(report["failure"]["phase"], "candidate-probe")

    def test_precommit_and_ambiguous_commit_do_not_guess_inverse(self):
        for committed in (False, True):
            with self.subTest(committed=committed):
                passed, trace, report = self.exercise(apply_failure="forward", commit=committed)
                self.assertFalse(passed)
                self.assertNotIn(("prepare", "inverse"), trace)
                self.assertEqual(report["failure"]["state"], "ambiguous" if committed else "baseline")

    def test_inverse_failure_keeps_primary_and_restoration_evidence(self):
        passed, trace, report = self.exercise(probe_failure="candidate", apply_failure="inverse", commit=True)
        self.assertFalse(passed)
        self.assertEqual(report["failure"]["phase"], "candidate-probe")
        self.assertEqual((report["restoration_failure"]["phase"], report["restoration_failure"]["state"]),
                         ("inverse-commit", "ambiguous"))
        self.assertNotIn(("probe", "restored"), trace)


if __name__ == "__main__":
    unittest.main()
