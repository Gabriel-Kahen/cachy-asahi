# SPDX-License-Identifier: MIT
"""Stop-only matrix controls with synthetic evidence records."""

from pathlib import Path
from runpy import run_path
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
S = run_path(str(HERE / "stopped_matrix.py"))
C, P, M = S["C"], S["P"], S["MATRIX"]
F = run_path(str(HERE.parent / "qt612_r132_replacement/test_readback.py"))
PORTAL = run_path(str(HERE.parent / "qt629_portal_fuse_probe/test_screencast_readback.py"))
NONCE = F["NONCE"]
PHASES = S["PHASE_PROBES"]
FIELD = S["FIELD"]


class StoppedMatrixTests(unittest.TestCase):
    def setUp(self):
        provider = M["PROJECT"][1]
        receipt, inputs, self.qt = F["fixture"](project_version=provider, restored_runtime=True)
        self.journal = {row["phase"]: row for row in map(C.json_body, self.qt["transaction.jsonl"].splitlines())}
        baseline = self.qt["baseline.lock"].replace(b"unchanged-0000 1:2.3-4\n", b"glib2 2.88.3-1\n")
        baseline = b"".join(sorted(baseline.splitlines(keepends=True)))
        replacement, restored = P["project"](baseline, project_version=provider)
        locks = dict(zip(("baseline", "replacement", "restoration"), (baseline, replacement, restored), strict=True))
        for phase, raw in locks.items():
            self.qt[phase + ".lock"] = raw
            self.journal[phase]["inventory"] = C.pin(raw)
        self.enterContext(patch.dict(M["LOCKS"], {
            name: (len(raw), C.pin(raw)["sha256"])
            for name, raw in {"vendor": baseline, "replacement": replacement, "restoration": restored}.items()
        }))
        self.enterContext(patch.dict(M, {"PROTECTED": C.pin(self.qt["baseline-platform.json"])}))
        self.enterContext(patch.dict(P["PINS"], {
            name: C.pin(inputs[name]) for name in ("official_archive", "official_signature")
        }))
        trust = receipt["trust"]
        profile = dict(
            kind=P["PARITY_KIND"], project_version=provider, official_version=M["VENDOR"][1], recipe=P["PARITY_RECIPE"],
            **{name: C.pin(inputs.get(name, ("fixture " + name).encode())) for name in P["PARITY_INPUT_CAPS"]},
            test_review=dict(fingerprint=trust["test_fingerprint"], certificate=C.pin(self.qt["test-certificate.gpg"]),
                             signature=C.pin(self.qt["test-signature.sig"]), not_before=trust["test_not_before"],
                             not_after=trust["test_not_after"]),
        )
        self.journal["entry"]["parity_profile"] = C.pin(C.wire(profile))
        self.plan = dict(kind=S["PLAN_KIND"], nonce=NONCE,
                         qt_replacement={"parity_profile": profile, "project_review": profile["test_review"],
                                         "wayland_socket": S["QT"]["W"]["SOCKET"]})
        self.plan[FIELD] = M["plan_selection"](NONCE, S["CAPSULE"]["DOCUMENTS_STOPPED"])
        self.plan_raw = C.wire(self.plan)
        self.plan_pin = C.pin(self.plan_raw)
        self.checkpoint = dict(nonce=NONCE, transaction=None, runtime_probe=C.pin(self.qt["runtime-probes.json"]))
        self.checkpoint[FIELD] = {}
        self.owner = dict(nonce=NONCE, plan=self.plan_pin, status=P["PASS629"], qt_checkpoint=self.checkpoint,
                          inventory={"rollback": C.pin(baseline)},
                          platform={"rollback": C.pin(self.qt["baseline-platform.json"])},
                          trust_retired_at_ns=self.journal["terminal"]["at_ns"] + 10)
        for phase in PHASES:
            self.put_receipt(phase, self.phase_receipt(phase))

    def phase_receipt(self, phase):
        row = PORTAL["receipt"]()
        nonce = M["phase_nonce"](NONCE, phase)
        row.update(kind=S["PORTAL"]["PHASE_KIND"], nonce=nonce)
        row["documents"]["nonce"] = NONCE
        live = row["documents"]["retirement"]["readiness"]
        live["nonce"] = NONCE
        session = row["session"]
        session["nonce"] = nonce
        if phase == "restoration":
            row["documents"]["mount_namespace"] += 2
            live["documents"]["mount_namespace"] += 2
        for role in ("before", "after"):
            session["documents"][role]["nonce"] = NONCE
            session["documents"][role]["documents"] = live["documents"].copy()
        del session["packages"]["qt6-base"]
        name, version = M["PROVIDERS"][phase]
        session["packages"][name] = version
        session["transcript"] = session["transcript"].replace(PORTAL["NONCE"], nonce)
        return row

    def put_receipt(self, phase, row):
        raw = C.wire(row)
        self.qt[phase + "-screencast.json"] = raw
        self.checkpoint[FIELD][phase] = C.pin(raw)

    def drop_receipt(self, phase):
        del self.qt[phase + "-screencast.json"]
        del self.checkpoint[FIELD][phase]

    def reconcile_journal(self):
        rows = self.journal
        self.qt["transaction.jsonl"] = F["jsonl"](rows.values())
        self.checkpoint["transaction"] = {key: value for key, value in rows["terminal"].items()
                                          if key not in ("at_ns", "phase")}

    def validate(self, *, held=False, prepare=True):
        if prepare:
            self.reconcile_journal()
        return S["validate"](self.plan_raw, self.plan_pin, self.owner, self.qt, held=held)

    def test_complete_matrix_attributes_both_separate_nonce_and_inventory_pairs(self):
        summary = self.validate()
        self.assertEqual(summary["status"], "PASS")
        for phase, row in summary["phases"].items():
            selection = self.plan[FIELD]["phases"][phase]
            self.assertEqual({name: row[name] for name in selection}, selection)
            self.assertEqual(row["receipt"], self.checkpoint[FIELD][phase])
            self.assertLess(row["checkpoint_at_ns"], row["probe_at_ns"])
        self.assertEqual(summary["phases"].keys(), PHASES.keys())

    def test_refuses_changed_or_wrong_scope_guest_plan(self):
        with self.assertRaisesRegex(ValueError, "guest plan pin"):
            S["validate"](self.plan_raw + b"\n", self.plan_pin, self.owner, self.qt, held=False)
        self.plan[FIELD]["phases"]["replacement"]["request_nonce"] = NONCE
        self.plan_raw = C.wire(self.plan)
        self.plan_pin = C.pin(self.plan_raw)
        with self.assertRaisesRegex(ValueError, "phase plan differs"):
            self.validate()

    def test_refuses_plan_binding_mismatch_and_rehashed_stale_vendor_receipt(self):
        original = self.owner["plan"]
        self.owner["plan"] = C.pin(b"other plan")
        with self.assertRaisesRegex(ValueError, "owner does not bind"):
            self.validate()
        self.owner["plan"] = original
        self.put_receipt("replacement", PORTAL["receipt"]())
        with self.assertRaisesRegex(ValueError, "commissioning scope"):
            self.validate()

    def test_refuses_cross_phase_receipt_and_changed_lock(self):
        original = self.qt["replacement.lock"]
        self.qt["replacement.lock"] = self.qt["restoration.lock"]
        with self.assertRaisesRegex(ValueError, "replacement lock"):
            self.validate()
        self.qt["replacement.lock"] = original
        self.put_receipt("replacement", self.phase_receipt("restoration"))
        with self.assertRaisesRegex(ValueError, "commissioning scope"):
            self.validate()

    def test_refuses_wrong_raw_phase_pin_and_missing_phase(self):
        self.checkpoint[FIELD]["restoration"] = C.pin(b"other receipt")
        with self.assertRaisesRegex(ValueError, "phase pins differ"):
            self.validate()
        self.drop_receipt("restoration")
        with self.assertRaisesRegex(ValueError, "successful installed checkpoint"):
            self.validate()

    def test_refuses_reordered_journal_and_wrong_inverse_actions(self):
        stamp = self.journal["restoration"]["at_ns"]
        self.journal["restoration"]["at_ns"] = self.journal["restoration-commit-start"]["at_ns"]
        with self.assertRaisesRegex(ValueError, "timestamps"):
            self.validate()
        self.journal["restoration"]["at_ns"] = stamp
        self.journal["restoration-prepare"]["remove"] = {"glib2": "2.88.3-1"}
        with self.assertRaisesRegex(ValueError, "inverse package pair"):
            self.validate()
        self.journal["restoration-prepare"]["remove"] = dict([M["PROJECT"]])
        lines = self.qt["pacman.log"].splitlines(keepends=True)
        self.qt["pacman.log"] = b"".join(lines[:2] + lines[2:][::-1])
        with self.assertRaisesRegex(ValueError, "ALPM log differs"):
            self.validate()

    def test_refuses_changed_trust_or_signature(self):
        self.qt["restoration-signature.status"] = self.qt["replacement-signature.status"]
        with self.assertRaisesRegex(ValueError, "restoration signed operand"):
            self.validate()
        self.journal["trust"]["policy"] = "Optional"
        with self.assertRaisesRegex(ValueError, "live TEST trust"):
            self.validate()

    def test_hold_can_keep_valid_restoration_with_a_failed_replacement_probe(self):
        error = {"error_type": "ValueError", "error": "unexpected vendor receipt"}
        self.journal["probe"].update(status="HOLD", error=error)
        self.journal["terminal"].update(status="HOLD_QT629_OFFICIAL_RESTORATION_VERIFIED", error=error,
                                        failure_phase="probe")
        self.drop_receipt("replacement")
        result = self.validate(held=True)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["phases"].keys(), {"restoration"})
        with self.assertRaisesRegex(ValueError, "requires the successful stopped owner"):
            self.validate()

    def test_hold_can_keep_replacement_while_inverse_commit_is_unconfirmed(self):
        error = {"error_type": "ValueError", "error": "unconfirmed inverse"}
        for stage in ("restoration-commit-done", "restoration", "restoration-probe"):
            del self.journal[stage]
        self.journal["terminal"].update(status="HOLD_QT629_DISCARD_CLONE", error=error, last_verified=None,
                                        failure_phase="restoration-commit-start")
        self.drop_receipt("restoration")
        self.qt["pacman.log"] = b"".join(self.qt["pacman.log"].splitlines(keepends=True)[:3])
        result = self.validate(held=True)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["phases"].keys(), {"replacement"})

    def test_refuses_reused_documents_identity_and_malformed_success(self):
        row = self.phase_receipt("restoration")
        row["documents"]["mount_namespace"] -= 2
        for witness in (row["documents"]["retirement"]["readiness"], row["session"]["documents"]["before"],
                        row["session"]["documents"]["after"]):
            witness["documents"]["mount_namespace"] -= 2
        self.put_receipt("restoration", row)
        with self.assertRaisesRegex(ValueError, "reused a live Documents identity"):
            self.validate()
        self.journal["terminal"]["last_verified"] = "replacement"
        with self.assertRaisesRegex(ValueError, "does not bind restored runtime"):
            self.validate()

    def test_hold_retains_fallback_raw_leaves_without_credit(self):
        with self.assertRaisesRegex(ValueError, "Missing terminal matrix transaction"):
            self.validate(held=True, prepare=False)
        self.checkpoint["failure"] = {"error_type": "OSError", "error": "terminal unavailable"}
        fallback = self.validate(held=True, prepare=False)
        self.assertEqual(fallback["status"], "HOLD")
        self.assertEqual(fallback["phases"], {})
        self.assertEqual(fallback["uncredited"], self.checkpoint[FIELD])
        self.drop_receipt("replacement")
        self.drop_receipt("restoration")
        self.owner["qt_checkpoint"] = None
        self.assertEqual(self.validate(held=True, prepare=False)["phases"], {})
        with self.assertRaisesRegex(ValueError, "Missing stopped checkpoint"):
            self.validate(prepare=False)


if __name__ == "__main__":
    unittest.main()
