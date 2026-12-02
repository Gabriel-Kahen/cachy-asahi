# SPDX-License-Identifier: MIT
"""Synthetic FUSE phase receipts against the real Qt callback state machine."""

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
INTEGRATION = HERE.parent
ROOT = HERE.parents[2]
A = SimpleNamespace(**run_path(str(HERE / "guest_adapter.py")))
B = run_path(str(HERE / "host_binding.py"))
Q = run_path(str(INTEGRATION / "qt612_r132_replacement/test_transaction.py"))
S = run_path(str(INTEGRATION / "qt629_portal_fuse_probe/test_screencast_readback.py"))
T = S["T"]
TX = Q["T"]
FROZEN = INTEGRATION / "qt629_portal_fuse_probe/frozen/asahi629_guest.py"
GUEST = run_path(str(ROOT / "scripts/install/asahi629_trial/guest.py"))
NONCE = S["NONCE"]
PROFILE = dict(project_version="6.12.0-4", official_version="6.12.0-3")
RUNTIME_PIN = T.pin(b"restored runtime fixture")


def module(path):
    return SimpleNamespace(**run_path(str(path)))


def loading_guest():
    # The frozen portal worker aliases its byte-pinned legacy base to this path at host import.
    scope = {"__file__": str(ROOT / "scripts/install/asahi629_trial/guest.py")}
    exec(compile(FROZEN.read_bytes(), str(FROZEN), "exec"), scope)
    return SimpleNamespace(**scope)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.evidence = self.root / "qt-replacement-evidence"
        self.evidence.mkdir()
        self.journal = TX["Journal"](self.evidence)
        self.backend = Q["FakeBackend"](self.journal, project_version=PROFILE["project_version"])
        self.o = SimpleNamespace(WORK=self.root, IN=self.root / "input-media")
        self.g = loading_guest()
        self.code = self.root / "code"
        staged, _ = B["commit_sources"]()
        pins = {}
        for leaf in self.g.SCREENCAST_CODE | {A.MATRIX}:
            raw = staged[leaf].read_bytes()
            path = self.code / leaf
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            pins[leaf] = T.pin(raw)
        self.matrix = module(self.code / A.MATRIX)
        self.receipt = module(self.code / (A.FUSE + "screencast_receipt.py"))
        self.locks = {
            "replacement": Q["inventory"](Q["PROJECT"], PROFILE["project_version"]),
            "restoration": Q["inventory"](Q["OFFICIAL"]),
        }
        for phase, raw in self.locks.items():
            pin = T.pin(raw)
            self.matrix.LOCKS[phase] = (pin["bytes"], pin["sha256"])
        capsule = module(self.code / (A.FUSE + "screencast_capsule.py"))
        self.g.bounded = Mock(return_value=" ".join([f"cachy_overlay583_nonce={NONCE}", *capsule.MARKERS]).encode())
        self.plan = {"kind": self.g.BOOT, "nonce": NONCE, "code": pins, "manifest": {}, "media": {}, "qt_media": {},
                     A.FIELD: self.matrix.plan_selection(NONCE, capsule.DOCUMENTS_STOPPED),
                     "qt_replacement": {"parity_profile": PROFILE}}
        self.g.pinned_module = self.pinned_module
        self.launch = Mock()
        clock = SimpleNamespace(monotonic=Mock(side_effect=[200, 880]))
        self.enterContext(patch.dict(A.bind.__globals__, time=clock))

    def pinned_module(self, path, pin):
        self.assertEqual(T.pin(path.read_bytes()), pin)
        if path == self.code / A.MATRIX:
            return self.matrix
        if path == self.code / A.VIRTUAL:
            return SimpleNamespace(bounded=self.launch)
        return GUEST["pinned_module"](path, pin)

    def make_phase_receipt(self, phase, *, historical_vendor=False):
        row = S["receipt"]()
        if not historical_vendor:
            request = self.matrix.phase_nonce(NONCE, phase)
            row.update(kind=self.receipt.PHASE_KIND, nonce=request)
            session = row["session"]
            session["nonce"] = request
            session["transcript"] = session["transcript"].replace(NONCE, request)
            del session["packages"]["qt6-base"]
            name, version = self.matrix.PROVIDERS[phase]
            session["packages"][name] = version
        return row

    def completed(self, phase):
        return dict(returncode=0, error=None, stderr="", stdout=T.encoded(self.make_phase_receipt(phase)).decode())

    def execute(self):
        run_phase = A.bind(T, self.o, self.g, self.code, self.plan, PROFILE, 900, TX["ProbeRetirementUncertain"])

        def replacement():
            run_phase("replacement")

        def restoration():
            try:
                run_phase("restoration")
            except Exception as error:
                return RUNTIME_PIN, error
            return RUNTIME_PIN, None

        return TX["_run"](self.backend, self.journal, self.locks["restoration"], replacement, lambda: Q["PLATFORM"],
                          T.pin(Q["PLATFORM"]), NONCE, project_version=PROFILE["project_version"],
                          profile_pin=T.pin(T.encoded(PROFILE)), restored_probe=restoration)

    def test_signed_checkpoints_use_separate_phase_receipts_under_one_deadline(self):
        def launch(argv, *, env, timeout, limit):
            phase = argv[-1]
            self.assertEqual(argv[4:], ["--nonce", NONCE, "--plan-sha256", T.pin(T.encoded(self.plan))["sha256"],
                                       "--qt-phase", phase])
            self.assertEqual(timeout, {"replacement": 600, "restoration": 20}[phase])
            self.assertEqual(limit, 16 << 10)
            self.assertEqual(env["LD_LIBRARY_PATH"], "/trial-media/runtime/usr/lib")
            rows = [T.decode(line) for line in self.journal.path.read_bytes().splitlines()]
            self.assertEqual([row["phase"] for row in rows[-2:]], [phase + "-commit-done", phase])
            self.assertIn("Required TrustedOnly", [row.get("policy") for row in rows])
            self.assertEqual(self.backend.raw, self.locks[phase])
            self.assertFalse(self.backend.locked)
            return self.completed(phase)

        self.launch.side_effect = launch
        result = self.execute()
        self.assertEqual(result["status"], TX["PASS"])
        self.assertEqual(result["restored_runtime_probe"], RUNTIME_PIN)
        self.assertEqual(self.backend.commits, [Q["PROJECT"], Q["OFFICIAL"]])
        bodies = [T.decode((self.evidence / (phase + "-screencast.json")).read_bytes()) for phase in self.locks]
        self.assertNotEqual(bodies[0]["nonce"], bodies[1]["nonce"])
        self.assertEqual([body["documents"]["nonce"] for body in bodies], [NONCE, NONCE])

    def test_retired_vendor_receipt_is_rejected_then_inverse_runs(self):
        wrong = T.encoded(self.make_phase_receipt("replacement", historical_vendor=True)).decode()
        self.launch.side_effect = [dict(self.completed("replacement"), stdout=wrong), self.completed("restoration")]
        result = self.execute()
        self.assertEqual((result["status"], result["failure_phase"]), (TX["HOLD_RESTORED"], "probe"))
        self.assertEqual(self.backend.commits, [Q["PROJECT"], Q["OFFICIAL"]])
        self.assertFalse((self.evidence / "replacement-screencast.json").exists())
        self.assertTrue((self.evidence / "restoration-screencast.json").is_file())

    def test_timed_out_replacement_holds_without_starting_inverse(self):
        self.launch.return_value = dict(returncode=-9, error="timeout", stderr="", stdout="")
        result = self.execute()
        self.assertEqual((result["status"], result["last_verified"]), (TX["HOLD_DISCARD"], "replacement"))
        self.assertIn("retirement could not be verified", result["error"]["error"])
        self.assertEqual(self.backend.commits, [Q["PROJECT"]])
        self.assertEqual(self.launch.call_count, 1)

    def test_uncertain_restored_supervisor_keeps_known_lock_and_runtime_pin(self):
        self.launch.side_effect = [self.completed("replacement"), OSError("process cleanup uncertain")]
        result = self.execute()
        self.assertEqual((result["status"], result["last_verified"]), (TX["HOLD_DISCARD"], "restoration"))
        self.assertEqual(result["failure_phase"], "restoration-probe")
        self.assertEqual(result["restored_runtime_probe"], RUNTIME_PIN)
        self.assertEqual(self.backend.commits, [Q["PROJECT"], Q["OFFICIAL"]])

    def test_invalid_boot_marker_is_refused_before_launch(self):
        self.g.bounded.return_value = f"cachy_overlay583_nonce={NONCE}".encode()
        with self.assertRaisesRegex(ValueError, "ScreenCast boot marker differs"):
            self.execute()
        self.launch.assert_not_called()
        self.assertEqual(self.backend.commits, [])

    def test_missing_vendor_signature_cannot_activate_adapter(self):
        self.backend.fault = "trust"
        result = self.execute()
        self.assertEqual((result["status"], result["failure_phase"]), (TX["HOLD_BASELINE"], "trust"))
        self.launch.assert_not_called()
        self.assertEqual(self.backend.commits, [])

    def test_phase_selection_is_required_before_launch(self):
        self.plan[A.FIELD]["phases"]["replacement"]["request_nonce"] = NONCE
        with self.assertRaisesRegex(ValueError, "both selected phases"):
            self.execute()
        self.launch.assert_not_called()

    def test_supervisor_selects_boot_and_phase_independently(self):
        supervisor = module(self.code / (A.FUSE + "screencast_supervisor.py"))
        with patch.object(supervisor.DOC, "CODE", self.code):
            matrix = module(self.code / A.MATRIX)
            self.plan[A.FIELD] = matrix.plan_selection(NONCE, supervisor.CAPSULE.DOCUMENTS_STOPPED)
            for phase in ("replacement", "restoration"):
                with self.subTest(phase=phase):
                    kind, version, token = supervisor.checkpoint(self.plan, NONCE, phase)
                    self.assertEqual((kind, version, token),
                                     (self.receipt.PHASE_KIND, matrix.PROVIDERS[phase][1], matrix.phase_nonce(NONCE, phase)))
            with self.assertRaisesRegex(ValueError, "vendor ScreenCast"):
                supervisor.checkpoint(self.plan, NONCE, None)


if __name__ == "__main__":
    unittest.main()
