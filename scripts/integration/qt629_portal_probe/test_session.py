# SPDX-License-Identifier: MIT
"""ScreenCast refusal controls with no compositor, devices or media server."""

import json
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


S = SimpleNamespace(**run_path(str(Path(__file__).with_name("session.py"))))
NONCE = "b" * 32
DIGEST = "a" * 64


class SessionTests(unittest.TestCase):
    def test_monitor_and_frame_require_exact_source_and_mode(self):
        monitor = dict(name="Virtual-1", width=1024, height=768, x=0, y=0, transform=0, scale=1.0, disabled=False)
        body = json.dumps([monitor]).encode()
        self.assertEqual(S.monitor(body, "Virtual-1", 1024, 768), "Screen 0 at 0, 0 (1024x768) (Virtual-1)")
        for bad in ([monitor, monitor], [monitor | {"scale": True}], [monitor | {"name": "HDMI-A-1"}]):
            with self.assertRaises(ValueError):
                S.monitor(json.dumps(bad).encode(), "Virtual-1", 1024, 768)
        raw = f"QT629_PORTAL_FRAME_SESSION_CLOSED {NONCE} 7 :1.9 42 1024x768 {DIGEST}\n".encode()
        frame = S.frame(raw, NONCE, 7, 1024, 768)
        self.assertEqual((frame["portal_pid"], frame["node"]), (7, 42))
        for bad in (raw + raw, raw.replace(b" 7 ", b" 8 "), raw.replace(b" 1024x768 ", b" 1024x767 ")):
            with self.assertRaises(ValueError):
                S.frame(bad, NONCE, 7, 1024, 768)

    def test_gbm_requires_real_allocator_evidence_before_portal(self):
        row = dict(schema=1, status="PASS", scope="guest_software_gbm_egl_only", stage="complete",
                   failure=None, prime_caps=3, modifier=0, renderer="llvmpipe", verified_pixels=4096,
                   expected_rgba=[255, 0, 255, 255])
        self.assertEqual(S.gbm_result(json.dumps(row))["verified_pixels"], 4096)
        for change in ({"prime_caps": 1}, {"modifier": 1}, {"renderer": "unknown"}, {"verified_pixels": 4095}):
            with self.assertRaisesRegex(ValueError, "DRM/GBM"):
                S.gbm_result(json.dumps(row | change))

    def test_picker_must_be_the_exact_executable_and_direct_child(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            picker = root / "picker"
            picker.write_bytes(b"modeled picker")
            proc = root / "proc"
            proc.mkdir()
            pid = proc / "19"
            pid.mkdir()
            (pid / "exe").symlink_to(picker)

            def state(parent, group, session):
                (pid / "stat").write_text(f"19 (including ) and spaces) S {parent} {group} {session} "
                                          + "0 " * 15 + "77\n")

            with patch.dict(S.find_picker.__globals__, {"PICKER": str(picker)}):
                state(11, 11, 11)
                self.assertEqual(S.find_picker(11, proc), (19, 77))
                state(11, 12, 12)
                self.assertIsNone(S.find_picker(11, proc))
                state(12, 11, 11)
                with self.assertRaisesRegex(ValueError, "backend's child"):
                    S.find_picker(11, proc)

    def test_observer_requires_the_expected_focus_and_action(self):
        marker = b"QT629_PICKER 19 frame push-button check-box focused inspect\n"
        self.assertEqual(S.observation(marker, 19, "inspect", "focused"), marker.decode().strip())
        with self.assertRaises(ValueError):
            S.observation(marker, 19, "select", "focused")
        with self.assertRaises(ValueError):
            S.observation(marker, 19, "inspect", "unfocused")

    def test_guest_guard_runs_before_any_package_or_device_actions(self):
        with patch.object(S.ATSPI, "guest", side_effect=ValueError("outside guest")), \
                patch.object(S.ATSPI, "executable") as binary:
            with self.assertRaisesRegex(ValueError, "outside guest"):
                S.run(SimpleNamespace(nonce=NONCE))
            binary.assert_not_called()


if __name__ == "__main__":
    unittest.main()
