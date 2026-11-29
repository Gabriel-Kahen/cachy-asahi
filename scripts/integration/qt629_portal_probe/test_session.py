# SPDX-License-Identifier: MIT
"""ScreenCast refusal controls with no compositor, devices or media server."""

from contextlib import ExitStack
import json
from pathlib import Path
from runpy import run_path
import select
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


S = SimpleNamespace(**run_path(str(Path(__file__).with_name("session.py"))))
NONCE = "b" * 32
DIGEST = "a" * 64


class SessionTests(unittest.TestCase):
    def test_runtime_helper_refusals_report_only_stage_reason_and_limit(self):
        private = "private command arguments and session address"
        for cause, reason in (
            (ValueError("Probe helper timed out"), "timed out"),
            (ValueError("Unexpected helper output"), "exceeded its output limit"),
            (ValueError("Unexpected private bus peer PID reply"), "returned an invalid bus PID"),
            (ValueError("Owned process needed forced termination: probe helper"), "needed forced termination"),
            (ValueError(private), "refused"),
            (OSError(private), "could not run"),
            (subprocess.TimeoutExpired([private], 38, output=private, stderr=private), "timed out"),
        ):
            with self.subTest(reason=reason), self.assertRaises(ValueError) as stopped:
                with S.helper_step("PipeWire frame and portal close", 38):
                    raise cause
            self.assertEqual(S.failure_text(stopped.exception),
                             f"PipeWire frame and portal close helper {reason} (time limit 38s)")

    def test_runtime_timeout_retains_the_selected_command_or_bus_step(self):
        noisy = ValueError("Probe helper timed out")
        with patch.object(S.ATSPI, "command", side_effect=noisy) as command:
            with self.assertRaisesRegex(ValueError, r"Package inventory helper timed out \(time limit 5s\)"):
                S.installed("6.12.0-4", {})
            self.assertEqual(command.call_count, 1)
            with self.assertRaisesRegex(ValueError, r"ScreenCast monitor capability helper timed out"):
                S.monitor_supported("unix:path=/private/bus", {})
        with patch.object(S.ATSPI, "bus_pid", side_effect=noisy):
            with self.assertRaisesRegex(ValueError, r"Hyprland backend owner lookup helper timed out"):
                S.bus_owner("unix:path=/private/bus", S.BACKEND, SimpleNamespace(pid=11), {},
                            "Hyprland backend owner lookup")

    def test_picker_timeout_names_action_and_expected_focus_state(self):
        backend = SimpleNamespace(pid=11)
        identity = (12, 99)
        with patch.dict(S.picker_step.__globals__, {"find_picker": lambda _pid: identity}), \
                patch.object(S.ATSPI, "wait", side_effect=lambda check, *_args: check()), \
                patch.object(S.ATSPI, "command", side_effect=ValueError("Probe helper timed out")):
            with self.assertRaisesRegex(ValueError, r"Picker inspect \(focused\) helper timed out"):
                S.picker_step(SimpleNamespace(observer="/private/picker"), {}, backend, object(), identity,
                              "synthetic monitor", "inspect", "focused")

    def test_session_preserves_work_failure_through_compositor_retirement(self):
        def exercise(stack_type, primary):
            def retirement():
                raise ValueError("Owned process needed forced termination: compositor")

            with stack_type() as stack:
                stack.callback(retirement)
                if primary is not None:
                    raise primary

        first = ValueError("Selected portal provider did not become ready")
        with self.assertRaisesRegex(ValueError, "forced termination") as old:
            exercise(ExitStack, first)
        self.assertIs(old.exception.__context__, first)

        first = ValueError("Selected portal provider did not become ready")
        with self.assertRaisesRegex(ValueError, "provider did not become ready") as current:
            exercise(S.session_stack, first)
        self.assertIs(current.exception, first)
        self.assertEqual(S.failure_text(first),
                         "Selected portal provider did not become ready | "
                         "Retirement also held: Owned process needed forced termination: compositor")
        with self.assertRaisesRegex(ValueError, "forced termination"):
            exercise(S.session_stack, None)

    def test_compositor_gets_time_to_retire_without_forcing_its_group(self):
        argv = [sys.executable, "-I", "-B", "-c", """import signal, sys, time
def terminate(_signum, _frame):
    time.sleep(2.35)
    sys.exit(0)
signal.signal(signal.SIGTERM, terminate)
print('ready', flush=True)
while True:
    signal.pause()
"""]

        def ready(process):
            readable, _, _ = select.select([process.stdout], [], [], 3)
            self.assertTrue(readable)
            self.assertEqual(process.stdout.readline(), b"ready\n")

        with self.assertRaisesRegex(ValueError, "forced termination: compositor"):
            with S.ATSPI.owned(argv, S.ATSPI.ENV, {}, "compositor", output=subprocess.PIPE) as process:
                ready(process)

        retired = {}
        with S.compositor_grace(S.ATSPI.owned(argv, S.ATSPI.ENV, retired, "compositor",
                                              output=subprocess.PIPE)) as process:
            ready(process)
        self.assertEqual(retired["compositor"], {"pid": process.pid, "exit": 0, "group_absent_twice": True})

    def test_monitor_requires_exact_source_and_mode(self):
        monitor = dict(name="Virtual-1", width=1024, height=768, x=0, y=0, transform=0, scale=1.0, disabled=False)
        body = json.dumps([monitor]).encode()
        self.assertEqual(S.monitor(body, "Virtual-1", 1024, 768), "Screen 0 at 0, 0 (1024x768) (Virtual-1)")
        for bad in ([monitor, monitor], [monitor | {"scale": True}], [monitor | {"name": "HDMI-A-1"}]):
            with self.assertRaises(ValueError):
                S.monitor(json.dumps(bad).encode(), "Virtual-1", 1024, 768)
    def test_frame_requires_correlated_request_transcript_and_closed_frame(self):
        path = "/org/freedesktop/portal/desktop/request/1_10/"
        requests = [f"QT629_PORTAL_REQUEST {method} {path}{token}_{NONCE}\n".encode()
                    for method, token in (("CreateSession", "create"), ("SelectSources", "select"), ("Start", "start"))]
        terminal = f"QT629_PORTAL_FRAME_SESSION_CLOSED {NONCE} 7 :1.9 42 1024x768 {DIGEST}\n".encode()
        raw = b"".join(requests) + terminal
        frame = S.frame(raw, NONCE, 7, 1024, 768)
        self.assertEqual((frame["portal_pid"], frame["node"]), (7, 42))
        for bad in (terminal, raw + raw, b"".join(reversed(requests)) + terminal,
                    raw.replace(b"/1_10/start_", b"/1_11/start_"),
                    raw.replace(b"/1_10/select_" + NONCE.encode(), b"/1_10/select_" + b"c" * 32),
                    raw.replace(b" 7 ", b" 8 "), raw.replace(b" :1.9 ", b" :1.10 "),
                    raw.replace(b" 1024x768 ", b" 1024x767 "), b"x" * 1025):
            with self.subTest(bad=bad[:160]), self.assertRaises(ValueError):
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
