# SPDX-License-Identifier: MIT
"""ScreenCast refusal controls with no compositor, devices or media server."""

from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
from runpy import run_path
import select
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


S = SimpleNamespace(**run_path(str(Path(__file__).with_name("session.py"))))
NONCE = "b" * 32
DIGEST = "a" * 64
MODE = dict(name="Virtual-1", width=1024, height=768, x=0, y=0, transform=0, scale=1.0, disabled=False)
MONITOR_BODY = json.dumps([MODE]).encode()
MONITOR_LABEL = "Screen 0 at 0, 0 (1024x768) (Virtual-1)"
DOCUMENTS_READY = {
    "status": "PASS_DOCUMENTS_FUSE_READINESS_ONLY", "nonce": NONCE, "retirement": "NOT RUN",
    "screencast": "NOT RUN", "physical_m2": "NOT RUN",
    "documents": {"pid": 22, "supervisor_pid": 20, "start_ticks": 185,
                  "mount_namespace": 701, "owner": ":1.3"},
    "mount": {"id": 82, "device": "0:13", "point": "/tmp/qtc-4s926lsv/doc", "filesystem": "fuse.portal"},
}


class MonitorClock:
    def __init__(self):
        self.now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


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
        self.assertEqual(S.monitor(MONITOR_BODY, "Virtual-1", 1024, 768), MONITOR_LABEL)
        for bad in ([MODE, MODE], [MODE | {"scale": True}], [MODE | {"name": "HDMI-A-1"}]):
            with self.assertRaises(ValueError):
                S.monitor(json.dumps(bad).encode(), "Virtual-1", 1024, 768)

    def test_monitor_retries_transient_replies_then_requires_valid_mode(self):
        env = {"HYPRLAND_INSTANCE_SIGNATURE": "owned", "WAYLAND_DISPLAY": "wayland-owned"}
        process = Mock()
        process.poll.return_value = None
        for timeout in (ValueError("Probe helper timed out"), subprocess.TimeoutExpired("hyprctl", 4)):
            clock = MonitorClock()
            replies = [timeout, SimpleNamespace(returncode=6, stdout=b""),
                       SimpleNamespace(returncode=0, stdout=b"[]\n"),
                       SimpleNamespace(returncode=0, stdout=MONITOR_BODY)]
            with self.subTest(timeout=type(timeout).__name__), \
                    patch.dict(S.await_monitor.__globals__, {"time": clock}), \
                    patch.object(S.ATSPI, "command", side_effect=replies) as command:
                self.assertEqual(S.await_monitor(env, (process,), "Virtual-1", 1024, 768), MONITOR_LABEL)
                self.assertEqual(command.call_count, 4)
                for attempt in command.call_args_list:
                    self.assertEqual(attempt.args, (["/usr/bin/hyprctl", "-j", "monitors"], env))
                    self.assertEqual(attempt.kwargs, {"seconds": 4})
                self.assertEqual(clock.now, 0.75)

    def test_monitor_caps_attempts_at_readiness_deadline_and_reports_last_timeout(self):
        clock = MonitorClock()

        def timed_out(_argv, _env, *, seconds):
            clock.sleep(seconds)
            raise ValueError("Probe helper timed out")

        with patch.dict(S.await_monitor.__globals__, {"time": clock}), \
                patch.object(S.ATSPI, "command", side_effect=timed_out) as command:
            with self.assertRaisesRegex(ValueError, r"did not become ready within 15s .*timed out.*2\.25s"):
                S.await_monitor({}, (), "Virtual-1", 1024, 768)
        self.assertEqual([attempt.kwargs["seconds"] for attempt in command.call_args_list], [4, 4, 4, 2.25])
        self.assertEqual(clock.now, 15)

    def test_monitor_does_not_retry_failed_cleanup_or_invalid_output(self):
        for reply, failure in (
            (ValueError("Owned process needed forced termination: probe helper"), "needed forced termination"),
            (ValueError("Unexpected helper output"), "output limit"),
            (SimpleNamespace(returncode=1, stdout=b"[]\n"), "compositor IPC failed"),
            (SimpleNamespace(returncode=0, stdout=b"unparseable"), "Expecting value"),
            (SimpleNamespace(returncode=0, stdout=json.dumps([MODE | {"width": 1}]).encode()),
             "does not match the selected synthetic mode"),
        ):
            with self.subTest(failure=failure), patch.object(S.ATSPI, "command", side_effect=[reply]) as command:
                with self.assertRaisesRegex(ValueError, failure):
                    S.await_monitor({}, (), "Virtual-1", 1024, 768)
                self.assertEqual(command.call_count, 1)

    def test_monitor_refuses_a_late_success_or_owned_process_exit(self):
        clock = MonitorClock()

        def late(_argv, _env, *, seconds):
            clock.sleep(15.01)
            return SimpleNamespace(returncode=0, stdout=MONITOR_BODY)

        with patch.dict(S.await_monitor.__globals__, {"time": clock}), \
                patch.object(S.ATSPI, "command", side_effect=late):
            with self.assertRaisesRegex(ValueError, "reply arrived after 15s"):
                S.await_monitor({}, (), "Virtual-1", 1024, 768)
        process = Mock()
        process.poll.side_effect = [None, 0]
        with patch.object(S.ATSPI, "command", return_value=SimpleNamespace(returncode=0, stdout=MONITOR_BODY)):
            with self.assertRaisesRegex(ValueError, "Owned helper exited during synthetic monitor"):
                S.await_monitor({}, (process,), "Virtual-1", 1024, 768)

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

    def test_shared_documents_requires_exact_handoff_and_vendor_qt(self):
        runtime = Path("/tmp/qtc-4s926lsv")
        args = dict(preflight_only=False, qt_version="6.12.0-3", seat_pid=24, documents_runtime=runtime,
                    documents_bus_pid=21, documents_permission_store_pid=23, documents_pid=22,
                    documents_supervisor_pid=20, documents_probe=S.DOCUMENTS_PROBE, documents_probe_sha256=DIGEST)
        self.assertIsNone(S.documents_scope(SimpleNamespace()))
        with (patch.object(S.os, "getppid", return_value=20),
              patch.object(Path, "resolve", autospec=True, side_effect=lambda path, **_: path)):
            self.assertEqual(S.documents_scope(SimpleNamespace(**args)).runtime, runtime)
            for changes in ({"documents_bus_pid": 22}, {"documents_supervisor_pid": 30},
                            {"qt_version": "6.12.0-4"}, {"preflight_only": True},
                            {"documents_runtime": Path("/tmp/qtc-oversized")}, {"documents_pid": None}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    S.documents_scope(SimpleNamespace(**(args | changes)))

    def test_documents_readiness_uses_pinned_witness_and_stable_shared_services(self):
        shared = SimpleNamespace(runtime=Path("/tmp/qtc-4s926lsv"), bus_pid=21, permission_store_pid=23,
                                 pid=22, supervisor_pid=20, probe=S.DOCUMENTS_PROBE, probe_sha256=DIGEST)
        address = "unix:path=" + str(shared.runtime / "bus")
        status = SimpleNamespace(returncode=0, stderr=b"", stdout=json.dumps(DOCUMENTS_READY).encode())
        command = Mock(return_value=status)
        services = Mock(return_value=("socket", 40))
        pin = Mock(return_value=DIGEST)
        with patch.dict(S.documents_readiness.__globals__, {"helper_command": command, "shared_services": services,
                                                             "witness_source": pin}):
            args = SimpleNamespace(nonce=NONCE)
            self.assertEqual(S.documents_readiness(args, shared, address), (DOCUMENTS_READY, ("socket", 40)))
            call = command.call_args
            self.assertEqual(call.args[1][-8:], ["--runtime", str(shared.runtime), "--bus-pid", "21",
                                                 "--documents-pid", "22", "--supervisor-pid", "20"])
            self.assertEqual(call.kwargs["seconds"], 12)
            services.side_effect = [("socket", 40), ("socket", 41)]
            with self.assertRaisesRegex(ValueError, "scope or identity differs"):
                S.documents_readiness(args, shared, address)
            services.side_effect = None
            pin.return_value = "f" * 64
            command.reset_mock()
            with self.assertRaisesRegex(ValueError, "witness or its dependency differs"):
                S.documents_readiness(args, shared, address)
            command.assert_not_called()

    def test_shared_runtime_checks_documents_around_closed_frame_and_retires_only_local_groups(self):
        requests = "".join(f"QT629_PORTAL_REQUEST {method} /org/freedesktop/portal/desktop/request/"
                           f"1_10/{token}_{NONCE}\n" for method, token in
                           (("CreateSession", "create"), ("SelectSources", "select"), ("Start", "start")))
        transcript = requests + f"QT629_PORTAL_FRAME_SESSION_CLOSED {NONCE} 35 :1.9 42 1024x768 {DIGEST}\n"
        args = SimpleNamespace(nonce=NONCE, width=1024, height=768, seat_pid=24, seat_socket=Path("/run/seatd.sock"),
                               qt_version="6.12.0-3", preflight_only=False, witness=Path("/bin/witness"),
                               observer=Path("/bin/observer"), gbm_probe=Path("/bin/gbm"),
                               witness_sha256=DIGEST, observer_sha256=DIGEST, gbm_probe_sha256=DIGEST)
        events = []
        pids = dict(zip(("registry", "pipewire", "wireplumber", "compositor", "backend", "portal", "witness"),
                        range(30, 37), strict=True))

        @contextmanager
        def owned(_argv, env, retired, role, **_options):
            events.append("start " + role)
            self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], "unix:path=" + str(runtime / "bus"))
            self.assertEqual(env["XDG_RUNTIME_DIR"], str(runtime))
            self.assertNotEqual(env["HOME"], str(runtime))
            if role == "pipewire":
                (runtime / "pipewire-0").touch()
            try:
                yield SimpleNamespace(pid=pids[role], returncode=0, poll=lambda: None,
                                      communicate=lambda **_: (transcript.encode(), b""))
            finally:
                events.append("retire " + role)
                retired[role] = {"pid": pids[role], "group_absent_twice": True, "exit": 0}
                if role == "pipewire":
                    (runtime / "pipewire-0").unlink()

        def readiness(*_):
            events.append("Documents ready")
            return next(observations), ("socket", 40)

        def frame(*argv):
            events.append("frame closed")
            return S.frame(*argv)

        shell = {"documents_scope": lambda _: shared, "documents_readiness": readiness,
                 "shared_services": lambda *_: ("socket", 40), "installed": lambda *_, **__: {},
                 "verify_seat": lambda *_: None, "virtual_output": lambda: (Path("/dev/dri/card0"), "Virtual-1"),
                 "gbm_result": lambda _: {}, "bus_owner": lambda *_: True,
                 "compositor_grace": lambda process: process, "sockets": lambda *_: {"WAYLAND_DISPLAY": "wayland-0"},
                 "await_monitor": lambda *_: MONITOR_LABEL, "monitor_supported": lambda *_: True,
                 "find_picker": Mock(side_effect=[(70, 99), None]), "picker_step": lambda *_: "observed", "frame": frame}
        for change in (False, True):
            events.clear()
            shell["find_picker"].side_effect = [(70, 99), None]
            observations = iter((DOCUMENTS_READY, DOCUMENTS_READY | {"mount": None} if change else DOCUMENTS_READY))
            with TemporaryDirectory() as temporary:
                runtime = Path(temporary)
                (runtime / "bus").touch()
                (runtime / "doc").mkdir()
                shared = SimpleNamespace(runtime=runtime, bus_pid=21, permission_store_pid=23)
                with (patch.dict(S.run.__globals__, shell), patch.object(S.ATSPI, "guest"),
                      patch.object(S.ATSPI, "executable", return_value={"sha256": DIGEST}),
                      patch.object(S.ATSPI, "peer"), patch.object(S.ATSPI, "owned", side_effect=owned),
                      patch.object(S.ATSPI, "wait", side_effect=lambda check, *_: check()),
                      patch.object(S.VIRTUAL, "bounded", return_value={"error": None, "returncode": 0, "stdout": b""})):
                    if change:
                        with self.assertRaisesRegex(ValueError, "Shared Documents changed"):
                            S.run(args)
                    else:
                        result = S.run(args)
                        self.assertEqual(result["transcript"], transcript)
                        self.assertEqual(result["documents"], {"before": DOCUMENTS_READY, "after": DOCUMENTS_READY,
                                                               "bus_pid": 21, "permission_store_pid": 23})
                        self.assertEqual(result["retired"].keys(), S.DOCUMENTS_RETIRED)
                self.assertEqual({path.name for path in runtime.iterdir()}, {"doc", "bus"})
            self.assertEqual([event for event in events if event in ("Documents ready", "frame closed", "start portal")],
                             ["Documents ready", "start portal", "frame closed", "Documents ready"])
            self.assertEqual({event.removeprefix("retire ") for event in events if event.startswith("retire ")},
                             S.DOCUMENTS_RETIRED)


if __name__ == "__main__":
    unittest.main()
