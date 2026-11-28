# SPDX-License-Identifier: MIT
"""Inert evidence controls. No program, bus, Wayland socket or guest starts."""

import copy
from contextlib import nullcontext
import json
import os
from pathlib import Path
from runpy import run_path
import signal
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch


RUN = run_path(str(Path(__file__).with_name("run.py")))
PID = 235
TOKEN = "bc" * 16


def event(phase):
    def node(label, role, path):
        return {"name": label + " " + TOKEN, "role": role, "path": "/org/a11y/" + path}

    return {"pid": PID, "bus": ":1.3", "phase": phase, "window": node("Qt bridge", "dialog", "A"),
            "initial": node("Initial", "push-button", "B") | {"focused": phase == "before"},
            "target": node("Target", "push-button", "C") | {"focused": phase == "after"}}


def parse(value, phase="before"):
    return RUN["snapshot"](json.dumps(value).encode(), PID, TOKEN, phase)


class EvidenceTests(unittest.TestCase):
    def test_exact_objects_across_the_observed_focus_transition(self):
        before, after = parse(event("before")), parse(event("after"), "after")
        RUN["transition"](before, after)
        self.assertTrue(before["initial"]["focused"])
        self.assertTrue(after["target"]["focused"])

    def test_wrong_pid_token_phase_or_bus(self):
        cases = (
            ({"pid": PID + 1}, "identity"), ({"pid": True}, "identity"),
            ({"phase": "after"}, "phase"), ({"bus": "org.a11y.atspi.Registry"}, "identity"),
            ({"window": event("before")["window"] | {"name": "Qt bridge " + "de" * 16}}, "object"),
        )
        for drift, error in cases:
            with self.subTest(drift=drift), self.assertRaisesRegex(ValueError, error):
                parse(event("before") | drift)

    def test_wrong_role_duplicate_path_and_foreign_object_path(self):
        for drift in ({"role": "label"}, {"path": "/org/a11y/A"}, {"path": "/org/a11y/../A"}):
            with self.subTest(drift=drift), self.assertRaisesRegex(ValueError, "accessible object"):
                row = event("before")
                row["target"].update(drift)
                parse(row)

    def test_focus_fields_require_real_before_and_after_booleans(self):
        for phase, drift in (("before", {"focused": 1}), ("before", {"focused": False}), ("after", {"focused": True})):
            with self.subTest(phase=phase, drift=drift), self.assertRaisesRegex(ValueError, "Focus did not move"):
                row = event(phase)
                row["initial"].update(drift)
                parse(row, phase)

    def test_duplicate_json_field_is_refused(self):
        body = json.dumps(event("before")).encode().replace(b'"pid": 235', b'"pid": 236, "pid": 235')
        with self.assertRaisesRegex(ValueError, "Duplicate observer field"):
            RUN["snapshot"](body, PID, TOKEN, "before")

    def test_distinct_bus_or_accessible_object_cannot_complete_transition(self):
        before = parse(event("before"))
        for mutation in ({"bus": ":1.5"}, {"target": event("after")["target"] | {"path": "/org/a11y/D"}}):
            after = parse(copy.deepcopy(event("after")) | mutation, "after")
            with self.assertRaisesRegex(ValueError, "changed between observations"):
                RUN["transition"](before, after)

    def test_wrong_private_bus_pid_reply_is_refused(self):
        command = Mock(return_value=SimpleNamespace(returncode=0, stdout=b"s 235\n"))
        with patch.dict(RUN["bus_pid"].__globals__, command=command):
            with self.assertRaisesRegex(ValueError, "peer PID reply"):
                RUN["bus_pid"]("unix:path=/tmp/private/bus", ":1.3", {})
        argv, _ = command.call_args.args
        self.assertIn("--auto-start=no", argv)
        self.assertIn("--address=unix:path=/tmp/private/bus", argv)

    def test_guest_refusal_precedes_socket_or_process_access(self):
        guest = Mock(side_effect=ValueError("wrong guest"))
        peer = Mock(side_effect=AssertionError("socket access"))
        with patch.dict(RUN["run"].__globals__, guest=guest, peer=peer), self.assertRaisesRegex(ValueError, "wrong guest"):
            RUN["run"](SimpleNamespace(guest_nonce=TOKEN))
        peer.assert_not_called()

    def test_executable_identity_ignores_atime_and_checks_mtime(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture"
            body = b"\x7fELFsynthetic"
            path.write_bytes(body)
            path.chmod(0o700)
            before = path.stat()
            fields = {name: getattr(before, name) for name in dir(before) if name.startswith("st_")}
            later = SimpleNamespace(**(fields | {"st_atime_ns": before.st_atime_ns + 1}))
            with patch.dict(RUN["executable"].__globals__, USER=os.getuid()):
                with patch.object(RUN["os"], "fstat", side_effect=[before, later]):
                    self.assertEqual(RUN["executable"](path)["bytes"], len(body))
                later.st_mtime_ns += 1
                with patch.object(RUN["os"], "fstat", side_effect=[before, later]):
                    with self.assertRaisesRegex(ValueError, "Fixture binary changed"):
                        RUN["executable"](path)

    def test_owned_group_is_retired_even_if_its_leader_exited(self):
        process = SimpleNamespace(pid=PID, poll=Mock(return_value=0), returncode=0)
        send = Mock(side_effect=[True, False, False])
        with patch.dict(RUN["retire"].__globals__, group_signal=send, group_absent=Mock(return_value=True)):
            self.assertEqual(RUN["retire"](process, "fixture")["exit"], 0)
        self.assertEqual(send.call_args_list, [call(PID, signal.SIGTERM), call(PID, 0), call(PID, 0)])

    def test_forced_group_cleanup_cannot_earn_pass(self):
        process = SimpleNamespace(pid=PID, poll=Mock(return_value=0), returncode=0)
        send = Mock(side_effect=[True, True, False, False])
        absent = Mock(side_effect=[False, True])
        with patch.dict(RUN["retire"].__globals__, group_signal=send, group_absent=absent):
            with self.assertRaisesRegex(ValueError, "forced termination"):
                RUN["retire"](process, "fixture")
        self.assertEqual(absent.call_args_list, [call(process, 2), call(process, 2)])
        self.assertIn(call(PID, signal.SIGKILL), send.call_args_list)

    def test_helper_pipe_is_capped_during_read(self):
        process = SimpleNamespace(stdout=object(), stderr=object())
        selector = Mock()
        selector.get_map.return_value = {11: object()}
        selector.register.side_effect = lambda stream, _, body: setattr(
            selector, "select", Mock(return_value=[(SimpleNamespace(fd=11, data=body), 1)]))
        read = Mock(return_value=b"x" * 4097)
        with patch.dict(RUN["command"].__globals__, owned=Mock(return_value=nullcontext(process))):
            with patch.object(RUN["selectors"], "DefaultSelector", return_value=nullcontext(selector)):
                with patch.object(RUN["os"], "read", read), self.assertRaisesRegex(ValueError, "helper output"):
                    RUN["command"](["inert"], {})
        read.assert_called_once_with(11, 4097)


if __name__ == "__main__":
    unittest.main()
