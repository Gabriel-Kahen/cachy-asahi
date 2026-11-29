# SPDX-License-Identifier: MIT
"""Check XWayland ownership on a proc layout without per-task child lists."""

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


R = run_path(str(Path(__file__).with_name("run.py")))
observe = R["xwayland_process"]


class ProcessTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.proc = root / "proc"
        self.proc.mkdir()
        self.executable = root / "Xwayland"
        self.executable.touch()
        self.enterContext(patch.dict(observe.__globals__, XWAYLAND=self.executable))
        self.weston = SimpleNamespace(pid=33)
        self.task(self.weston.pid, 1)

    def task(self, pid, parent, start=31):
        folder = self.proc / str(pid)
        folder.mkdir(exist_ok=True)
        fields = " ".join(["S", str(parent), *["0"] * 17, str(start)])
        (folder / "stat").write_text(f"{pid} (wayland ) test) {fields}\n")
        return folder

    def executable_child(self, pid, parent):
        folder = self.task(pid, parent)
        command = [str(self.executable), ":0", "-rootless", "-listenfd", "4", "-listenfd", "5",
                   "-displayfd", "6", "-wm", "7", "-terminate"]
        (folder / "cmdline").write_bytes(("\0".join(command) + "\0").encode())
        (folder / "status").write_text("Uid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\n")
        (folder / "exe").symlink_to(self.executable)
        return folder

    def test_finds_only_exact_child_without_optional_proc_children(self):
        self.executable_child(41, 2)
        (self.proc / "47").mkdir()  # A different process exited during the census.
        self.assertIsNone(observe(self.weston, ":0", self.proc))
        self.executable_child(55, self.weston.pid)
        self.assertEqual(observe(self.weston, ":0", self.proc), dict(pid=55, start_ticks=31))

    def test_pid_reused_after_census_is_refused(self):
        child = self.executable_child(55, self.weston.pid)
        original = R["process_identity"]
        seen = []

        def replaced(folder):
            identity = original(folder)
            if folder == child:
                seen.append(folder)
                if len(seen) == 2:
                    return identity[0], identity[1] + 1
            return identity

        with patch.dict(observe.__globals__, process_identity=replaced):
            with self.assertRaisesRegex(ValueError, "XWayland child identity changed"):
                observe(self.weston, ":0", self.proc)

    def test_extra_children_and_tcp_listener_are_refused(self):
        self.executable_child(55, self.weston.pid)
        self.task(70, self.weston.pid)
        with self.assertRaisesRegex(ValueError, "Unexpected Weston process children"):
            observe(self.weston, ":0", self.proc)
        self.task(70, 1)
        (self.proc / "net").mkdir()
        (self.proc / "net/tcp").write_text("header\n0: 00000000:1770 00000000:0000 0A\n")
        with self.assertRaisesRegex(ValueError, "unexpected TCP listener"):
            observe(self.weston, ":0", self.proc)

    def test_census_refuses_to_exceed_its_budget(self):
        self.task(50, 1)
        with patch.dict(observe.__globals__, PROC_TASK_CAP=1):
            with self.assertRaisesRegex(ValueError, "Too many processes"):
                observe(self.weston, ":0", self.proc)


if __name__ == "__main__":
    unittest.main()
