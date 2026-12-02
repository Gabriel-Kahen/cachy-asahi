# SPDX-License-Identifier: MIT
"""Exercise picker readiness and its scoped backend retirement without QEMU."""

import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
FROZEN = HERE / "frozen/session.py"
ROLE = HERE.parent / "qt629_portal_probe/session.py"
S = {"__file__": str(ROLE)}
exec(compile(FROZEN.read_bytes(), str(FROZEN), "exec"), S)
AT_SPI = SimpleNamespace(**run_path(str(HERE.parent / "qt629_portal_fuse_probe/frozen/atspi.py")))
LIFETIME = SimpleNamespace(**run_path(str(S["PACKAGE_LIFETIME_SOURCE"])))


class PickerPhaseTests(unittest.TestCase):
    def test_delayed_inspection_stays_bound_to_the_same_picker(self):
        elapsed = 0.0

        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds

        def inspect(*_):
            if elapsed < 5:
                return subprocess.CompletedProcess([], 75, b"")
            return subprocess.CompletedProcess([], 0, b"QT629_PICKER 12 frame push-button check-box unfocused inspect\n")

        backend = SimpleNamespace(pid=10, poll=lambda: None)
        witness = SimpleNamespace(poll=lambda: None)
        clock = SimpleNamespace(monotonic=lambda: elapsed, sleep=sleep)
        with patch.dict(S, ATSPI=AT_SPI, find_picker=lambda _pid: (12, 100), helper_command=inspect), \
             patch.dict(AT_SPI.wait.__globals__, time=clock):
            result = S["picker_step"](SimpleNamespace(observer="/private/observer"), {}, backend,
                                      witness, (12, 100), "monitor", "inspect", "unfocused")
        self.assertEqual(elapsed, 5)
        self.assertIn("unfocused inspect", result)

    @unittest.skipUnless(hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"), "Pidfd-enabled Python required")
    def test_backend_owner_reaps_only_its_adopted_child(self):
        leader = "import os\nchild = os.fork()\nif child == 0: os._exit(7)\nprint(child, flush=True)"
        retired = {}
        with S["reaping_scope"](LIFETIME) as cleanup:
            with AT_SPI.owned([sys.executable, "-I", "-B", "-c", leader], AT_SPI.ENV,
                              retired, "backend", output=subprocess.PIPE, cleanup=cleanup) as process:
                raw, errors = process.communicate(timeout=4)
                self.assertEqual(errors, b"")
            self.assertFalse(Path("/proc", str(int(raw))).exists())
        self.assertEqual(retired, {"backend": {"pid": process.pid, "exit": 0, "group_absent_twice": True}})
