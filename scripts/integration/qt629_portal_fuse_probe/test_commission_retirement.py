# SPDX-License-Identifier: MIT
"""Preserve ScreenCast failure evidence through exact Documents retirement."""

from contextlib import contextmanager, nullcontext
import os
from pathlib import Path
from runpy import run_path
import signal
import tempfile
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import Mock, patch


G = SimpleNamespace(**run_path(str(Path(__file__).with_name("commission.py"))))
L = G.L


class RetirementTests(TestCase):
    def test_census_reads_bounded_stat_instead_of_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory)
            pid = 81
            child = proc / str(pid)
            child.mkdir()
            owner = os.getpid()
            raw = f'{pid} (wayland)\nworker) Z {owner} 71 71 ' + "0 " * 15 + "732\n"
            (child / "stat").write_text(raw)
            (child / "cmdline").write_text("private arguments")
            with patch.dict(L.process_record.__globals__, {"PROC": proc}):
                self.assertEqual(L.process(pid), (pid, 732, owner, 71, 71, b"Z"))
                census = L.adoptee_census({pid, *range(82, 102)})
            self.assertIn(f'{pid}/732/{owner}/71/71/Z/"wayland)\\nworker"', census)
            self.assertIn("omitted", census)
            self.assertNotIn("private arguments", census)
            self.assertNotIn("\n", census)
            self.assertLessEqual(len(census), 290)

    def test_pidfd_drain_distinguishes_already_exited_and_signaled(self):
        exited = Mock(side_effect=[True, True, False, True])
        with (patch.dict(L.drain_adoptees.__globals__,
                        {"children": Mock(side_effect=[{81, 82}, set(), set()]), "pidfd": nullcontext,
                         "pidfd_exited": exited}),
              patch.object(L.os, "waitpid", side_effect=lambda pid, _: (pid, 0)),
              patch.object(L.signal, "pidfd_send_signal") as send, patch.object(L.time, "sleep")):
            disposition = []
            L.drain_adoptees(disposition)
        self.assertEqual(disposition, [(81, "already-exited"), (82, "SIGKILL-sent")])
        send.assert_called_once_with(82, signal.SIGKILL)

    def test_failed_continuation_naturally_retires_the_bound_helper_and_stays_held(self):
        for residual in (False, True):
            with self.subTest(residual=residual), tempfile.TemporaryDirectory() as directory:
                self.simulate_continuation(Path(directory), residual)

    def simulate_continuation(self, target, residual):
        runtime = Path("/tmp/qtc-abcdefgh")
        (target / "tmp/documents-witness").mkdir(parents=True)
        point = target / runtime.relative_to("/") / "doc"
        point.parent.mkdir()
        (point.parent / "bus").touch()
        ns = Path("/proc/self/ns/mnt").stat()
        binaries = dict.fromkeys((G.STORE, G.HELPER, G.P.DOCUMENTS_EXEC), object())
        bus, store, doc = (Mock(pid=pid, returncode=None, poll=Mock(return_value=None)) for pid in (22, 23, 24))
        active = iter((bus, store, doc))
        trace = []
        helper = (25, 97, 100)
        live = {"id": 9, "device": "0:1", "point": str(point), "filesystem": "fuse.portal"}
        ready = {"documents": {"pid": doc.pid, "start_ticks": 90, "mount_namespace": ns.st_ino},
                 "mount": live | {"point": str(runtime / "doc")}}
        primary = ValueError("Correlated ScreenCast frame refused")

        @contextmanager
        def service(*_args):
            process = next(active)
            trace.append(f"start {process.pid}")
            try:
                yield process, 51
            finally:
                trace.append(f"retire {process.pid}")
                if residual and process is bus:
                    raise OSError("Bus retirement did not finish")

        @contextmanager
        def bind(*_args):
            trace.append("bind helper")
            try:
                yield helper
            finally:
                trace.append("release helper pidfd")

        def continuation(*_args):
            trace.append("continuation")
            raise primary

        def stop(process, fd, *, expected):
            self.assertEqual((process, fd, expected), (doc, 51, 0))
            trace.append("Documents TERM")
            process.returncode = 0

        def reap(selected):
            self.assertEqual(selected, helper)
            trace.append("reap exact helper")
            if residual:
                raise OSError("Helper did not retire naturally")
            return {"pid": helper[0]}

        def stopped(pid, mount_absent, namespace):
            self.assertEqual(pid, helper[0])
            self.assertTrue(mount_absent() and namespace())
            trace.append("verify stopped while bound")

        def drain(disposition):
            trace.append("recovery")
            disposition.append((25, "already-exited"))
            raise OSError("Recovery wait refused")

        with (patch.dict(G.session.__globals__, {"TARGET": target, "own_runtime": lambda: runtime,
                                                  "service": service, "store_owner": lambda _address, pid, **_: pid,
                                                  "mount_rows": lambda _: {"9": None}, "observe": lambda *_, **__: ready,
                                                  "stop": stop, "snapshot": lambda: {}}),
              patch.object(G.ATSPI, "peer"), patch.object(G.ATSPI, "wait", side_effect=lambda check, *_: check()),
              patch.object(G.P, "read", return_value=b"mount table"), patch.object(G.P, "document_mount", return_value=live),
              patch.object(L, "identity", return_value=(doc.pid, 90)), patch.object(L, "credentials"),
              patch.object(L, "bind_helper", side_effect=bind), patch.object(L, "reap_helper", side_effect=reap),
              patch.object(L, "stopped", side_effect=stopped), patch.object(L, "children", return_value={25} if residual else set()),
              patch.object(L, "adoptee_census", return_value='[pid/start_ticks/ppid/pgid/sid/state/comm] 25/97/21/25/25/Z/"fusermount3"'),
              patch.object(L, "drain_adoptees", side_effect=drain), self.assertRaises(ValueError) as refused):
            G.session("0" * 32, ns, binaries, "/probe.py", {}, continuation=continuation)

        self.assertIs(refused.exception, primary)
        self.assertEqual(trace, ["start 22", "start 23", "start 24", "bind helper", "continuation", "Documents TERM",
                                 "reap exact helper", *([] if residual else ["verify stopped while bound"]),
                                 "release helper pidfd", "retire 24", "retire 23", "retire 22",
                                 *(["recovery"] if residual else [])])
        message = G.failure_text(refused.exception)
        self.assertTrue(message.startswith("Correlated ScreenCast frame refused"))
        self.assertLessEqual(len(message), 1000)
        if residual:
            for fragment in ("Helper did not retire naturally", "Bus retirement did not finish",
                             '25/97/21/25/25/Z/"fusermount3"', "25/already-exited", "Recovery wait refused"):
                self.assertIn(fragment, message)
            self.assertNotIn("SIGKILL", message)


if __name__ == "__main__":
    main()
