# SPDX-License-Identifier: MIT
"""No-guest checks for the admission, boot and receipt export seams."""

from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "screencast_actor.py")))
S = A.CAPSULE
N = "00000000" + "c" * 24


class ScreenCastSelection(unittest.TestCase):
    def setUp(self):
        self.base = A.C.qemu_argv(Path("/out/qt629"), N, "00000001-01", "a" * 64, "b" * 64)

    def derive(self, base):
        return S.derive(base, kind=S.KIND, nonce=N, base_sha256=S.argv_digest(base), actor=S.ACTOR, pins=S.PINS)

    def test_argv_preserves_offline_geometry(self):
        argv = self.derive(self.base)
        self.assertEqual(argv[11:14], ["-m", "3072", "-nodefaults"])
        self.assertEqual(argv[23], "/out/qt629/ScreenCast-Image")
        self.assertEqual(argv[48:], S.DEVICE_ARGS)
        self.assertEqual([i for i in range(48) if self.base[i] != argv[i]], [12, 23, 25, 41])
        self.assertEqual(argv[41], self.base[41] + ",cache=none")
        S.boot_binding(argv[25], N)

    def test_refuses_document_only_or_repeated_binding(self):
        command = self.derive(self.base)[25]
        for extra in (S.DOC.MARKERS[1], S.INTEGRATED, S.SC.REQUEST):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                S.boot_binding(command + " " + extra, N)
        with self.assertRaises(ValueError):
            S.boot_binding(command.replace(S.INTEGRATED, ""), N)

    def test_wrong_base_is_refused_after_rehash(self):
        for index, wrong in ((12, "2048"), (18, "stdio"), (33, "rw"), (25, self.base[25].replace("00000001", "00000000"))):
            row = self.base.copy()
            row[index] = wrong
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.derive(row)

    def test_cleanup_preserves_the_popen_leader_status(self):
        atspi = run_path(str(A.D.AT_SPI_SOURCE))
        leader = Mock(pid=700, returncode=None)
        events = []

        def poll():
            events.append("poll")
            leader.returncode = 0
            return 0

        def cleanup(pid):
            self.assertEqual((pid, leader.returncode), (700, 0))
            events.append("reap")

        leader.poll.side_effect = poll
        namespace = atspi["retire"].__globals__
        with patch.dict(namespace, {"group_signal": Mock(return_value=False),
                                    "time": SimpleNamespace(sleep=lambda _: None)}):
            receipt = atspi["retire"](leader, "fixture", cleanup=cleanup)
        self.assertEqual(events, ["poll", "reap"] * 3)
        self.assertEqual(receipt, {"pid": 700, "exit": 0, "group_absent_twice": True})

    def test_scoped_reaper_never_converts_forced_termination_to_pass(self):
        atspi = run_path(str(A.D.AT_SPI_SOURCE))
        leader = Mock(pid=700, returncode=0)
        leader.poll.return_value = 0
        signals = Mock(side_effect=[True, True, False, False])
        namespace = atspi["retire"].__globals__
        with patch.dict(namespace, {"group_signal": signals, "group_absent": Mock(side_effect=[False, True]),
                                    "time": SimpleNamespace(sleep=lambda _: None)}):
            with self.assertRaisesRegex(ValueError, "needed forced termination"):
                atspi["retire"](leader, "fixture", cleanup=Mock())
        self.assertEqual([call.args[1] for call in signals.call_args_list[:2]], [15, 9])

    def test_plan_sources_and_result_are_exclusive(self):
        _, pins = A.selection()
        row = A.add_checkpoint({"nonce": N}, pins)
        self.assertEqual(row["screencast_portal"], {"kind": S.KIND, "documents_stopped": S.DOCUMENTS_STOPPED})
        self.assertNotIn("documents_portal", row)
        self.assertEqual(set(A.EXTRA), A.G.SCREENCAST_CODE)
        init = A.init_bytes()
        self.assertIn(b"|screencast-portal.json|", init)
        self.assertNotIn(b"|documents-portal.json|", init)
        self.assertEqual(A.G.evidence_limit("screencast-portal.json"), 16 << 10)

    def test_portal_aliases_pin_the_frozen_bytes_in_both_source_maps(self):
        stock, stock_pins = A.L.selection()
        self.assertEqual(stock_pins["asahi-guest.py"]["sha256"],
                         "19ce3dafe0b626d5a1b9fe2f4333d50a30f2c22fced4e2c7e026cca793b233a4")
        for actor in (A.D, A):
            paths, guest_pins = actor.selection()
            host_pins = actor.selected_sources()
            for alias, path in A.D.ALIASES.items():
                with self.subTest(actor=actor.PREP_KIND, alias=alias):
                    self.assertEqual(paths[alias], path)
                    self.assertEqual(guest_pins[alias], A.D.ALIAS_PINS[alias])
                    self.assertEqual(host_pins[str(path.relative_to(A.D.SOURCE))], guest_pins[alias])
            self.assertNotEqual(paths["asahi-guest.py"], stock["asahi-guest.py"])


if __name__ == "__main__":
    unittest.main()
