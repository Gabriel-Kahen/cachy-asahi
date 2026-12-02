# SPDX-License-Identifier: MIT

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
G = run_path(str(HERE / "guest.py"))
S = run_path(str(HERE / "stage.py"))
T = S["T"]


class SequentialTransactionTests(unittest.TestCase):
    def exercise(self, *, failed_probe=False, installed_drift=False):
        with TemporaryDirectory() as root:
            work = Path(root)
            kind, name, version = "topmem", "cachy-asahi-topmem", "0.1.0-1"
            lock = S["encoded_lock"]({f"base-{i:03}": "1-1" for i in range(629)})
            addition = b"".join(sorted(lock.splitlines(keepends=True) + [f"{name} {version}\n".encode()]))
            (work / "rollback.lock").write_bytes(lock)
            (work / "topmem.added.lock").write_bytes(addition)
            (work / "topmem-pacman.log").write_bytes(b"mocked log\n")
            target = work / "topmem.tar.xz"
            (work / "usr").mkdir()
            label = f"{name} {version}\n".encode()
            state = lock
            commands, evidence = [], {}

            def fake_run(argv, **kwargs):
                nonlocal state
                args = argv[argv.index("never") + 1:]
                commands.append(args)
                if args == ["-Q"]:
                    return state
                if args[0] in ("-U", "-R"):
                    operand = str(target) if args[0] == "-U" else name
                    if "--print" in args:
                        self.assertEqual(args[1:], ["--print", "--print-format", "%n %v", "--", operand])
                        return label
                    self.assertEqual(args[1:], ["--noconfirm", "--", operand])
                    self.assertTrue(kwargs["check_hooks"])
                    state = (addition + b"wrong 1-1\n" if installed_drift else addition) if args[0] == "-U" else lock
                elif args[0] == "-Qoq":
                    return (name + "\n").encode()
                else:
                    self.assertIn(args[0], ("-Dk", "-Qk"))
                return b""

            def probe(*_args):
                if failed_probe:
                    raise ValueError("probe fixture failed")
                return b"PASS"

            payload = {"usr/bin/cachy-asahi-topmem": {}}
            plan = {"packages": {name: {"version": version, "payload": payload, "added_lock": T.pin(addition)}},
                    "lock": T.pin(lock), "usr_mtime_ns": (work / "usr").stat().st_mtime_ns}
            scope = {"INPUT": work, "WORK": work, "ROOT": work, "UPDATE_HOOKS": {},
                     "run": fake_run, "installed_probe": probe,
                     "path_state": lambda *_args, **_kw: {}}
            with patch.dict(G["transaction"].__globals__, scope):
                invoke = lambda: G["transaction"](T, None, plan, kind, lambda: None,
                                                   lambda _row: (target, b"sig"), evidence.__setitem__, work)
                if failed_probe or installed_drift:
                    with self.assertRaises(ValueError):
                        invoke()
                else:
                    invoke()
            return [action for action in commands if action[0] in ("-U", "-R")], evidence, state == lock

    def test_add_and_inverse_remain_separate(self):
        processes, evidence, restored = self.exercise()
        self.assertEqual([p[0] for p in processes], ["-U", "-U", "-R", "-R"])
        self.assertEqual(evidence["topmem-restored.lock"], evidence["topmem-before.lock"])
        self.assertTrue(restored)

    def test_failed_probe_runs_exact_inverse_then_holds(self):
        processes, evidence, restored = self.exercise(failed_probe=True)
        self.assertEqual([p[0] for p in processes], ["-U", "-U", "-R", "-R"])
        self.assertNotIn("topmem-probe.json", evidence)
        self.assertTrue(restored)

    def test_unexpected_installed_state_refuses_guessing_an_inverse(self):
        processes, evidence, restored = self.exercise(installed_drift=True)
        self.assertEqual([p[0] for p in processes], ["-U", "-U"])
        self.assertNotIn("topmem-restored.lock", evidence)
        self.assertFalse(restored)


if __name__ == "__main__":
    unittest.main()
