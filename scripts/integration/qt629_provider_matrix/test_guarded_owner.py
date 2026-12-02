# SPDX-License-Identifier: MIT

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch


O = run_path(str(Path(__file__).with_name("guarded_owner.py")))
C = O["C"]
NONCE = "a" * 32


class SealedOwner(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.stage = self.root / "stage"
        self.output = self.root / "guarded"
        self.cache = self.root / "cache.py"
        self.cache.write_bytes(b"pinned denial cache fixture")
        self.stage.mkdir()
        fixture = self.root / "read-only-input"
        fixture.write_bytes(b"read-only fixture")
        control = self.root / "predecessor"
        control.mkdir()
        for leaf in ("verified-candidate", "independent-readback-PASS.json", "assembly-only-receipt.json",
                     "independent-database-paths.txt", "independent-e2fsck.log", "Image", "config"):
            (control / leaf).write_bytes(b"tiny fixture")
        self.packet = {
            "nonce": NONCE, "preview": {"manifest": C.pin(b"manifest"), "path": str(control)},
            "retained": {"authority": C.pin(b"predecessor")}, "source": {}, "successor": {},
            "guard": {role: {"path": str(fixture), **C.pin(fixture.read_bytes())}
                      for role in ("owner.py", "host-dec01.py")},
            "staged": {"code/plan.json": C.pin(b"plan"), "guest-init.sh": C.pin(b"init")},
            "paths": {key: str(fixture) for key in (
                "preceding_authority", "successor_kernel", "successor_config", "successor_device_help",
                "documents_stopped", "seed", "control_boot",
            )} | {"control": str(control), "transaction_kernel": str(control)},
            "media": {"inputs/qt-replacement/qt6-base.pkg.tar.xz": {"path": str(fixture)}},
            "boot_argv": {"stock_sha256": "a" * 64, "joined_sha256": "b" * 64,
                          "joined": ["/usr/bin/qemu-system-aarch64", "-m", "3072"]},
        }
        (self.stage / "code").mkdir()
        (self.stage / "code/plan.json").write_bytes(b"plan")
        self.joined_pin = C.pin(b"joined request fixture")
        guard = {"names": lambda case, nonce: (f"matrix-{case}-{nonce}", f"matrix-{case}-{nonce}.scope"),
                 "verify_qemu": Mock(),
                 "L": {"create_args": Mock(side_effect=lambda name, labels, roles, args, cidfile:
                                            [name, labels, list(map(str, roles)), args, str(cidfile)])}}
        self.guard_run = Mock(side_effect=AssertionError("Synthetic test cannot run an actor"))
        guard["run"] = self.guard_run
        globals_ = O["derive"].__globals__
        self.enterContext(patch.dict(globals_, join=Mock(return_value=(self.packet, self.joined_pin, b"plan")),
                                     boundary_sources=Mock(return_value={str(O["ACTOR"].relative_to("/src")): C.pin(b"actor")}),
                                     code_namespace=Mock(return_value=guard)))
        self.enterContext(patch.dict(O["G"], ORIGINAL_PIN=C.pin(fixture.read_bytes()), render=Mock(return_value=b"guard source")))
        self.enterContext(patch.object(O["D"], "CACHE_PIN", C.pin(self.cache.read_bytes())["sha256"]))
        self.published = O["render"](self.stage, self.joined_pin["sha256"], self.output, self.cache)

    def recheck(self):
        return O["reopen"](self.output, self.published["sha256"], current=False)

    def test_exact_case_specific_invocations_share_one_argv_and_remain_unissued(self):
        selected, pin, files = self.recheck()
        self.assertEqual(pin, self.published)
        self.assertIsNone(selected["authority"])
        self.assertEqual(selected["execution"], "NOT RUN")
        self.assertEqual(set(selected["cases"]), {"cold", "warm"})
        cold, warm = (C.json_body(files[f"{case}-invocation.UNISSUED.json"], canonical=True)
                      for case in ("cold", "warm"))
        self.assertEqual(cold["expected_qemu"], warm["expected_qemu"])
        self.assertNotEqual(cold["actor_args"], warm["actor_args"])
        self.assertEqual([role for role, pair in cold["roles"].items() if pair[1]], ["/out"])
        self.assertEqual(cold["roles"]["/inputs/joined"], [str(self.stage), False])
        self.assertIn("/inputs/qt-media/qt6-base.pkg.tar.xz", cold["roles"])
        self.assertFalse((self.output / "cold").exists())
        self.guard_run.assert_not_called()

    def test_tampered_binding_and_source_overlap_refuse(self):
        path = self.output / "cold-binding.UNISSUED.json"
        path.chmod(0o600)
        path.write_bytes(b"changed binding")
        with self.assertRaises(ValueError):
            self.recheck()
        with self.assertRaisesRegex(ValueError, "overlaps"):
            O["validate_read_paths"]({"/inputs/other": [str(self.output), False]}, self.output / "cold")

    def test_warm_requires_independently_pinned_cold_and_live_refuses(self):
        for case, error in (("warm", "cold terminal digest"), ("live", "cold and warm")):
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, error):
                O["replay"](self.output, self.published["sha256"], case)
        with self.assertRaisesRegex(ValueError, "separate issued authority"):
            O["refuse_live"]()
        self.guard_run.assert_not_called()

    def test_cold_terminal_must_bind_matching_command_and_scope(self):
        selected, _, files = self.recheck()
        cold = self.output / "cold"
        cold.mkdir()
        value = selected["cases"]["cold"]
        (cold / "invocation.json").write_bytes(files["cold-invocation.UNISSUED.json"])
        (cold / "actor-create.json").write_bytes(files["cold-actor-create.UNISSUED.json"])
        terminal = {"invocation": value["invocation"], "container": {"name": value["container"]},
                    "systemd": {"unit": value["scope"]}}
        path = cold / "owner-terminal.json"
        raw = C.wire(terminal)
        path.write_bytes(raw)
        expected = C.pin(raw)
        reader = Mock(return_value={"owner": expected})
        with patch.dict(O["require_denial"].__globals__, attempt08_admission=Mock(return_value=reader)):
            self.assertEqual(O["require_denial"](self.output, "cold", selected, files,
                                                 terminal_digest=expected["sha256"]), {"owner": expected})
            terminal["systemd"]["unit"] = selected["cases"]["warm"]["scope"]
            path.write_bytes(C.wire(terminal))
            with self.assertRaisesRegex(ValueError, "different invocation, container or scope"):
                O["require_denial"](self.output, "cold", selected, files)
            (cold / "invocation.json").write_bytes(files["warm-invocation.UNISSUED.json"])
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                O["require_denial"](self.output, "cold", selected, files)


if __name__ == "__main__":
    unittest.main()
