# SPDX-License-Identifier: MIT

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch


O = run_path(str(Path(__file__).with_name("matrix_live_owner.py")))
C = O["C"]
NONCE = "a" * 32


class LiveAdmission(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.guarded = self.root / "guarded"
        self.expected = {
            "nonce": NONCE, "guarded_selection_path": str(self.guarded), "actor_preparation": C.pin(b"prep"),
            "replays": {"cold": C.pin(b"cold"), "warm": C.pin(b"warm")}, "quiet": C.pin(b"quiet"),
            "argv_sha256": "d" * 64,
            "live": {"actor_source": C.pin(b"actor"), "expected_qemu": ["/usr/bin/qemu-system-aarch64"],
                     "actor_argv_prefix": ["-I", "-B", "/src/live.py", "live"], "roles": {},
                     "owner_source": C.pin(b"owner")},
        }
        self.guard = {"verify_quiet": Mock(), "run": Mock(return_value={"status": "PASS_SCREENCAST_OWNED_ACTOR"})}
        self.pin = C.pin(b"readiness")
        globs = O["live"].__globals__
        self.reopen = Mock(return_value=(self.expected, self.pin, {O["OWNER"]: b"guard"}))
        self.enterContext(patch.dict(globs, reopen=self.reopen, namespace=Mock(return_value=self.guard)))

    def authority(self, name, *, changes=None):
        output = self.root / name
        output.mkdir()
        path = output / O["AUTHORITY"]
        raw = C.wire(O["grant_fields"](self.expected, self.pin) | (changes or {}))
        path.write_bytes(raw)
        return output, C.pin(raw)

    def test_explicit_grant_passes_only_once_for_the_nonce(self):
        first, pin = self.authority("first")
        second, _ = self.authority("second")
        self.assertEqual(O["live"](first, self.pin["sha256"], pin["sha256"]),
                         {"status": "PASS_SCREENCAST_OWNED_ACTOR"})
        self.guard["run"].assert_called_once_with(
            first / "live", case="live", nonce=NONCE, roles={},
            actor_args=[*self.expected["live"]["actor_argv_prefix"], pin["sha256"]],
            expected_qemu=self.expected["live"]["expected_qemu"],
            preparation_pin=self.expected["actor_preparation"], authority_pin=pin,
        )
        with self.assertRaises(FileExistsError):
            O["live"](second, self.pin["sha256"], pin["sha256"])
        self.guard["run"].assert_called_once()

    def test_refuses_changed_argv_and_unissued_root(self):
        for name, change in (("changed", {"argv_sha256": "f" * 64}), ("unissued", {"issuer": None})):
            with self.subTest(name=name):
                output, pin = self.authority(name, changes=change)
                with self.assertRaisesRegex(ValueError, "separately issued"):
                    O["live"](output, self.pin["sha256"], pin["sha256"])
        self.guard["run"].assert_not_called()
        self.assertFalse(list(self.root.glob("*.claim.json")))

    def test_expired_quiet_is_refused_before_claim(self):
        output, pin = self.authority("expired")
        self.guard["verify_quiet"].side_effect = ValueError("Fresh exact 20-second quiet receipt required")
        with self.assertRaisesRegex(ValueError, "quiet receipt"):
            O["live"](output, self.pin["sha256"], pin["sha256"])
        self.guard["run"].assert_not_called()
        self.assertFalse(list(self.root.glob("*.claim.json")))


if __name__ == "__main__":
    unittest.main()
