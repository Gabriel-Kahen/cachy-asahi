# SPDX-License-Identifier: MIT
"""Exercise only the matrix owner source projection and pure selectors."""

from hashlib import sha256
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


G = run_path(str(Path(__file__).with_name("matrix_guard.py")))
RAW = b"from pathlib import Path\nimport os, re\n" + G["SOURCE_SELECTOR"] + rb'''
CASES = ("cold", "warm", "live")
HOLD = "HOLD_SCREENCAST_OWNER"

def names(case, nonce):
    if case not in CASES or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("Expected bounded ScreenCast owner case and nonce")
    tail = f"qt629-screencast-{case}-{nonce}"
    return f"caa-{tail}", f"cachy-{tail}.scope"

def invocation(case):
    entry = "/src/scripts/integration/qt629_portal_fuse_probe/screencast_actor.py"
    labels = {"org.cachy-asahi.qt629.phase": "screencast-" + case}
    return entry, labels

def guard_limits():
    return 6 << 30, 5 << 30, 23 << 30

def owner():
    return "PASS_SCREENCAST_PREBOOT_NO_GUEST"

def inherited_environment(env=os.environ | {"CACHY_SCREENCAST_SOURCE": SOURCE.name}):
    return env
'''


class MatrixGuardTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.work / "joined source"
        self.root.mkdir()

    def project(self, raw=RAW, source=None):
        pin = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        with patch.dict(G["render"].__globals__, ORIGINAL_PIN=pin):
            return G["render"](raw, self.root if source is None else source)

    def test_deterministic_replay_names_and_matrix_actor_role(self):
        projected = self.project()
        self.assertEqual(projected, self.project())
        namespace = {}
        exec(projected, namespace)
        nonce = "a" * 32
        self.assertEqual(namespace["SOURCE"], self.root)
        for case in G["REPLAY_CASES"]:
            tail = f"qt629-provider-matrix-{case}-{nonce}"
            self.assertEqual(namespace["names"](case, nonce), (f"caa-{tail}", f"cachy-{tail}.scope"))
            self.assertEqual(namespace["invocation"](case), (
                G["ACTOR_ENTRY"], {"org.cachy-asahi.qt629.phase": "qt629-provider-matrix-" + case},
            ))
        self.assertNotIn(b"CACHY_SCREENCAST_SOURCE", projected)
        self.assertEqual(namespace["guard_limits"](), (6 << 30, 5 << 30, 23 << 30))
        self.assertEqual(namespace["owner"](), "PASS_SCREENCAST_PREBOOT_NO_GUEST")

    def test_live_and_noncanonical_root_refused(self):
        namespace = {}
        exec(self.project(), namespace)
        with self.assertRaisesRegex(ValueError, "owner case"):
            namespace["names"]("live", "a" * 32)
        alias = self.work / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        for source in (alias, Path("joined source")):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "Canonical matrix source"):
                self.project(source=source)

    def test_wrong_pin_and_duplicate_seam_refused(self):
        with self.assertRaisesRegex(ValueError, "source pin differs"):
            G["render"](RAW, self.root)
        duplicate = RAW + b'\nCASES = ("cold", "warm", "live")\n'
        with self.assertRaisesRegex(ValueError, "one exact attempt 08"):
            self.project(duplicate)


if __name__ == "__main__":
    unittest.main()
