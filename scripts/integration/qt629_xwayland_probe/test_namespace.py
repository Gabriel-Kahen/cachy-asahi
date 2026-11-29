# SPDX-License-Identifier: MIT
"""Exercise XWayland startup and cleanup against the guest X11 directory layouts."""

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


R = run_path(str(Path(__file__).with_name("run.py")))
namespace = R["x11_namespace"]


class NamespaceTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.path = Path(root) / ".X11-unix"

    def standard_directory(self):
        self.path.mkdir(mode=0o777)
        self.path.chmod(0o1777)

        def root_identity(path):
            return R["directory_identity"](path)[:3] + (0, 0)

        self.enterContext(patch.dict(namespace.__wrapped__.__globals__, directory_identity=root_identity))

    def test_standard_directory_is_preserved(self):
        self.standard_directory()
        identity = R["directory_identity"](self.path)
        with namespace(self.path):
            socket = self.path / "X0"
            lock = self.path.parent / ".X0-lock"
            socket.touch()
            lock.touch()
            socket.unlink()
            lock.unlink()
        self.assertEqual(R["directory_identity"](self.path), identity)

    def test_owned_temporary_directory_is_removed(self):
        with namespace(self.path):
            self.assertTrue(self.path.is_dir())
        self.assertFalse(self.path.exists())

    def test_existing_entry_or_lock_is_preserved(self):
        self.standard_directory()
        for entry in (self.path / "X0", self.path.parent / ".X0-lock"):
            with self.subTest(entry=entry.name):
                entry.symlink_to("missing")
                with self.assertRaisesRegex(ValueError, "XWayland needs"):
                    with namespace(self.path):
                        self.fail("occupied namespace was accepted")
                self.assertTrue(entry.is_symlink())
                entry.unlink()

    def test_nonstandard_and_rebound_directories_are_refused(self):
        self.standard_directory()
        self.path.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "empty standard X11"):
            with namespace(self.path):
                self.fail("nonsticky namespace was accepted")
        self.path.chmod(0o1777)
        original = self.path.with_name("original")
        with self.assertRaisesRegex(ValueError, "socket directory changed"):
            with namespace(self.path):
                self.path.rename(original)
                self.path.mkdir(mode=0o700)
        self.assertTrue(original.is_dir())
        self.assertTrue(self.path.is_dir())


if __name__ == "__main__":
    unittest.main()
