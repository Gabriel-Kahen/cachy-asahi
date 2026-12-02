#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise the generated command with runtime source available only in its prefix."""

import json
import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

RECIPE = Path(sys.argv.pop(1))
BUILD = run_path(str(RECIPE / "build_runtime.py"))
COMMAND = BUILD["COMMAND"]
ENTRY = BUILD["ENTRY"]
RUNTIME = Path("lib/cachy-asahi/update-recover")


class PackageControls(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory(prefix="asahi629-package-")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.original = self.work / "original"
        self.original.mkdir()
        BUILD["assemble"](RECIPE, self.original / "usr")
        self.moved = self.work / "moved"
        self.original.rename(self.moved)
        self.prefix = self.moved / "usr"
        self.launcher = self.prefix / "bin" / COMMAND
        self.runtime = self.prefix / RUNTIME

    def invoke(self):
        return subprocess.run(
            [self.launcher, "--help"], cwd=self.work,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.work),
                 "PYTHONPATH": str(self.work), "PYTHONPYCACHEPREFIX": str(self.work / "cache")},
            capture_output=True, text=True, timeout=20, check=False)

    def assert_refused(self, fragment):
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn(fragment, result.stderr)

    def test_moved_help_uses_packaged_runtime(self):
        (self.work / "sitecustomize.py").write_text("raise RuntimeError('foreign source')\n")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("apply-db-only", result.stdout)
        self.assertFalse((self.work / "cache").exists())
        self.assertFalse(list(self.prefix.rglob("*.pyc")))

    def test_file_pins_cover_entire_runtime(self):
        pins = json.loads((self.runtime / "runtime-pins.json").read_bytes())["files"]
        actual = {path.relative_to(self.runtime).as_posix() for path in self.runtime.rglob("*") if path.is_file()}
        self.assertEqual(actual, {*pins, "runtime-pins.json"})
        self.assertTrue(all((self.runtime / leaf).stat().st_mode & 0o777 == 0o644 for leaf in actual))
        self.assertEqual(self.launcher.stat().st_mode & 0o777, 0o755)

    def test_modified_manifest_refused(self):
        path = self.runtime / "runtime-pins.json"
        path.write_bytes(path.read_bytes() + b"\n")
        self.assert_refused("Runtime manifest checksum differs")

    def test_modified_runtime_file_refused(self):
        path = self.runtime / ENTRY
        path.write_bytes(path.read_bytes() + b"# drift\n")
        self.assert_refused("Runtime checksum differs")

    def test_symlinked_runtime_file_refused(self):
        path = self.runtime / ENTRY
        alias = self.work / "alias.py"
        path.rename(alias)
        path.symlink_to(alias)
        self.assert_refused("Asahi629 recovery package refused:")

    def test_hardlinked_runtime_file_refused(self):
        os.link(self.runtime / ENTRY, self.work / "alias.py")
        self.assert_refused("Invalid runtime file")

    def test_foreign_bytecode_refused(self):
        (self.runtime / "foreign.pyc").write_bytes(b"unused")
        self.assert_refused("Unexpected runtime file: foreign.pyc")

    def test_writable_runtime_directory_refused(self):
        runtime_scripts = self.runtime / "scripts"
        runtime_scripts.chmod(0o777)
        self.assert_refused("Invalid runtime directory: scripts")

    def test_symlinked_runtime_directory_refused(self):
        runtime_scripts = self.runtime / "scripts"
        moved_scripts = self.work / "scripts"
        runtime_scripts.rename(moved_scripts)
        runtime_scripts.symlink_to(moved_scripts, target_is_directory=True)
        self.assert_refused("Invalid runtime directory: scripts")


if __name__ == "__main__":
    unittest.main()
