# SPDX-License-Identifier: MIT
"""Bounded host checks for the installed Python probe's private fixture."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("python_probe.py")
PROBE = runpy.run_path(str(SCRIPT))
GLOBALS = PROBE["probe"].__globals__


class PythonProbeTests(unittest.TestCase):
    def test_pin_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            regular = root / "regular"
            regular.write_bytes(b"x")
            link = root / "link"
            link.symlink_to(regular)
            self.assertEqual(PROBE["pin"](regular)["bytes"], 1)
            with self.assertRaisesRegex(ValueError, "regular file"):
                PROBE["pin"](link)

    def test_image_mapping_requires_device_inode_path_and_execute(self):
        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "image"
            image.touch()
            st = image.stat()
            dev = f"{os.major(st.st_dev):x}:{os.minor(st.st_dev):x}"
            exact = f"0-ff r-xp 0 {dev} {st.st_ino} {image}"
            self.assertTrue(PROBE["image_mapped"]([exact], image, st))
            for wrong in (exact + " (deleted)", exact.replace("r-xp", "r--p"),
                          exact.replace(str(st.st_ino), "0"), exact.replace(dev, "ffff:ffff")):
                with self.subTest(row=wrong):
                    self.assertFalse(PROBE["image_mapped"]([wrong], image, st))

    def test_refuses_wrong_context_before_build(self):
        with tempfile.TemporaryDirectory() as temp:
            result = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "baseline", temp],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(result.stdout)
            self.assertIn("nonce-bound Python workspace", result.stderr)
            self.assertFalse(any(Path(temp).iterdir()))

    @unittest.skipUnless(sys.version_info[:3] == (3, 14, 7) and Path("/usr/bin/gcc").is_file()
                         and Path("/usr/include/python3.14/Python.h").is_file(),
                         "exact-version host compiler and headers needed")
    def test_real_host_fixture_reuses_extension_and_refuses_changed_sentinel(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            PROBE["make_fixture"](work)
            paths = PROBE["artifacts"](work)
            snippet = (
                "import importlib.util,json,sys; "
                "from pathlib import Path; "
                "from asahi629_probe_sentinel import VALUE; "
                "from dbus.mainloop.glib import DBusGMainLoop; "
                "import dbus; "
                "spec=importlib.util.spec_from_file_location('historical_caller', Path(sys.argv[1])); "
                "m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
                "print(json.dumps([m.identity(),VALUE,str(sys.prefix),int(dbus.Int32(42)),"
                "bool(DBusGMainLoop())]))"
            )
            fixture = json.loads(PROBE["run_checked"](
                [work / "venv/bin/python3", "-I", "-B", "-c", snippet, paths["caller"]], work))
            self.assertEqual(fixture[0], ["3.14.7", sys.version, 4])
            self.assertEqual(fixture[1:], ["asahi629 operator-owned venv sentinel", str(work / "venv"), 42, True])
            self.assertEqual(PROBE["fixture_snapshot"](work), json.loads((work / "fixture.json").read_text()))
            with patch.dict(GLOBALS, run_checked=lambda *args, **kwargs: b'{"fixture":true}'):
                self.assertEqual(PROBE["probe"]("candidate", work), {"fixture": True})
                self.assertEqual(PROBE["probe"]("restored", work), {"fixture": True})
                paths["sentinel"].write_bytes(b"VALUE = 'changed'\n")
                with self.assertRaisesRegex(ValueError, "sentinel changed"):
                    PROBE["probe"]("restored", work)


if __name__ == "__main__":
    unittest.main()
