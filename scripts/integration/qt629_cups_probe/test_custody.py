# SPDX-License-Identifier: MIT
"""Exercise the CUPS binary and spool read guards on first-access files."""

from hashlib import sha256
import os
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


R = run_path(str(Path(__file__).with_name("run.py")))


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_root_owned_binary_accepts_atime_only(self):
        binary = R["binary"]
        path = self.root / "executable"
        body = b"\x7fELF" + b"fixture"
        path.write_bytes(body)
        path.chmod(0o755)
        source = path.stat()
        fields = {key: getattr(source, key) for key in dir(source) if key.startswith("st_")}
        before = SimpleNamespace(**(fields | {"st_uid": 0, "st_atime_ns": 1}))
        after = SimpleNamespace(**(vars(before) | {"st_atime_ns": 2}))
        for named in (after, SimpleNamespace(**(vars(after) | {"st_ctime_ns": after.st_ctime_ns + 1}))):
            with self.subTest(rebound=named.st_ctime_ns != before.st_ctime_ns):
                with patch("os.fstat", side_effect=[before, after]), patch.object(Path, "lstat", return_value=named):
                    if named is after:
                        self.assertEqual(binary(path), dict(bytes=len(body), sha256=sha256(body).hexdigest()))
                    else:
                        with self.assertRaisesRegex(ValueError, "changed or is not ELF"):
                            binary(path)

    def test_spool_accepts_access_time_update_and_retains_exact_bytes(self):
        spool = R["spool"]
        leaf = self.root / "spool" / "d00001-001"
        leaf.parent.mkdir()
        body = b"%PDF-1.6\n" + b"0" * 64 + b"\n%%EOF\n"
        leaf.write_bytes(body)
        before = leaf.stat()
        os.utime(leaf, ns=(1_000_000_000, before.st_mtime_ns))
        before = leaf.stat()
        with patch.dict(spool.__globals__, FIXTURE=self.root):
            self.assertEqual(spool(1), dict(bytes=len(body), sha256=sha256(body).hexdigest(), format="PDF"))
        after = leaf.stat()
        self.assertEqual(R["identity"](before), R["identity"](after))


if __name__ == "__main__":
    unittest.main()
