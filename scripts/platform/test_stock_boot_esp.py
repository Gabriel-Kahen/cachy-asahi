# SPDX-License-Identifier: MIT
"""Exercise a disposable EFI filesystem without root access or a mount."""

import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest

import stock_boot_esp as E


@unittest.skipUnless(all(shutil.which(name, path=E.TOOL_PATH) for name in E.TOOLS), "FAT tools required")
class StockEspTests(unittest.TestCase):
    def test_exact_members_and_reproducible_image(self):
        members = {name: name.encode("ascii") for name in E.MEMBERS}
        size, uuid = 96 * E.MIB, "2ABF-9F91"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            original, rebuilt = directory / "first.raw", directory / "second.raw"
            receipt = E.assemble(original, size, uuid, members)
            self.assertEqual(E.assemble(rebuilt, size, uuid, members), receipt)
            with original.open("rb") as disk:
                self.assertEqual(hashlib.file_digest(disk, "sha256").hexdigest(), receipt["sha256"])
            self.assertEqual((original.stat().st_size, original.stat().st_mode & 0o777), (size, 0o400))

    def test_refuses_existing_image_and_extra_member(self):
        members = {name: name.encode("ascii") for name in E.MEMBERS}
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "existing.raw"
            output.write_bytes(b"existing")
            with self.assertRaisesRegex(ValueError, "fresh output"):
                E.assemble(output, 96 * E.MIB, "2ABF-9F91", members)
            self.assertEqual(output.read_bytes(), b"existing")
            new_image = output.with_name("new.raw")
            with self.assertRaisesRegex(ValueError, "Unexpected FAT fixture inputs"):
                E.assemble(new_image, 96 * E.MIB, "2ABF-9F91", members | {"/extra": b"extra"})
            self.assertFalse(new_image.exists())


if __name__ == "__main__":
    unittest.main()
