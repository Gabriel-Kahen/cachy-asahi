#!/usr/bin/env python3
# SPDX-License-Identifier: MIT

from pathlib import Path
from runpy import run_path
import unittest


P = run_path(str(Path(__file__).with_name("asahi629_guest_policy.py")))


class GuestPolicyFixtureTests(unittest.TestCase):
    def test_uses_only_package_owned_kernel_module_records(self):
        files, release = P["owned_modules"](
            b"%FILES%\nusr/lib/modules/7.1.13/dtbs/board.dtb\n"
            b"usr/lib/modules/7.1.13/kernel/driver.ko.zst\n\n%BACKUP%\n"
            b"usr/lib/modules/other/kernel/other.ko\n"
        )
        self.assertEqual(files, ["/usr/lib/modules/7.1.13/kernel/driver.ko.zst"])
        self.assertEqual(release, "7.1.13")

    def test_rejects_duplicate_or_ambiguous_owned_module_paths(self):
        first = b"usr/lib/modules/7.1.13/kernel/driver.ko.zst\n"
        second = b"usr/lib/modules/7.1.14/kernel/driver.ko.zst\n"
        for raw in (b"%FILES%\n" + first + first, b"%FILES%\n" + first + second):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "unambiguous"):
                P["owned_modules"](raw)


if __name__ == "__main__":
    unittest.main()
