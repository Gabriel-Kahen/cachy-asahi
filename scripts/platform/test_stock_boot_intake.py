# SPDX-License-Identifier: MIT
"""Focused refusal controls for the stock Asahi installer handoff."""

import gzip
import unittest
import zlib

import stock_boot_intake as intake


class Stage2Tests(unittest.TestCase):
    m1n1 = b"m1n1"
    uboot = b"U-Boot"
    dtbs = [(name, b"\xd0\x0d\xfe\xed" + name.encode()) for name in intake.MODELS]

    def fixture(self, dtbs, uboot=None):
        return self.m1n1 + b"".join(data for _, data in dtbs) + gzip.compress(uboot or self.uboot, mtime=0)

    def test_complete_chain_reports_both_model_offsets(self):
        got = intake.compare_stage2(self.fixture(self.dtbs), self.m1n1, self.dtbs, self.uboot)
        self.assertEqual(got["m2_air_dtbs"]["Mac14,2"]["offset"], len(self.m1n1))
        self.assertEqual(got["m2_air_dtbs"]["Mac14,15"]["offset"], len(self.m1n1) + len(self.dtbs[0][1]))
        self.assertEqual(got["kernel_dtbs"], intake.pin(b"".join(data for _, data in self.dtbs)))

    def test_m1n1_mismatch(self):
        with self.assertRaisesRegex(ValueError, "m1n1 prefix"):
            intake.compare_stage2(self.fixture(self.dtbs), b"other", self.dtbs, self.uboot)

    def test_reordered_dtbs(self):
        with self.assertRaisesRegex(ValueError, "DTB differs"):
            intake.compare_stage2(self.fixture(reversed(self.dtbs)), self.m1n1, self.dtbs, self.uboot)

    def test_missing_m2_air_dtb(self):
        dtbs = self.dtbs[:1]
        with self.assertRaisesRegex(ValueError, "M2 Air DTB missing"):
            intake.compare_stage2(self.fixture(dtbs), self.m1n1, dtbs, self.uboot)

    def test_uboot_mismatch_truncation_and_trailing_data(self):
        payload = self.fixture(self.dtbs)
        for changed in (self.fixture(self.dtbs, b"different"), payload[:-1], payload + b"x",
                        payload + gzip.compress(b"", mtime=0)):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "gzip U-Boot"):
                intake.compare_stage2(changed, self.m1n1, self.dtbs, self.uboot)

    def test_gzip_size_is_bounded_to_the_expected_payload(self):
        with self.assertRaisesRegex(ValueError, "gzip U-Boot"):
            intake.compare_stage2(self.fixture(self.dtbs, b"x" * 65536), self.m1n1, self.dtbs, self.uboot)

    def test_invalid_gzip(self):
        body = self.m1n1 + b"".join(data for _, data in self.dtbs)
        with self.assertRaises(zlib.error):
            intake.compare_stage2(body + b"invalid", self.m1n1, self.dtbs, self.uboot)


class TemplateTests(unittest.TestCase):
    image = "https://asahi-alarm.org/asahi-base.zip"

    def setUp(self):
        self.esp = dict(type="EFI", format="fat", source="esp", copy_firmware=True,
                        copy_installer_data=True, volume_id="0x2abf9f91")
        self.root = dict(type="Linux", image="root.img", expand=True, size="2209614225B")
        self.minimal = dict(name="Asahi Alarm Minimal", package=self.image,
                            boot_object="m1n1.bin", next_object="m1n1/boot.bin",
                            partitions=[self.esp, self.root])
        self.entries = {"os_list": [dict(name="Asahi Alarm Minimal (BTRFS)"), self.minimal]}

    def test_seed_capacity_and_fat_identity_are_separate(self):
        got = intake.minimal_template(self.entries, self.image)
        self.assertEqual(got["fat_uuid"], "2ABF-9F91")
        self.assertIsNone(got["esp_gpt_partuuid"])
        self.assertEqual(got["root_template_minimum_bytes"], 2_209_614_225)
        self.assertEqual(got["root_payload_bytes"], 3_680_501_760)

    def test_duplicate_ext4_entry(self):
        self.entries["os_list"].append(self.minimal.copy())
        with self.assertRaisesRegex(ValueError, "one ext4 Minimal"):
            intake.minimal_template(self.entries, self.image)

    def test_wrong_stage2_path(self):
        self.minimal["next_object"] = "m1n1/wrong.bin"
        with self.assertRaisesRegex(ValueError, "boot handoff"):
            intake.minimal_template(self.entries, self.image)

    def test_missing_firmware_handoff(self):
        self.esp["copy_firmware"] = False
        with self.assertRaisesRegex(ValueError, "ESP layout"):
            intake.minimal_template(self.entries, self.image)

    def test_malformed_fat_id(self):
        self.esp["volume_id"] = "2ABF-9F91"
        with self.assertRaisesRegex(ValueError, "FAT volume ID"):
            intake.minimal_template(self.entries, self.image)


if __name__ == "__main__":
    unittest.main()
