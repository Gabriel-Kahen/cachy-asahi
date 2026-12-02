# SPDX-License-Identifier: MIT

import base64
from pathlib import Path
from runpy import run_path
import struct
from types import SimpleNamespace
import unittest
import zlib

HERE = Path(__file__).resolve().parent
P = SimpleNamespace(**run_path(str(HERE / "protocol.py")))
A = SimpleNamespace(**run_path(str(HERE / "plan.py")))
F = P.F
NONCE = "70def152d3725564b579d594dd5c6258"


def png_chunk(name, data):
    return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))


def fixture(samples, *, channels=3):
    colors = [bytes(sample[2:] + ([255] if channels == 4 else [])) for sample in samples]
    upper, lower = (colors[i] * (F.WIDTH // 2) + colors[i+1] * (F.WIDTH // 2) for i in (0, 2))
    scan = ((b"\x00" + upper) * (F.HEIGHT // 2) + (b"\x00" + lower) * (F.HEIGHT // 2))
    header = struct.pack(">2I5B", F.WIDTH, F.HEIGHT, 8, 2 if channels == 3 else 6, 0, 0, 0)
    return F.PNG + png_chunk(b"IHDR", header) + png_chunk(b"IDAT", zlib.compress(scan)) + png_chunk(b"IEND", b"")


class GtkTests(unittest.TestCase):
    def test_rgb_and_rgba_capture_samples(self):
        expected = P.expected_pixels(NONCE)
        self.assertEqual(F.samples(fixture(expected)), expected)
        self.assertEqual(F.samples(fixture(expected, channels=4)), expected)
        wrong = [row.copy() for row in expected]
        wrong[0][-1] ^= 1
        self.assertNotEqual(F.samples(fixture(wrong)), expected)

    def test_corrupt_capture_refusals(self):
        frame = fixture(P.expected_pixels(NONCE))
        for malformed in (frame + b"extra", frame[:22], frame[:44] + bytes([frame[44] ^ 1]) + frame[45:]):
            with self.assertRaises(ValueError):
                F.samples(malformed)

    def test_role_keeps_two_zero_exit_results_and_checks_captured_frame(self):
        raw = bytearray(64)
        raw[:6], raw[16:20] = b"\x7fELF\x02\x01", b"\x03\x00\xb7\x00"
        expected = P.expected_pixels(NONCE)
        frame = fixture(expected)
        source, binding, archive = (P.pin(value) for value in (b"source", b"binding", b"archive"))
        selection = {"collectors": {"gtk": P.role_spec("gtk")}, "guest_inputs": {
            P.SOURCE + "gtk_tiff.c": source, "gtk.binding.json": binding, "weston-15.0.1-3-aarch64.pkg.tar.xz": archive,
        }}
        run = {"nonce": NONCE}
        packages = {"gtk4": "1:4.24.1-1", "glib2": "2.90.1-1"}
        row = {
            "status": "PASS", "run": run, "lock": P.C.CANDIDATE, "binding": binding, "sdk": P.SDK,
            "build": {"compiler": P.T.GCC, "target": P.T.TARGET, "version": P.T.VERSION, "sdk_versions": [P.GTK, P.GIO],
                      "source": source, "flags": P.FLAGS, "outputs": [P.pin(raw)] * 2, "elf": base64.b64encode(raw).decode()},
            "display": {"backend": "wayland", "width": 384, "height": 288, "scale": 1, "uid": 65534, "gid": 65534,
                        "fixture": P.pin(P.C.tiff(NONCE)), "capture_tool": P.SHOOTER, "archive": archive,
                        "socket_identity": [1, 2], "socket_removed": True,
                        "capture": {"pin": P.pin(frame), "png": base64.b64encode(frame).decode(), "samples": expected},
                        "retired": {"gtk": {"pid": 16, "exit": 0, "group_absent_twice": True},
                                    "weston": {"pid": 17, "exit": 0, "group_absent_twice": True}}},
        }
        self.assertEqual(P.check_role("gtk", P.encode(row), run, selection, packages), row)
        row["display"]["retired"]["gtk"]["exit"] = 1
        with self.assertRaisesRegex(ValueError, "gtk retirement differs"):
            P.check_role("gtk", P.encode(row), run, selection, packages)

    def test_owner_is_distinct_and_pins_all_guest_modules(self):
        lane = "scripts/integration/asahi629_glib_gtk/"
        self.assertEqual(A.LANE, lane)
        self.assertEqual(A.PLAN, "ASAHI629_GLIB_GTK_HOST_UNISSUED_V1")
        self.assertEqual(A.GRANT, "ROOT_ASAHI629_GLIB_GTK_SLOT_V1")
        self.assertEqual(A.P.ROLE_NAMES, ("gtk",))
        self.assertNotEqual(A.P.media_uuid(NONCE, "input"), P.T.media_uuid(NONCE, "input"))
        self.assertEqual(A.P.role_spec("gtk")["argv"][-1], "/inputs/source/" + lane + "collector.py")
        for selected in ("collector.py", "frame.py", "gtk_tiff.c", "protocol.py", "weston_fixture.py"):
            self.assertIn(lane + selected, A.SOURCE_FILES)
        self.assertIn("scripts/integration/asahi629_glib_tiff/collector.py", A.SOURCE_FILES)
        self.assertNotIn(lane + "runtime.py", A.SOURCE_FILES)


if __name__ == "__main__":
    unittest.main()
