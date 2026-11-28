# SPDX-License-Identifier: MIT
"""Check the separate seven-file XWayland fixture and its refusal paths."""

from hashlib import sha256
import io
import lzma
import os
from pathlib import Path
from runpy import run_path
import stat
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


W = run_path(str(Path(__file__).with_name("weston_fixture.py")))
F = W["FIXTURE"]
BASE = run_path(str(W["BASE"]))
EXTRA = {
    "usr/lib/libweston-15/xwayland.so",
    "usr/lib/libweston-15/gl-renderer.so",
}
PAYLOAD = {name: name.encode("ascii") for name in F["FILES"]}
PINS = {name: F["pin"](len(body), sha256(body).hexdigest()) for name, body in PAYLOAD.items()}
REAL_ARCHIVE = os.getenv("QT629_WESTON_ARCHIVE")
REAL_KEY = os.getenv("QT629_WESTON_PUBLIC_KEY")


def archive(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, (mode, body) in files.items():
            entry = tarfile.TarInfo(name)
            entry.mode, entry.size = mode, len(body)
            tar.addfile(entry, io.BytesIO(body))
        for name, target in F["ARCHIVE_LINKS"].items():
            entry = tarfile.TarInfo(name)
            entry.mode, entry.type, entry.linkname = 0o777, tarfile.SYMTYPE, target
            tar.addfile(entry)
    return lzma.compress(stream.getvalue())


class XWaylandWestonFixtureTests(unittest.TestCase):
    def test_expanded_policy_preserves_v1_member_and_input_pins(self):
        self.assertNotEqual(F["KIND"], BASE["KIND"])
        self.assertEqual(len(F["FILES"]), 7)
        self.assertEqual(len(F["LINKS"]), 2)
        self.assertEqual(F["FILES"].keys() - BASE["FILES"].keys(), EXTRA)
        self.assertEqual({name: F["FILES"][name] for name in BASE["FILES"]}, BASE["FILES"])
        self.assertEqual(F["LINKS"], BASE["LINKS"])
        self.assertEqual(F["PINS"], BASE["PINS"])

    def test_refuses_either_new_module_missing_changed_bytes_or_special_mode(self):
        files = {name: (0o755, body) for name, body in PAYLOAD.items()}
        with patch.dict(F, FILES=PINS):
            self.assertEqual(F["_checked_members"](archive(files)), PAYLOAD)
            for name in sorted(EXTRA):
                variants = {
                    "missing": {path: row for path, row in files.items() if path != name},
                    "digest": files | {name: (0o755, b"!" * len(PAYLOAD[name]))},
                    "mode": files | {name: (0o4755, PAYLOAD[name])},
                }
                for reason, variant in variants.items():
                    with self.subTest(module=name, reason=reason), self.assertRaises(ValueError):
                        F["_checked_members"](archive(variant))

    def test_expanded_staging_is_exclusive_and_cleans_up_failed_stage(self):
        with TemporaryDirectory() as temporary:
            parent = Path(temporary)
            destination = parent / "existing"
            destination.mkdir()
            sentinel = destination / "sentinel"
            sentinel.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                F["_write_fixture"](destination, PAYLOAD)
            self.assertEqual(sentinel.read_bytes(), b"keep")
            rejected = parent / "partial"
            with patch("os.symlink", side_effect=OSError("injected write failure")):
                with self.assertRaisesRegex(OSError, "injected write failure"):
                    F["_write_fixture"](rejected, PAYLOAD)
            self.assertFalse(rejected.exists())

    @unittest.skipUnless(REAL_ARCHIVE or REAL_KEY, "set QT629_WESTON_ARCHIVE and QT629_WESTON_PUBLIC_KEY")
    def test_real_signed_archive_stages_exact_fixture_and_refuses_changed_signature(self):
        self.assertTrue(REAL_ARCHIVE and REAL_KEY)
        package = Path(REAL_ARCHIVE)
        signature = package.with_name(package.name + ".sig")
        inputs = dict(archive=package, signature=signature, public_key=Path(REAL_KEY))
        with TemporaryDirectory() as temporary:
            parent = Path(temporary)
            destination = parent / "fixture"
            verified = W["verify"](**inputs)
            self.assertEqual(W["stage"](**inputs, destination=destination), verified)
            self.assertEqual(verified["signer"], F["A"]["FINGERPRINT"])
            self.assertEqual(verified["kind"], W["KIND"])
            self.assertEqual(verified["members"].keys(), F["FILES"].keys() | F["LINKS"].keys())
            actual = {path.relative_to(destination).as_posix(): path for path in destination.rglob("*")}
            self.assertEqual(actual.keys(), set(F["DIRECTORIES"]) | verified["members"].keys())
            for name, expected in F["FILES"].items():
                path = actual[name]
                mode = path.lstat().st_mode
                self.assertTrue(stat.S_ISREG(mode))
                self.assertEqual(stat.S_IMODE(mode), 0o755)
                body = path.read_bytes()
                self.assertEqual(F["pin"](len(body), sha256(body).hexdigest()), expected)
            for name, target in F["LINKS"].items():
                self.assertEqual(os.readlink(actual[name]), target)
                self.assertIn(actual[name].resolve(strict=True), actual.values())
            changed = parent / "changed.sig"
            original = signature.read_bytes()
            changed.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
            rejected = parent / "rejected"
            with self.assertRaisesRegex(ValueError, "Input pin differs"):
                W["stage"](**(inputs | {"signature": changed}), destination=rejected)
            self.assertFalse(rejected.exists())


if __name__ == "__main__":
    unittest.main()
