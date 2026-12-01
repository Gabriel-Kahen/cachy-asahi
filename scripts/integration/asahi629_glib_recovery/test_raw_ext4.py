# SPDX-License-Identifier: MIT
"""Check the stopped-root acquisition using private 16 MiB ext4 fixtures."""

import fcntl
import os
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
R = run_path(str(HERE / "raw_ext4.py"))
REPO = HERE.parents[2] if (HERE.parents[2] / R["CAPTURE"]).is_file() else Path.cwd()
CAPTURE = SimpleNamespace(**run_path(str(REPO / R["CAPTURE"])))
MKE2FS = shutil.which("mke2fs")
DEBUGFS = Path(shutil.which("debugfs") or R["DEBUGFS"]).resolve()
E2FSCK = Path(shutil.which("e2fsck") or R["E2FSCK"]).resolve()
UUID = R["ROOT_UUID"]
SMALL = 16 << 20
LOCAL = "var/lib/pacman/local"
ROWS = {"base": "3-3", "glib2": "2.90.1-1", "libtiff": "4.7.2-1"}
TIME = (1791205385, 663695070)
PINS = R["pin"]
LIBRARY = "usr/lib/libgio-2.0.so.0.9000.1"
LINK = "usr/lib/libgio-2.0.so.0"
OLD_LIBRARY = "usr/lib/libgio-2.0.so.0.8800.3"
TIFFGT = "usr/bin/tiffgt"
TIFF_ALIAS = "usr/bin/tiff-alias"
BOOT = R["INITRAMFS"]
VENDOR_FILE = b"synthetic viewer"
LINK_TARGET = Path(LIBRARY).name
GLIB_FILE = b"synthetic candidate payload"
BOOT_FILE = b"070701synthetic CPIO"
FSTAB = b"fixture fstab\n"


def descriptor(name, version, reason=1):
    return (f"%NAME%\n{name}\n\n%VERSION%\n{version}\n\n"
            f"%ARCH%\n{'any' if name == 'base' else 'aarch64'}\n\n%REASON%\n{reason}\n\n").encode()


def members(names):
    return ("%FILES%\n" + "\n".join(names) + "\n\n").encode()


def metadata(kind, mode, links):
    return {"type": kind, "mode": mode, "links": links, "uid": 0, "gid": 0}


PLATFORM = {"boot": metadata("directory", 0o755, 3), "boot/efi": metadata("directory", 0o755, 2),
            BOOT: metadata("file", 0o600, 1) | {"pin": PINS(BOOT_FILE)},
            "etc/fstab": metadata("file", 0o644, 1) | {"pin": PINS(FSTAB)}, "etc/crypttab": None}
INITRAMFS = {key: value for key, value in PLATFORM[BOOT].items() if key != "type"} | {
    "mtime_ns": TIME[0] * 10**9 + TIME[1],
}
PLAN = SimpleNamespace(raw_lock=R["lock_bytes"](ROWS), rows=ROWS, protected=ROWS, platform=PLATFORM,
                       glib={LIBRARY: {"type": "file"} | PINS(GLIB_FILE),
                             LINK: {"type": "symlink", "target": LINK_TARGET}},
                       opposite=[OLD_LIBRARY], vendors={"libtiff": {TIFFGT: PINS(VENDOR_FILE)}},
                       vendor_links={"libtiff": {TIFF_ALIAS: Path(TIFFGT).name}}, initramfs=INITRAMFS, reason=1)


def make_image(image, *, overrides=None, links=None, extra_commands="", uuid=UUID):
    sources = {BOOT: BOOT_FILE, "etc/fstab": FSTAB, LIBRARY: GLIB_FILE, TIFFGT: VENDOR_FILE,
               LOCAL + "/ALPM_DB_VERSION": b"9\n"}
    for name, version in ROWS.items():
        package = f"{LOCAL}/{name}-{version}/"
        sources[package + "desc"] = descriptor(name, version)
        sources[package + "files"] = {"base": b"", "glib2": members([LIBRARY, LINK]),
                                       "libtiff": members([TIFFGT, TIFF_ALIAS])}[name]
    sources |= overrides or {}
    symlinks = {LINK: LINK_TARGET, TIFF_ALIAS: Path(TIFFGT).name} | (links or {})
    with TemporaryDirectory(dir=image.parent) as working:
        root = Path(working)
        (root / "boot/efi").mkdir(parents=True)
        for name, body in sources.items():
            file = root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(body)
            file.chmod(0o600 if name == BOOT else 0o644)
        for path, target in symlinks.items():
            (root / path).symlink_to(target)
        names = {"/"} | {"/" + str(path.relative_to(root)) for path in root.rglob("*")}
        with image.open("xb") as stream:
            stream.truncate(SMALL)
        subprocess.run([MKE2FS, "-q", "-F", "-t", "ext4", "-b", "4096", "-U", uuid,
                        "-d", str(root), str(image)], check=True, timeout=10, capture_output=True)
    changes = "".join(f"set_inode_field {name} {field} 0\n" for name in sorted(names) for field in ("uid", "gid"))
    changes += f"set_inode_field /{BOOT} mtime @{TIME[0]}\n"
    changes += f"set_inode_field /{BOOT} mtime_extra 0x{(TIME[1] << 2):08x}\n"
    changes += extra_commands
    subprocess.run([DEBUGFS, "-w", "-f", "-", image], input=changes.encode(),
                   check=True, timeout=10, capture_output=True)


@unittest.skipUnless(MKE2FS and DEBUGFS.is_file() and E2FSCK.is_file(), "e2fsprogs required")
class StoppedRootTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(R["acquire"].__globals__, DEBUGFS=DEBUGFS, E2FSCK=E2FSCK))
        working = TemporaryDirectory(prefix="glib-stopped-ext4-test-")
        self.addCleanup(working.cleanup)
        self.image = Path(working.name) / "scratch.raw"
        self.tools = {str(tool): PINS(tool.read_bytes()) for tool in (DEBUGFS, E2FSCK)}

    def acquire(self, *, expected=None, tools=None):
        return R["acquire"](self.image, PLAN, CAPTURE, self.tools if tools is None else tools, expected,
                            size=SMALL, uuid=UUID, timeout=30)

    def test_complete_unchanged_independent_state(self):
        make_image(self.image)
        expected = PINS(self.image.read_bytes())
        before = R["identity"](self.image.stat())
        report = self.acquire(expected=expected)
        self.assertEqual(report["e2fsck"]["exit"], 0)
        self.assertIn("Pass 5: Checking group summary information", report["e2fsck"]["stdout"])
        self.assertEqual(report["root"]["sha256"], expected["sha256"])
        self.assertEqual(report["root"]["state_sha256"], PINS(R["encoded"](report["state"]))["sha256"])
        self.assertEqual(report["state"]["alpm"]["inventory"], PINS(PLAN.raw_lock))
        self.assertEqual(report["state"]["alpm"]["glib_install_reason"], 1)
        self.assertEqual(report["state"]["initramfs"], INITRAMFS)
        self.assertEqual(report["state"]["glib"], PLAN.glib)
        self.assertEqual(report["state"]["vendors"], PLAN.vendors)
        self.assertEqual(report["state"]["vendor_links"], PLAN.vendor_links)
        self.assertEqual(R["identity"](self.image.stat()), before)

    def test_protected_extra_or_changed_path(self):
        for extra in ({"boot/unexpected": b"other"}, {"etc/fstab": b"substituted"}):
            with self.subTest(extra=extra):
                self.image.unlink(missing_ok=True)
                make_image(self.image, overrides=extra)
                with self.assertRaisesRegex(ValueError, "[Uu]nexpected protected ext4 path|Protected boot or mount"):
                    self.acquire()

    def test_wrong_initramfs_mtime_or_xattr(self):
        for command in (f"set_inode_field /{BOOT} mtime_extra 0\n", f"ea_set /{BOOT} user.protection x\n"):
            with self.subTest(command=command):
                self.image.unlink(missing_ok=True)
                make_image(self.image, extra_commands=command)
                with self.assertRaisesRegex(ValueError, "Original initramfs metadata or xattr"):
                    self.acquire()

    def test_wrong_soname_or_stale_payload(self):
        cases = (({"links": {LINK: Path(OLD_LIBRARY).name}}, "Active payload symlink differs"),
                 ({"overrides": {OLD_LIBRARY: b"stale"}}, "Stale opposite-version GLib payload"))
        for parameters, error in cases:
            with self.subTest(parameters=parameters):
                self.image.unlink(missing_ok=True)
                make_image(self.image, **parameters)
                with self.assertRaisesRegex(ValueError, error):
                    self.acquire()

    def test_wrong_vendor_payload(self):
        altered = bytes([VENDOR_FILE[0] ^ 1]) + VENDOR_FILE[1:]
        make_image(self.image, overrides={TIFFGT: altered})
        with self.assertRaisesRegex(ValueError, "Vendor payload differs"):
            self.acquire()
        self.image.unlink()
        make_image(self.image, links={TIFF_ALIAS: "wrong"})
        with self.assertRaisesRegex(ValueError, "Active payload symlink differs"):
            self.acquire()

    def test_bad_reason_or_claimed_duplicate_file(self):
        cases = ((LOCAL + "/glib2-2.90.1-1/desc", descriptor("glib2", "2.90.1-1", 0), "GLib install reason"),
                 (LOCAL + "/libtiff-4.7.2-1/files", members([TIFFGT, LINK]), "ALPM path appears more than once"))
        for path, data, error in cases:
            with self.subTest(path=path):
                self.image.unlink(missing_ok=True)
                make_image(self.image, overrides={path: data})
                with self.assertRaisesRegex(ValueError, error):
                    self.acquire()

    def test_db_lock_wrong_uuid_or_dirty_fs(self):
        make_image(self.image, overrides={"var/lib/pacman/db.lck": b"active"})
        with self.assertRaisesRegex(ValueError, "database locked"):
            self.acquire()
        self.image.unlink()
        make_image(self.image, uuid="725346d2-f127-47bc-b464-9dd46155e8d5")
        with self.assertRaisesRegex(ValueError, "selected ext4 UUID"):
            self.acquire()
        self.image.unlink()
        make_image(self.image)
        with self.image.open("r+b") as fd:
            os.pwrite(fd.fileno(), b"\x00\x00", 1024 + 58)
        with self.assertRaisesRegex(ValueError, "clean shutdown"):
            self.acquire()

    def test_wrong_image_or_tool_pin_never_runs_e2fsck(self):
        make_image(self.image)
        expected = {"bytes": SMALL, "sha256": "0" * 64}
        forced = {str(DEBUGFS): self.tools[str(DEBUGFS)], str(E2FSCK): {"bytes": 1, "sha256": "f" * 64}}
        with patch.dict(R["acquire"].__globals__, fsck=lambda *_: self.fail("fsck unexpectedly ran")):
            with self.assertRaisesRegex(ValueError, "image bytes differ"):
                self.acquire(expected=expected)
            with self.assertRaisesRegex(ValueError, "Exact pinned tool"):
                self.acquire(tools=forced)

    def test_independent_fsck_failure_has_no_observation(self):
        make_image(self.image, extra_commands=f"set_inode_field /{TIFFGT} links_count 2\n")
        with self.assertRaisesRegex(ValueError, "Stopped ext4 FS check failed"):
            self.acquire()

    def test_open_image_change_or_exclusive_writer_refuses(self):
        make_image(self.image)
        with self.image.open("r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.acquire()
        original = CAPTURE.command

        def changed(*args):
            body = original(*args)
            if changed.first:
                with self.image.open("r+b") as stream:
                    os.pwrite(stream.fileno(), b"boot-area changed", 0)
                changed.first = False
            return body

        changed.first = True
        with patch.object(CAPTURE, "command", changed):
            with self.assertRaisesRegex(ValueError, "image, tools or observation"):
                self.acquire()

    def test_production_boundary_rejects_tiny_image(self):
        make_image(self.image)
        packet_sha = "a" * 64
        with patch.dict(R["observe"].__globals__, selection=lambda *_: (PLAN, CAPTURE)):
            with self.assertRaisesRegex(ValueError, "exact ordinary stopped ext4 image"):
                R["observe"](self.image, self.image.parent, phase="candidate", packet_sha256=packet_sha,
                             tools=self.tools, repository=REPO)


if __name__ == "__main__":
    unittest.main(verbosity=2)
