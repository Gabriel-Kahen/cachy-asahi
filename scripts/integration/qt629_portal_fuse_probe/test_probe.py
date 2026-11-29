# SPDX-License-Identifier: MIT
"""Inert FUSE prerequisite controls with no real devices, mounts, or bus."""

from pathlib import Path
from runpy import run_path
import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch


P = SimpleNamespace(**run_path(str(Path(__file__).with_name("probe.py"))))
NONCE = "a" * 32
RUNTIME = Path("/tmp/qtc-abcd1234")
POINT = RUNTIME / "doc"
MOUNT = f"51 30 0:71 / {POINT} rw,nosuid,nodev,relatime - fuse.portal portal rw,user_id=65534,group_id=65534\n".encode()
DEV_MOUNTS = (b"30 27 0:16 / /dev rw,nosuid - devtmpfs devtmpfs rw\n"
              b"31 27 0:17 / /sys ro,nosuid,nodev,noexec - sysfs sysfs ro\n")


def ay(path):
    data = os.fsencode(path) + b"\0"
    return f"ay {len(data)} ".encode() + b" ".join(str(c).encode() for c in data) + b"\n"


def info(kind, *, dev=1, ino=2, rdev=0, uid=0, gid=0):
    return SimpleNamespace(st_mode=kind, st_dev=dev, st_ino=ino, st_rdev=rdev, st_uid=uid, st_gid=gid,
                           st_nlink=1, st_size=0, st_mtime_ns=1, st_ctime_ns=1)


class PrerequisiteTests(unittest.TestCase):
    def test_selected_boot_refuses_absent_duplicate_and_wrong_selection(self):
        path = "cachy_overlay583_nonce=" + NONCE
        for body in (path, f"{path} {P.MARKER} {P.MARKER}", f"{path} {P.MARKER.replace('=1', '=0')}"):
            with self.subTest(body=body), patch.dict(P.selected_boot.__globals__, {"read": lambda *_: body.encode()}):
                with self.assertRaisesRegex(ValueError, "exact guest FUSE probe boot selection"):
                    P.selected_boot(NONCE)

    def test_genuine_device_check_opens_and_closes_the_exact_character_node(self):
        character = info(stat.S_IFCHR | 0o600, rdev=os.makedev(10, 229))
        data = {
            "/proc/self/mountinfo": DEV_MOUNTS,
            "/proc/filesystems": b"nodev\tfuse\n",
            str(P.FUSE_SYSFS / "dev"): b"10:229\n",
        }
        for inode in (character.st_ino, 9):
            after = info(character.st_mode, rdev=character.st_rdev, ino=inode)
            with self.subTest(inode=inode), patch.dict(P.fuse_device.__globals__,
                                                       {"read": lambda path, _: data[str(path)]}), \
                    patch.object(Path, "is_symlink", return_value=True), \
                    patch.object(Path, "resolve", lambda path, strict: P.FUSE if path == P.FUSE else P.FUSE_SYSFS), \
                    patch.object(Path, "lstat", return_value=character), \
                    patch.object(P.os, "open", return_value=90) as opened, \
                    patch.object(P.os, "fstat", return_value=after), patch.object(P.os, "close") as closed:
                if inode == character.st_ino:
                    self.assertEqual(P.fuse_device()["device"], "10:229")
                else:
                    with self.assertRaisesRegex(ValueError, "node changed"):
                        P.fuse_device()
                opened.assert_called_once_with(P.FUSE, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
                closed.assert_called_once_with(90)

    def test_genuine_device_refuses_missing_kernel_support_or_unexpected_device_mount(self):
        for mount, files, reason in (
            (DEV_MOUNTS, b"nodev\ttmpfs\n", "kernel lacks"),
            (DEV_MOUNTS.replace(b"devtmpfs", b"tmpfs"), b"nodev\tfuse\n", "device mount"),
        ):
            data = {"/proc/self/mountinfo": mount, "/proc/filesystems": files}
            with self.subTest(reason=reason), patch.dict(P.fuse_device.__globals__,
                                                        {"read": lambda path, _: data[str(path)]}), \
                    patch.object(P.os, "open") as opened:
                with self.assertRaisesRegex(ValueError, reason):
                    P.fuse_device()
                opened.assert_not_called()

    def test_mountpoint_requires_exact_dbus_bytestring_including_nul(self):
        P.mountpoint_reply(ay(POINT), POINT)
        for bad in (ay(POINT.with_name("other")), ay(POINT).replace(b" 0\n", b"\n"), b"s \"/tmp/qtc-abcd1234/doc\"\n"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "mountpoint differs"):
                P.mountpoint_reply(bad, POINT)

    def test_mount_requires_real_fuse_type_owner_path_and_unambiguous_record(self):
        self.assertEqual(P.document_mount(MOUNT, POINT),
                         {"id": 51, "device": "0:71", "point": str(POINT), "filesystem": "fuse.portal"})
        for bad in (MOUNT + MOUNT, MOUNT.replace(b"fuse.portal", b"tmpfs"), MOUNT.replace(b"nodev,", b""),
                    MOUNT.replace(b"group_id=65534", b"group_id=0"),
                    MOUNT.replace(b"rw,user_id", b"rw,allow_other,user_id")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                P.document_mount(bad, POINT)

    def test_documents_process_requires_owned_session_and_same_mount_namespace(self):
        binary = info(stat.S_IFREG | 0o755, ino=808)
        namespace = info(stat.S_IFREG, ino=121)
        proc = {
            "/proc/103/stat": b"103 (portal with ) spaces) S 104 103 103 " + b"0 " * 15 + b"91\n",
            "/proc/103/status": b"Uid:\t65534 65534 65534 65534\nGid:\t65534 65534 65534 65534\n",
        }
        objects = {"/proc/103/exe": binary, "/proc/103/ns/mnt": namespace, "/proc/self/ns/mnt": namespace}
        with patch.dict(P.process.__globals__, {"read": lambda path, _: proc[str(path)]}), \
                patch.object(Path, "stat", lambda path: objects[str(path)]):
            executable = P.ATSPI.identity(binary)
            self.assertEqual(P.process(103, 104, executable),
                             {"pid": 103, "supervisor_pid": 104, "start_ticks": 91, "mount_namespace": 121})
            with self.assertRaisesRegex(ValueError, "supervisor and session"):
                P.process(103, 105, executable)
            objects["/proc/103/ns/mnt"] = info(stat.S_IFREG, ino=123)
            with self.assertRaisesRegex(ValueError, "mount namespace differs"):
                P.process(103, 104, executable)

    def test_document_observation_calls_exact_owner_without_activating_another_service(self):
        for owners, accepted in (([b's ":1.8"\n'] * 2, True), ([b's ":1.8"\n', b's ":1.9"\n'], False)):
            folder = info(stat.S_IFDIR | 0o700, uid=65534, gid=65534)
            binary = info(stat.S_IFREG | 0o755)
            proc = {"pid": 103, "supervisor_pid": 104, "start_ticks": 91, "mount_namespace": 121}
            functions = {
                "selected_boot": lambda _: None,
                "process": lambda *_: proc,
                "read": lambda *_: MOUNT,
            }
            bus_replies = [owners[0], ay(POINT), owners[1]]
            with self.subTest(accepted=accepted), patch.dict(P.documents.__globals__, functions), \
                    patch.object(P.ATSPI, "guest"), patch.object(P.ATSPI, "peer", return_value={"inode": 32}), \
                    patch.object(P.ATSPI, "bus_pid", return_value=103), \
                    patch.object(P.ATSPI, "executable", return_value=P.DOCUMENTS_PIN), \
                    patch.object(P.ATSPI, "command", side_effect=[
                        SimpleNamespace(returncode=0, stdout=body) for body in bus_replies]) as command, \
                    patch.object(Path, "resolve", lambda path, strict: path), \
                    patch.object(Path, "lstat", return_value=folder), patch.object(Path, "stat", return_value=binary):
                if accepted:
                    receipt = P.documents(NONCE, RUNTIME, 102, 103, 104)
                    self.assertEqual(receipt["documents"]["owner"], ":1.8")
                    self.assertEqual(receipt["retirement"], "NOT RUN")
                    self.assertEqual(receipt["screencast"], "NOT RUN")
                else:
                    with self.assertRaisesRegex(ValueError, "changed during observation"):
                        P.documents(NONCE, RUNTIME, 102, 103, 104)
                argv = command.call_args_list[1].args[0]
                self.assertEqual(argv, ["/usr/bin/busctl", f"--address=unix:path={RUNTIME}/bus", "--auto-start=no",
                                        "--timeout=2s", "call", ":1.8", P.DOCUMENTS_PATH, P.DOCUMENTS, "GetMountPoint"])


if __name__ == "__main__":
    unittest.main()
