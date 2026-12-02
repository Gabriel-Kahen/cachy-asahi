# SPDX-License-Identifier: MIT
"""Finite hostile evidence controls and read-only ext4 fixture checks."""

from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import probes
import stopped as S

T = S.helpers(S.ROOT / "scripts/install/overlay583_trial/trial.py")
FINGERPRINT = "1" * 40
BOOT_UUID = "e7818688-6b4d-460e-9378-c82992c6cd8d"
RESULT_UUID = "b405696b-6ccf-4f3f-bbaf-048bea57d9c7"
NONCE = "a" * 32


def lock(rows):
    return "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode()


def package_log(name, version):
    log = ["[PACMAN] Running a reviewed command"]
    for action in ("installed", "removed"):
        log.extend(("[ALPM] transaction started", f"[ALPM] {action} {name} ({version})",
                    "[ALPM] transaction completed", "[ALPM] running '35-systemd-update.hook'..."))
    return "".join(f"[2026-12-02T05:00:00+0000] {line}\n" for line in log).encode()


def topmem():
    return dict(kind="topmem", status="PASS", uid=S.FIXTURE_ID, gid=S.FIXTURE_ID,
                helper_pid=31, rss_bytes=S.MIN_FIXTURE_RSS, proc_rss_matches=True, helper_exit=0, helper_retired=True)


def fish(restored):
    kind = "fish-bang-bang-restored" if restored else "fish-bang-bang"
    names = ("restored",) if restored else ("active", "precedence")
    return dict(kind=kind, status="PASS", uid=S.FIXTURE_ID, gid=S.FIXTURE_ID, preview_helpers_loaded=True,
                user_state={"config_sha256": "a" * 64, "history_sha256": "b" * 64},
                sessions={name: dict(fish_pid=50 + index, exit=0, retired=True, caller_continued=True,
                                     custom_binding=True, buffers_observed=0 if name == "precedence" else 3,
                                     module_active=name == "active") for index, name in enumerate(names)})


def fixture():
    pkgrows = {f"fixture-{index:04d}": "1-1" for index in range(629)}
    before = lock(pkgrows)
    platform = T.encoded({"boot": None} | {f"boot/path-{index:04d}": None for index in range(361)})
    key = dict(fingerprint=FINGERPRINT, created_unix=1, expires_unix=9999, pin=T.pin(b"key"))
    plan = dict(kind="ASAHI629_ADDON_GUEST_PLAN_V1", nonce=NONCE, packages={}, lock=T.pin(before),
                platform=T.pin(platform), key=key, probes=T.pin(b"p"), guest=T.pin(b"g"), init=T.pin(b"i"),
                result_uuid=RESULT_UUID, input_uuid="272960a4-81a0-423a-94cd-ad8a49cc11d4")
    files = {"platform.json": platform, "fish-bang-bang-restored-probe.json": T.encoded(fish(True))}
    for name, prefix in S.PREFIXES.items():
        version = "0.1.0-1"
        added = lock(pkgrows | {name: version})
        plan["packages"][name] = dict(version=version, archive=T.pin(b"arc-" + name.encode()),
                                      signature=T.pin(b"sig-" + name.encode()), added_lock=T.pin(added))
        values = {
            "before.lock": before, "added.lock": added, "restored.lock": before,
            "add-preview.txt": f"{name} {version}\n".encode(), "remove-preview.txt": f"{name} {version}\n".encode(),
            "add-clean.txt": S.CLEAN, "remove-clean.txt": S.CLEAN, "alpm.log": package_log(name, version),
            "signature.status": (f"[GNUPG:] GOODSIG {FINGERPRINT[-16:]} private key\n"
                                 f"[GNUPG:] VALIDSIG {FINGERPRINT} 2026-12-02 2 0 4 0 22 8 00 {FINGERPRINT}\n").encode(),
            "probe.json": T.encoded(topmem() if prefix == "topmem" else fish(False)),
        }
        files.update({f"{prefix}-{leaf}": raw for leaf, raw in values.items()})
    result = dict(kind="ASAHI629_ADDON_RESULT_V1", status=S.PASS, nonce=NONCE, plan=T.pin(T.encoded(plan)),
                  boot_id=BOOT_UUID, fingerprint=FINGERPRINT, cleanup=True)
    return plan, result, files


def collect(plan, result, files):
    result = result | {"files": {path: T.pin(body) for path, body in files.items()}}
    return S.review_evidence(T, files | {S.RESULT: T.encoded(result)}, plan, T.pin(T.encoded(plan)))


class ResultTests(unittest.TestCase):
    def test_exact_add_remove_result(self):
        plan, receipt, files = fixture()
        output = StringIO()
        argv = ["probes.py", "topmem", "--root", "/", "--fixture-dir", "/unused"]
        with patch.object(probes, "run", return_value=topmem()), patch.object(sys, "argv", argv), redirect_stdout(output):
            probes.main()
        files["topmem-probe.json"] = output.getvalue().encode()
        observed = collect(plan, receipt, files)
        self.assertEqual(observed["status"], S.PASS)
        self.assertEqual(observed["packages"].keys(), S.PREFIXES.keys())
        self.assertEqual(observed["restored_lock"], plan["lock"])

    def test_crossed_package_log_refused(self):
        plan, receipt, files = fixture()
        files["topmem-alpm.log"] = files["fish-bang-bang-alpm.log"]
        with self.assertRaisesRegex(ValueError, "Scoped ALPM log differs"):
            collect(plan, receipt, files)

    def test_alpm_incomplete_and_mutation_refused(self):
        plan, receipt, files = fixture()
        original = files["topmem-alpm.log"]
        action = b"[2026-12-02T05:00:00+0000] [ALPM] installed unexpected (1-1)\n"
        for changed in (original + action, original.removesuffix(b"\n"),
                        original.replace(b"[ALPM]", b"[ALPM-SCRIPTLET]", 1)):
            with self.subTest(changed=changed[-50:]), self.assertRaises(ValueError):
                collect(plan, receipt, files | {"topmem-alpm.log": changed})

    def test_bad_nonce_and_wrong_after_restore_refused(self):
        plan, receipt, files = fixture()
        with self.assertRaisesRegex(ValueError, "Exact completed add-on result"):
            collect(plan, receipt | {"nonce": "b" * 32}, files)
        with self.assertRaisesRegex(ValueError, "restore lock differs"):
            collect(plan, receipt, files | {"topmem-restored.lock": files["topmem-added.lock"]})

    def test_bad_signature_and_ordinary_probe_refused(self):
        plan, receipt, files = fixture()
        wrong = files["topmem-signature.status"].replace(b" 2 0 4 0 ", b" 10000 0 4 0 ")
        with self.assertRaisesRegex(ValueError, "Wrong TEST signer or signature time"):
            collect(plan, receipt, files | {"topmem-signature.status": wrong})
        with self.assertRaisesRegex(ValueError, "Expected ordinary-user"):
            collect(plan, receipt, files | {"topmem-probe.json": T.encoded(topmem() | {"uid": 0})})

    def test_fish_fixture_state_and_retirement_are_verified(self):
        plan, receipt, files = fixture()
        wrong = fish(True)
        wrong["user_state"]["config_sha256"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "Fish user files"):
            collect(plan, receipt, files | {"fish-bang-bang-restored-probe.json": T.encoded(wrong)})
        wrong["sessions"]["restored"]["retired"] = False
        with self.assertRaisesRegex(ValueError, "Fish PTY retirement"):
            collect(plan, receipt, files | {"fish-bang-bang-restored-probe.json": T.encoded(wrong)})


def create_ext4(root, body, *, name="result.raw", uuid=RESULT_UUID):
    directory = root / "tree"
    directory.mkdir()
    for leaf, value in body.items():
        path = directory / leaf
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(value)
        path.chmod(0o600)
    disk = root / name
    with disk.open("xb") as stream:
        stream.truncate(S.RESULT_SIZE)
    subprocess.run([shutil.which("mke2fs"), "-q", "-t", "ext4", "-b", "4096", "-U", uuid, "-d", directory, disk],
                   timeout=10, check=True, capture_output=True)
    script = root / "synthetic-ownership"
    script.write_text("".join(f"set_inode_field /{member.relative_to(directory)} {field} 0\n"
                              for member in sorted(directory.rglob("*")) for field in ("uid", "gid")))
    subprocess.run([shutil.which("debugfs"), "-w", "-f", script, disk], timeout=10, check=True, capture_output=True)
    return disk


class ListingTests(unittest.TestCase):
    def test_large_usr_bin_reuses_strict_chunks_and_refuses_duplicates(self):
        capture = S.helpers(S.CAPTURE)
        dot = [b"/2/040755/0/0/.//", b"/2/040755/0/0/..//"]
        children = [f"/{i + 3}/100755/0/0/sample-{i}/9/".encode() for i in range(2332)]
        raw = b"\n".join(dot + children) + b"\n"
        target = S.Target(T, capture, lambda _request, _cap: raw)
        values = target.listing(2, 2)
        self.assertEqual(len(values), 2332)
        self.assertEqual(values["sample-2331"], (2334, 0o100755, 0, 0, 9))
        target = S.Target(T, capture, lambda _request, _cap: raw + children[0] + b"\n")
        with self.assertRaisesRegex(ValueError, "Repeated stopped target directory entry"):
            target.listing(2, 2)


@unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"), "ext4 fixture tools required")
class ImageTests(unittest.TestCase):
    def test_ext4_result_requires_exact_uuid_and_hash(self):
        plan, receipt, body = fixture()
        files = {f"evidence/{name}": raw for name, raw in body.items()}
        files["evidence/result.json"] = T.encoded(receipt | {"files": {name: T.pin(raw) for name, raw in body.items()}})
        with tempfile.TemporaryDirectory(prefix="stopped-addon-result-") as work:
            disk = create_ext4(Path(work), files)
            digest = T.read(disk, cap=S.RESULT_SIZE, collect=False)
            observed = S.read_result(T, disk, plan, receipt["plan"], digest, RESULT_UUID)
            self.assertEqual(observed["status"], S.PASS)
            with self.assertRaisesRegex(ValueError, "UUID"):
                S.read_result(T, disk, plan | {"result_uuid": BOOT_UUID}, receipt["plan"], digest, BOOT_UUID)
            with self.assertRaises(ValueError):
                S.read_result(T, disk, plan, receipt["plan"], digest | {"sha256": "0" * 64}, RESULT_UUID)

    def test_read_only_target_database_and_namespace(self):
        body = {
            "boot/retained": b"boot data", "etc/fstab": b"mount data",
            "var/lib/pacman/local/ALPM_DB_VERSION": b"9\n",
            "var/lib/pacman/local/seed-1-1/desc": b"%NAME%\nseed\n\n%VERSION%\n1-1\n\n%ARCH%\naarch64\n\n",
            "var/lib/pacman/local/seed-1-1/files": b"%FILES%\nusr/bin/seed\n\n",
        }
        with tempfile.TemporaryDirectory(prefix="stopped-addon-target-") as work:
            disk = create_ext4(Path(work), body, name="scratch.raw")
            capture = S.helpers(S.CAPTURE)
            debugfs = Path(shutil.which("debugfs")).resolve()
            with S.open_fd(disk, os.O_RDONLY) as image, S.open_fd(debugfs, os.O_RDONLY) as tool:
                identity = T.identity(os.fstat(image))
                _, uuid = capture.ext4(T, image, S.RESULT_SIZE)
                self.assertEqual(uuid, RESULT_UUID)
                target = S.Target(T, capture, lambda request, cap:
                                  capture.command(T, tool, image, request, cap, time.monotonic() + 5))
                restored = S.verify_database(T, target, b"seed 1-1\n", 1)
                self.assertEqual((restored["packages"], restored["members"]), (1, 3))
                self.assertEqual(restored["lock"], T.pin(b"seed 1-1\n"))
                root_meta = dict(uid=0, gid=0, mode=0o755, links=2, type="directory")
                protected = {"boot": root_meta, "etc/crypttab": None} | {
                    name: dict(uid=0, gid=0, mode=0o600, links=1, type="file", pin=T.pin(body[name]))
                    for name in ("boot/retained", "etc/fstab")
                }
                self.assertEqual(S.verify_protected(T, target, protected)["entries"], 4)
                self.assertIsNone(target.lookup("boot/absent")[0])
                with self.assertRaisesRegex(ValueError, "Non-directory"):
                    target.lookup("boot/retained/hidden")
                with self.assertRaisesRegex(ValueError, "directory members differ"):
                    S.verify_protected(T, target, protected | {"boot/unapproved": None})
                with self.assertRaisesRegex(ValueError, "package directories differ"):
                    S.verify_database(T, target, b"seed 1-2\n", 1)
                self.assertEqual(T.identity(os.fstat(image)), identity)


if __name__ == "__main__":
    unittest.main()
