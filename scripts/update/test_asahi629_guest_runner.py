#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Source controls for the scoped updater worker; never dispatches QEMU."""

from contextlib import nullcontext
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


N = SimpleNamespace(**run_path(str(Path(__file__).with_name("asahi629_guest_runner.py"))))
L = N.J.S.legacy()
T, E = L.T, N.E
MKE2FS = shutil.which("mke2fs")
DEBUGFS = shutil.which("debugfs")


class GuestExtensionTests(unittest.TestCase):
    def test_retained_seam_compiles_and_only_selected_media_is_added(self):
        paths, _ = L.selection()
        raw = {name: path.read_bytes() for name, path in paths.items()}
        checkpoint = E.SCOPE + E.MANIFEST
        worker, operands = N.extend(T, raw["asahi-guest.py"], raw["operands.py"], {checkpoint: T.pin(b"record")})
        self.assertLess(worker.index(b'phase = "updater-checkpoint"'), worker.index(b'phase = "seal"'))
        self.assertIn(b'query(stage)\n\n            phase = "updater-checkpoint"', worker)
        self.assertIn(b'["updater_checkpoint"] = updater', worker)
        self.assertIn(E.KIND.encode(), worker)
        self.assertIn(checkpoint.encode(), operands)
        self.assertIn(b"and not files.keys() & updater.keys()", operands)

    def test_drifted_insertion_seam_is_refused(self):
        paths, _ = L.selection()
        with self.assertRaisesRegex(ValueError, "insertion seam"):
            N.extend(T, paths["asahi-guest.py"].read_bytes().replace(b"query(stage)", b"status(stage)"),
                     paths["operands.py"].read_bytes(), {})

    def test_prepared_target_requires_exact_name_version_archive_and_hash(self):
        checksum = "a" * 64
        selected = {"python": ("3.14.8-1", "candidate/python-3.14.8-1-aarch64.pkg.tar.xz", checksum)}
        good = f"TARGET python 3.14.8-1 {checksum} file://{E.MEDIA}/candidate/python-3.14.8-1-aarch64.pkg.tar.xz\n".encode()
        E.preview_rows(T, selected, good)
        for changed in (good * 2, good.replace(b"3.14.8", b"3.14.7"), good.replace(b"file://", b"https://"),
                        good.replace(checksum.encode(), b"b" * 64)):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "exact selected file-only"):
                E.preview_rows(T, selected, changed)

    def test_python_provider_match_does_not_hide_an_unrelated_record(self):
        initial = {"python-3.14.7-1/desc": T.pin(b"old"), "python-gobject-1-1/desc": T.pin(b"retained")}
        changed = {"python-3.14.8-1/desc": T.pin(b"new"), "python-gobject-1-1/desc": T.pin(b"retained")}
        old, new = {"python": "3.14.7-1"}, {"python": "3.14.8-1"}
        E.same_unselected(T, T.encoded(initial), T.encoded(changed), old, new, old.keys())
        changed["python-gobject-1-1/desc"] = T.pin(b"drift")
        with self.assertRaisesRegex(ValueError, "outside the exact transaction"):
            E.same_unselected(T, T.encoded(initial), T.encoded(changed), old, new, old.keys())

    def test_transaction_ledger_checks_the_scope_at_each_step(self):
        rows = E.expected_actions(L.O)
        def journal(groups):
            body = []
            for group in groups:
                body += ["transaction started", *group, "transaction completed"]
            return "".join("[ALPM] " + row + "\n" for row in body).encode()
        self.assertEqual(E.verify_alpm_actions(T, L.O, journal(rows)), rows)
        for changed in ([*rows, ["removed glib2 (2.88.3-1)"]], [rows[1], rows[0], rows[2]]):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "Unselected ALPM"):
                E.verify_alpm_actions(T, L.O, journal(changed))
        with self.assertRaisesRegex(ValueError, "outside a committed transaction"):
            E.verify_alpm_actions(T, L.O, b"[ALPM] upgraded python (3.14.7-1 -> 3.14.8-1)\n")

    def test_guest_failure_preserves_a_bounded_command_diagnostic(self):
        fake = SimpleNamespace(returncode=1, stdout=b"", stderr=b"cannot resolve repository\n")
        with patch.object(E.subprocess, "run", return_value=fake):
            with self.assertRaisesRegex(ValueError, "pacman -Syu. cannot resolve repository"):
                E.io(T, ("/usr/bin/pacman", "-Syu"))
        fake.stderr = b"x" * ((2 << 20) + 1)
        with patch.object(E.subprocess, "run", return_value=fake):
            with self.assertRaisesRegex(ValueError, "output exceeded its bound"):
                E.io(T, ("/usr/bin/pacman", "-Syu"))

    def test_scoped_forward_may_preserve_exact_initramfs_without_a_hook(self):
        path = Path("/trial-scratch/boot/initramfs-linux-asahi.img")
        target = Path("/trial-work/updater-hooks")
        expected = {"pin": T.pin(b"original"), "mode": 0o600, "mtime_ns": 123}
        original = (b"original", expected, 42)
        base = SimpleNamespace(regeneration=Mock(return_value=None), initramfs=Mock(return_value=original),
                               preserve_initramfs=Mock())
        guest, artifacts = SimpleNamespace(base=base), {}
        E.preserve_scoped_initramfs(T, guest, path, original, target, artifacts, "forward", b"")
        base.initramfs.assert_called_once_with(T, path, expected["pin"])
        self.assertEqual(artifacts, {"forward": {"restored": expected, "generated": None, "hook": None}})
        base.preserve_initramfs.assert_not_called()
        base.initramfs.return_value = (b"original", expected | {"mode": 0o644}, 42)
        with self.assertRaisesRegex(ValueError, "metadata without a verified hook"):
            E.preserve_scoped_initramfs(T, guest, path, original, target, artifacts, "rollback", b"")
        base.regeneration.return_value = {"hook": True}
        E.preserve_scoped_initramfs(T, guest, path, original, target, artifacts, "forward", b"hook")
        base.preserve_initramfs.assert_called_once_with(T, path, *original, target, artifacts, "forward", b"hook")

    def test_sudo_rule_and_user_wrappers_keep_one_exact_elevation(self):
        rule = E.sudo_rule().decode()
        self.assertEqual(rule.splitlines()[1], "alarm ALL=(root) NOPASSWD: " + " ".join(E.UPGRADE))
        with TemporaryDirectory() as directory:
            work = Path(directory)
            E.wrappers(work, b"python 3.14.7-1 -> 3.14.8-1\n")
            sudo = (work / "bin/sudo").read_text()
            self.assertIn("set -o noclobber", sudo)
            self.assertEqual(sudo.count("exec /usr/bin/sudo"), 1)
            self.assertIn("pacman --color never -Syu", sudo)
            self.assertEqual((work / "bin").stat().st_mode & 0o777, 0o755)

    def test_payload_witness_refuses_same_length_candidate_bytes_after_recovery(self):
        with TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            leaf = "usr/bin/NetworkManager"
            path = target / leaf
            path.parent.mkdir(parents=True)
            predecessor, candidate = T.pin(b"old"), T.pin(b"new")
            pins = {leaf: (3, candidate["sha256"], predecessor["sha256"])}
            with patch.dict(E.PAYLOADS, pins, clear=True):
                path.write_bytes(b"new")
                self.assertEqual(E.read_payloads(T, target, "candidate"), {leaf: candidate})
                with self.assertRaisesRegex(ValueError, "Changed pinned bytes"):
                    E.read_payloads(T, target, "recovery")
                path.write_bytes(b"old")
                self.assertEqual(E.read_payloads(T, target, "recovery"), {leaf: predecessor})

    def test_payload_inverse_keeps_durable_intent_if_commit_is_interrupted(self):
        with TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            scope = {"python": ("old", "new")}
            operands = SimpleNamespace(IN=work / "input", TARGET=work / "target", REVERSED=scope)
            archive = operands.IN / E.SCOPE / "recovery/python-old-aarch64.pkg.tar.xz"
            archive.parent.mkdir(parents=True)
            archive.write_bytes(b"selected archive")
            signature = archive.with_name(archive.name + ".sig")
            signature.write_bytes(b"selected signature")
            journal = operands.TARGET / E.JOURNAL
            journal.parent.mkdir(parents=True)
            stage = {
                "files": {
                    f"recovery/{member.name}": T.pin(member.read_bytes()) for member in (archive, signature)
                },
                "inventories": {"candidate": E.lock_pin(T, {"python": "new"}),
                                "recovery": E.lock_pin(T, {"python": "old"})},
            }
            plan = {"nonce": "selected", "updater_media": {E.SCOPE + E.MANIFEST: T.pin(b"stage")}}
            reasons = {"python": 1}
            transaction = Mock()
            transaction.inventory.return_value = ({"python": "new"}, reasons)
            backend = Mock()
            backend.locked.side_effect = lambda *_args, **_kw: nullcontext(transaction)
            expected = E.inverse_intent(stage, plan, T.pin(T.encoded(reasons)))

            def interrupt():
                self.assertEqual(T.read(journal / "intent.json"), T.encoded(expected))
                sync.assert_called_once_with(T, ("/usr/bin/sync", "-f", journal), seconds=120)
                raise InterruptedError("selected commit interruption")

            transaction.commit.side_effect = interrupt
            globals_ = E.payload_inverse.__globals__
            with patch.dict(globals_, {"read_payloads": Mock()}), patch.dict(globals_, {"io": Mock()}):
                sync = globals_["io"]
                with self.assertRaisesRegex(InterruptedError, "selected commit interruption"):
                    E.payload_inverse(T, operands, backend, stage, work, plan)
                self.assertFalse((journal / "completed.json").exists())
                with self.assertRaisesRegex(ValueError, "Existing payload inverse state"):
                    E.payload_inverse(T, operands, backend, stage, work, plan)
            transaction.prepare.assert_called_once_with({"python": ("old", archive)})
            transaction.commit.assert_called_once_with()
            self.assertEqual(T.read(journal / "intent.json"), T.encoded(expected))

    def test_held_reader_keeps_partial_intent_without_claiming_commit(self):
        with TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            self.assertEqual(E.held_journal(T, target), {"state": "absent", "files": {}})
            journal = target / E.JOURNAL
            journal.mkdir(parents=True)
            partial = b'{"phase": "commit-st'
            intent = journal / "intent.json"
            intent.write_bytes(partial)
            observation = E.held_journal(T, target)
            self.assertEqual(observation, {"state": "present", "files": {
                "intent.json": {"hex": partial.hex(), "pin": T.pin(partial)}}})
            N.review_held_journal(T, observation)
            observation["files"]["intent.json"]["hex"] = b"unselected".hex()
            with self.assertRaisesRegex(ValueError, "Held inverse journal bytes differ"):
                N.review_held_journal(T, observation)
            intent.unlink()
            outside = target / "outside"
            outside.write_bytes(b"outside evidence")
            intent.symlink_to(outside)
            self.assertEqual(E.held_journal(T, target), {"state": "unreadable", "files": {}})

    def test_stopped_readback_requires_exact_payloads_at_all_three_checkpoints(self):
        stage = {"inventories": {"candidate": T.pin(b"candidate"), "recovery": T.pin(b"recovery")},
                 "files": {}, "test": {"fingerprint": "test"}}
        plan = {"nonce": "nonce", "updater_media": {E.SCOPE + E.MANIFEST: T.pin(b"media")}}
        pending = "".join(f"{name} {v[0]} -> {v[1]}\n" for name, v in sorted(L.O.REVERSED.items())).encode()
        report = {
            "platform": {"rollback": "protected"},
            "updater_checkpoint": {
                "kind": E.KIND, "status": E.PASS, "nonce": plan["nonce"], "cli_uid": 1000,
                "stage": plan["updater_media"][E.SCOPE + E.MANIFEST], "inventories": stage["inventories"],
                "boot_session_recovery": "NOT RUN",
                "runtime": {"before": "3.14.7", "candidate": "3.14.8", "recovery": "3.14.7"},
                "refusal": dict(exit=21, elevation_count=0, pending_after=[T.pin(pending)] * 2),
                "forward": dict(exit=0, elevation_count=1, pending_after=[T.pin(b"")] * 2),
                "protected": "protected",
                "actions": E.expected_actions(L.O),
                "log": T.pin(b"ALPM log"),
                "signatures": {f"{role}/{role}.db": {"primary": "test", "signing": "test"}
                               for role in ("candidate", "recovery")},
                "restored": {role: {"restored": {"pin": L.G.INITRAMFS_PIN}} for role in ("forward", "rollback")},
            },
        }
        reader = SimpleNamespace(T=T, O=L.O, G=L.G, review=Mock(return_value=report))
        row = report["updater_checkpoint"]
        known = {phase: E.expected_payloads(phase) for phase in ("before", "candidate", "recovery")}
        for payloads in (None, {"recovery": known["recovery"]}, known | {"recovery": known["candidate"]}):
            row["payloads"] = payloads
            with self.subTest(payloads=payloads), self.assertRaisesRegex(ValueError, "Exact installed updater payload"):
                N.reviewed(reader, Path("/unused"), plan, stage, held=False)
        row["payloads"] = known
        with self.assertRaisesRegex(ValueError, "Missing durable payload inverse journal"):
            N.reviewed(reader, Path("/unused"), plan, stage, held=False)
        intent = E.inverse_intent(stage, plan, T.pin(b"installed reasons"))
        completed = intent | {"phase": "completed", "intent": T.pin(T.encoded(intent)), "alpm_log": row["log"],
                              "protected": row["protected"], "payloads": known["recovery"]}
        row["inverse"] = dict(intent=intent, completed=T.pin(T.encoded(completed | {"flags": 1 << 6})))
        with self.assertRaisesRegex(ValueError, "Payload inverse journal differs"):
            N.reviewed(reader, Path("/unused"), plan, stage, held=False)
        row["inverse"]["completed"] = T.pin(T.encoded(completed))
        self.assertIs(N.reviewed(reader, Path("/unused"), plan, stage, held=False), report)

    @unittest.skipUnless(MKE2FS and DEBUGFS, "e2fsprogs is required for the stopped ext4 fixture")
    def test_stopped_image_rejects_same_length_payload_mismatch(self):
        intent = {"kind": E.INVERSE_KIND, "phase": "commit-started"}
        completed = T.encoded(intent | {"phase": "completed"})
        leaf = "usr/bin/selected"
        checkpoint = dict(inverse=dict(intent=intent, completed=T.pin(completed)),
                          payloads=dict(recovery={leaf: T.pin(b"old")}))
        debugfs = Path(DEBUGFS).resolve(strict=True)
        tool_pin = T.read(debugfs, cap=1 << 20, collect=False)
        capture = run_path(str(N.CAPTURE))

        def modules(path):
            return capture if path == str(N.CAPTURE) else run_path(path)

        with TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            metadata = debugfs.stat()
            capture["DEBUGFS"] = debugfs
            if (metadata.st_uid, metadata.st_gid) != (0, 0):
                # Host root can be unmapped in the test's user namespace.
                fixture_tool = work / "debugfs"
                fixture_tool.write_bytes(T.read(debugfs, tool_pin, cap=1 << 20))
                fixture_tool.chmod(0o755)
                capture["DEBUGFS"] = fixture_tool
            root, image = work / "root", work / "scratch.raw"
            journal = root / E.JOURNAL
            journal.mkdir(parents=True, mode=0o700)
            (root / "var/lib/pacman").mkdir()
            (root / leaf).parent.mkdir(parents=True)
            (root / leaf).write_bytes(b"old")
            for name, body in (("intent.json", T.encoded(intent)), ("completed.json", completed)):
                entry = journal / name
                entry.write_bytes(body)
                entry.chmod(0o600)
            with image.open("xb") as stream:
                stream.truncate(16 << 20)
            subprocess.run([MKE2FS, "-q", "-F", "-t", "ext4", "-b", "4096", "-U", L.O.UUID,
                            "-d", root, image], capture_output=True, check=True, timeout=10)
            fields = "".join(f"set_inode_field /{path.relative_to(root)} {field} 0\n"
                             for path in sorted(root.rglob("*")) for field in ("uid", "gid"))
            subprocess.run([debugfs, "-w", "-f", "-", image], input=fields.encode(),
                           capture_output=True, check=True, timeout=10)
            options = dict(size=16 << 20, uuid=L.O.UUID, tool_pin=tool_pin)
            with patch.dict(N.stopped_payload.__globals__, run_path=modules):
                observed = N.stopped_payload(T, image, checkpoint=checkpoint, **options)
                self.assertEqual(observed["payloads"], checkpoint["payloads"]["recovery"])
                self.assertTrue(observed["live_lock_absent"])
                changed = checkpoint | {"payloads": {"recovery": {leaf: T.pin(b"new")}}}
                with self.assertRaisesRegex(ValueError, "Stopped updater payload bytes differ"):
                    N.stopped_payload(T, image, checkpoint=changed, **options)


if __name__ == "__main__":
    unittest.main()
