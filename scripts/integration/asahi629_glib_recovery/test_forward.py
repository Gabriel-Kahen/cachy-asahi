# SPDX-License-Identifier: MIT
"""Source-only controls for the retained-forward profile and stopped-root handoff."""

from contextlib import contextmanager
import os
from pathlib import Path
from runpy import run_path
import stat
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "forward.py")))
L = A.S.legacy()
T = L.T
F = A.F
GLIB = A.S.GLIB
PACKET = Path(os.environ.get("CACHY_ASAHI_GLIB_CONTROL_PACKET", "/nonexistent"))
PREVIEW = Path(os.environ.get("CACHY_ASAHI_GLIB_CONTROL_PREVIEW", "/nonexistent"))
BASE_NONCE = "a165a59126034d918d04723d5db483a5"


class ForwardControls(unittest.TestCase):
    def test_single_upgrade_and_extra_action_refusal(self):
        rows = ("[ALPM] transaction started\n"
                "[ALPM] upgraded glib2 (2.88.3-1 -> 2.90.1-1)\n"
                "[ALPM] transaction completed\n")
        F.journal(T, A.S.ENTRY, rows, GLIB)
        for corrupt in (rows * 2, rows.replace("transaction completed", ""),
                        rows.replace("transaction completed", "removed libtiff (4.7.2-1)\n"
                                     "[ALPM] transaction completed")):
            with self.subTest(corrupt=corrupt), self.assertRaises(ValueError):
                F.journal(T, A.S.ENTRY, corrupt, GLIB)

    def test_workers_have_exact_insertion_point(self):
        paths, pins = L.selection()
        worker = T.read(paths["asahi-guest.py"], pins["asahi-guest.py"])
        operands = T.read(paths["operands.py"], pins["operands.py"])
        extended, media = A.extend(T, worker, operands)
        self.assertIn(b'phase = "glib-retain-forward"', extended)
        self.assertNotIn(b'downgrade', extended)
        self.assertIn(b'Exact vendor GLib extension media required', media)
        with self.assertRaisesRegex(ValueError, "insertion point"):
            A.extend(T, worker.replace(b'        phase = "seal"\n', b""), operands)

    @unittest.skipUnless(PREVIEW.is_file() and PACKET.is_dir(), "selected passive file controls")
    def test_rebound_preview_stages_only_exact_small_public_files(self):
        raw = T.read(PREVIEW)
        base = dict(kind=L.G.BOOT, nonce=BASE_NONCE, code=A.S.BASE_CODE, manifest=T.pin(raw), media=T.decode(raw))
        with TemporaryDirectory() as parent:
            output = Path(parent) / "forward"
            probe = Path(parent) / "guest_b.py"
            probe.write_text("def provision(T,target,selected): return {}\n")
            record = A.prepare(L, base, PACKET, output, bootstrap_sources={"guest_b.py": probe})
            manifest = T.encoded(record)
            values = A.checked_stage(L, output, T.pin(manifest), BASE_NONCE)
            self.assertEqual(values[0], record)
            self.assertEqual(values[1]["manifest"], T.pin(raw))
            self.assertEqual(values[1]["glib_recovery_media"], A.pins())
            self.assertTrue(all("cachy-asahi-libtiff" not in name and "cachy-asahi-jbigkit" not in name
                                for name in record["entries"]))
            (output / "unlisted").symlink_to(probe)
            with self.assertRaisesRegex(ValueError, "Unexpected forward stage tree entry"):
                A.checked_stage(L, output, T.pin(manifest), BASE_NONCE)

    def test_pending_move_holds_inode_but_does_not_claim_sealed(self):
        with TemporaryDirectory() as parent:
            root = Path(parent)
            staged = root / "scratch.raw"
            staged.write_bytes(b"synthetic")
            staged.chmod(0o600)
            ino = staged.stat().st_ino
            receipt = A.publish_pending(T, staged, root / A.PENDING, size=9)
            self.assertEqual(receipt, dict(path=A.PENDING, bytes=9, device=(root / A.PENDING).stat().st_dev,
                                           inode=ino, custody="PENDING_OUTER_EXIT"))
            self.assertEqual(stat.S_IMODE((root / A.PENDING).stat().st_mode), 0o400)
            self.assertFalse(staged.exists())

    def test_pending_refuses_symlinks_hardlinks_wrong_size_and_existing_output(self):
        with TemporaryDirectory() as parent:
            root = Path(parent)
            backing = root / "backing"
            backing.write_bytes(b"x")
            backing.chmod(0o600)
            scratch, dest = root / "scratch.raw", root / A.PENDING
            scratch.symlink_to(backing)
            with self.assertRaises(OSError):
                A.publish_pending(T, scratch, dest, size=1)
            scratch.unlink()
            os.link(backing, scratch)
            with self.assertRaisesRegex(ValueError, "root identity"):
                A.publish_pending(T, scratch, dest, size=1)
            backing.unlink()
            with self.assertRaisesRegex(ValueError, "root identity"):
                A.publish_pending(T, scratch, dest, size=2)
            dest.write_bytes(b"existing")
            with self.assertRaisesRegex(ValueError, "new and private"):
                A.publish_pending(T, scratch, dest, size=1)
            self.assertEqual(b"existing", dest.read_bytes())
            self.assertEqual(b"x", scratch.read_bytes())

    def test_qemu_observation_preserves_reaper_even_when_procfs_is_missing(self):
        children = []

        def command(argv, _out, _label):
            child = subprocess.Popen(argv)
            children.append(child)
            return "reaped"

        for pid in (os.getpid(), 2**30):
            child = SimpleNamespace(pid=pid)
            observed = {}
            enter = A.tracked_runtime(command, T.need, observed)
            with patch.object(subprocess, "Popen", return_value=child):
                if pid == os.getpid():
                    self.assertEqual(enter(["/usr/bin/qemu-system-aarch64"], HERE, "qemu"), "reaped")
                    self.assertEqual(observed["pid"], pid)
                    self.assertLessEqual(observed["started_ns"], observed["exited_ns"])
                else:
                    with self.assertRaisesRegex(ValueError, "Missing QEMU process identity"):
                        enter(["/usr/bin/qemu-system-aarch64"], HERE, "qemu")
            self.assertIs(children[-1], child)

    def test_refusal_does_not_leave_partial_stage(self):
        if not PREVIEW.is_file():
            self.skipTest("selected passive Preview control")
        raw = T.read(PREVIEW)
        base = dict(kind=L.G.BOOT, nonce=BASE_NONCE, code=A.S.BASE_CODE, manifest=T.pin(raw), media=T.decode(raw))
        with TemporaryDirectory() as parent:
            area = Path(parent)
            empty_packet = area / "empty"
            empty_packet.mkdir()
            output = area / "forward"
            bootstrap = area / "guest_b.py"
            bootstrap.write_text("def provision(T,target,selected): return {}\n")
            with self.assertRaises(OSError):
                A.prepare(L, base, empty_packet, output, bootstrap_sources={"guest_b.py": bootstrap})
            self.assertFalse(output.exists())
            self.assertEqual({path.name for path in area.iterdir()}, {"empty", "guest_b.py"})

    def exercise(self, folder, *, refused="package missing required signature", preparation=True):
        class Proc:
            def read_text(self):
                return "fa0cf3cc-4d0c-4542-9e61-807c8f129c98"

        namespace = folder / F.SCOPE
        events = []
        entry = SimpleNamespace(gpg=lambda *args: b"GOOD",
                                log_groups=A.S.ENTRY.log_groups)
        guest = SimpleNamespace(signature=lambda *args: {"primary": A.S.I.ALARM_FINGERPRINT,
                                                         "signing": A.S.I.ALARM_FINGERPRINT},
                                trust_homes=lambda operands: {"vendor": "private"})

        def read(path, *_args, **_kwargs):
            if path.name == "glib-payloads.json":
                return T.encoded({})
            if path.name == "rollback.lock":
                return b"original"
            if path.name == "candidate.lock":
                return b"candidate"
            return path.read_bytes()

        toolkit = SimpleNamespace(**(vars(T) | {"read": read}))
        glib = SimpleNamespace(**(vars(GLIB) | {"project": lambda *args: b"candidate"}))
        journal = folder / "alpm.log"

        @contextmanager
        def prepared(paths, incoming, outgoing, before, *, same_name):
            self.assertEqual(paths, {"glib2": namespace / GLIB.filename(GLIB.COMPATIBLE)})
            self.assertEqual((incoming, outgoing, before, same_name),
                             ({"glib2": GLIB.COMPATIBLE}, {"glib2": GLIB.ORIGINAL}, b"original", True))
            events.append("prepare")
            yield dict(add=incoming, remove={}, conflicts=[] if preparation else [{"question": True}])

        def commit():
            events.append("commit")
            journal.write_text("[ALPM] transaction started\n"
                               "[ALPM] upgraded glib2 (2.88.3-1 -> 2.90.1-1)\n"
                               "[ALPM] transaction completed\n")

        @contextmanager
        def opened():
            yield SimpleNamespace(load=lambda path, name, version: events.append(("signed", version)),
                                  prepared=prepared, commit=commit)

        def snapshot(_t, _o, _g, _i, _entry, _glib, _backend, _expected, version, _payloads):
            events.append(version)
            return {"initramfs": {}, "vendor": {}}

        backend = SimpleNamespace(log=journal, open=opened,
                                  negative_control=lambda name, state: events.append("unsigned") or refused)
        selected = {"nonce": BASE_NONCE, "media": {"keys": {"alarm": {"fingerprint": A.S.I.ALARM_FINGERPRINT}}}}
        return (lambda: F.apply(toolkit, SimpleNamespace(IN=folder), guest, A.S.I, entry, glib,
                                backend, selected, lambda: events.append("fresh"))), events, Proc, snapshot

    def test_forward_is_exactly_once_and_requires_unsigned_refusal(self):
        for refused, preparation, accepted in (("package missing required signature", True, True),
                                               ("unexpected", True, False),
                                               ("package missing required signature", False, False)):
            with self.subTest(refused=refused, preparation=preparation), TemporaryDirectory() as folder:
                run, events, proc, snapshot = self.exercise(Path(folder), refused=refused, preparation=preparation)
                with patch.dict(F.apply.__globals__, {"snapshot": snapshot,
                                                      "Path": lambda item: item if isinstance(item, Path) else proc()}):
                    if accepted:
                        result = run()
                        self.assertEqual(result["status"], F.PASS)
                        self.assertEqual(events, [GLIB.ORIGINAL, ("signed", GLIB.ORIGINAL),
                                                  ("signed", GLIB.COMPATIBLE), "unsigned",
                                                  GLIB.ORIGINAL, "fresh", "prepare", "commit", GLIB.COMPATIBLE])
                    else:
                        with self.assertRaises(ValueError):
                            run()
                        self.assertNotIn("commit", events)


if __name__ == "__main__":
    unittest.main(verbosity=2)
