#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Source-only controls for the retained-root console helper."""

from contextlib import contextmanager
import importlib.util
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("glib_recovery_b", HERE / "guest_b.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


def uuid(value):
    return f"00000000-0000-4000-8000-{value:012d}"


def binding():
    return dict(kind=B.KIND, nonce="a" * 32, root_uuid=B.ROOT_UUID,
                input_uuid=uuid(1), result_uuid=uuid(2), packet_sha256=B.PACKET_SHA,
                challenges={k: str(n) * 32 for n, k in enumerate(B.ROLES)}, password_hash_sha256="a" * 64)


def session(sid="c1", leader="23"):
    return dict(Id=sid, User=str(B.UID), Name=B.USER, TTY=B.TTY.name, Service="login",
                Active="yes", Remote="no", Class="user-light", Type="tty", Leader=leader)


class GuestBControls(unittest.TestCase):
    def test_binding_accepts_only_exact_canonical_boot_selection(self):
        expected = binding()
        raw = B.encode(expected)
        self.assertEqual(B.contract(raw, expected["nonce"], B.pin(raw)["sha256"]), expected)
        for body, nonce, digest in ((raw, "f" * 32, B.pin(raw)["sha256"]), (raw, expected["nonce"], "b" * 64),
                                    (raw + b" ", expected["nonce"], B.pin(raw + b" ")["sha256"])):
            with self.assertRaises(ValueError):
                B.contract(body, nonce, digest)

    def test_binding_refuses_reused_challenge_and_device(self):
        for altered in ("challenge", "device"):
            expected = binding()
            if altered == "challenge":
                expected["challenges"]["restored"] = expected["challenges"]["candidate"]
            else:
                expected["result_uuid"] = expected["input_uuid"]
            raw = B.encode(expected)
            with self.assertRaisesRegex(ValueError, "contract differs"):
                B.contract(raw, expected["nonce"], B.pin(raw)["sha256"])

    def test_duplicate_boot_selector_refused(self):
        with self.assertRaisesRegex(ValueError, "Missing or invalid boot selector"):
            B.cmd_value(["asahi629_glib_nonce=" + "a" * 32] * 2, "asahi629_glib_nonce", B.HEX32)

    def test_session_requires_genuine_local_serial_pam_identity(self):
        self.assertEqual(B.validate_session("c1", session()), session())
        for key, value in (("TTY", "pts/0"), ("Remote", "yes"), ("Service", "sudo"),
                           ("User", "0"), ("Active", "no"), ("Class", "user"), ("Type", "wayland"), ("Leader", "1")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "active local PAM login"):
                B.validate_session("c1", session() | {key: value})

    def test_restore_requires_previous_session_and_leader_retired(self):
        with TemporaryDirectory() as temp, patch.object(B, "WORK", Path(temp)):
            raw = B.encode(dict(boot_id=uuid(3), session=session()))
            (Path(temp) / "inverse.json").write_bytes(raw)
            with patch.object(B, "sessions", return_value=set()):
                B.previous_state("restored", session("c2", "29"), uuid(3))
                for sid, leader in (("c1", "29"), ("c2", "23")):
                    with self.subTest(sid=sid, leader=leader), self.assertRaisesRegex(ValueError, "new PAM session"):
                        B.previous_state("restored", session(sid, leader), uuid(3))
            with patch.object(B, "sessions", return_value={"c1"}), \
                 patch.object(B.time, "monotonic", side_effect=[0, 20]), self.assertRaisesRegex(ValueError, "logout"):
                B.previous_state("restored", session("c2", "29"), uuid(3))
            with self.assertRaisesRegex(ValueError, "different boot"):
                B.previous_state("restored", session("c2", "29"), uuid(4))

    def test_provision_owns_only_code_unit_and_link(self):
        source = (HERE / "guest_b.py").read_bytes()
        toolkit = SimpleNamespace(read=B.read)
        selected = {"code": {B.SOURCE: B.pin(source)}}
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "usr/local").mkdir(parents=True)
            (root / B.UNIT.parent.relative_to("/")).mkdir(parents=True)
            status = B.provision(toolkit, root, selected)
            self.assertTrue(status["created_helper_parent"])
            self.assertTrue(status["created_wants_parent"])
            self.assertEqual(status["script"]["pin"], B.pin(source))
            self.assertEqual(stat.S_IMODE((root / B.SCRIPT.relative_to("/")).stat().st_mode), 0o500)
            self.assertEqual(os.readlink(root / B.WANTS.relative_to("/")), "../" + B.UNIT.name)
            self.assertEqual({path.name for path in root.rglob("*") if path.is_file()},
                             {B.SCRIPT.name, B.UNIT.name})
            self.assertIn(b"ConditionKernelCommandLine=asahi629_glib_nonce\n", B.unit_text(True, True))
            with self.assertRaisesRegex(ValueError, "already exists"):
                B.provision(toolkit, root, selected)

    def test_wrong_block_uuid_refused_before_rw_mount(self):
        with TemporaryDirectory() as temp, patch.object(B, "device", return_value=("255:3", uuid(1))), \
             patch.object(B, "call") as call:
            destination = Path(temp) / "missing"
            with self.assertRaisesRegex(ValueError, "unselected block UUID"):
                B.mount_selected(destination, "vdc", False, uuid(2))
            self.assertFalse(destination.exists())
            call.assert_not_called()

    def test_fixture_secret_is_fixed_format_and_never_repeats_in_other_files(self):
        secret = b"$6$testsalt$" + b"a" * 86 + b"\n"
        fields = B.account_additions(secret, 18000)
        self.assertEqual(fields.keys(), {"passwd", "group", "shadow", "gshadow"})
        self.assertIn(secret.strip(), fields["shadow"])
        self.assertTrue(all(secret.strip() not in fields[name] for name in fields.keys() - {"shadow"}))
        for malformed in (b"plain secret\n", secret + b"\n", secret.replace(b"$6$", b"$5$", 1)):
            with self.assertRaisesRegex(ValueError, "fixture password hash format"):
                B.account_additions(malformed, 18000)

    def test_same_name_inverse_safely_sequences_verification_and_commit(self):
        operations, media = [], {B.OLD: Path("/old"), B.NEW: Path("/new")}

        @contextmanager
        def prepare(paths, incoming, outgoing, before, *, same_name):
            self.assertEqual((paths, incoming, outgoing, before, same_name),
                             ({"glib2": media[B.OLD]}, {"glib2": B.OLD}, {"glib2": B.NEW}, b"candidate", True))
            operations.append("prepare")
            yield dict(add=incoming, remove={}, conflicts=[])

        alpm = SimpleNamespace(inventory=lambda: b"candidate",
                               load=lambda path, name, version: operations.append((path, name, version)),
                               prepared=prepare, commit=lambda: operations.append("commit"),
                               close=lambda: operations.append("close"))
        tx = SimpleNamespace(Alpm=Mock(return_value=alpm),
                             check_prepared=lambda *a, **k: operations.append("check"))
        self.assertEqual(B.commit_inverse(tx, Path("/key"), Path("/log"), media, b"candidate"),
                         {"add": {"glib2": B.OLD}, "remove": {}, "conflicts": []})
        self.assertEqual(operations, [(media[B.OLD], "glib2", B.OLD), (media[B.NEW], "glib2", B.NEW),
                                      "prepare", "check", "commit", "close"])

    def test_stale_candidate_prevents_inverse_and_closes_handle(self):
        tx = SimpleNamespace(Alpm=Mock())
        alpm = tx.Alpm.return_value
        alpm.inventory.return_value = b"drift"
        with self.assertRaisesRegex(ValueError, "Exact candidate lock"):
            B.commit_inverse(tx, Path("/key"), Path("/log"), {}, b"candidate")
        alpm.load.assert_not_called()
        alpm.prepared.assert_not_called()
        alpm.commit.assert_not_called()
        alpm.close.assert_called_once()

    def test_role_refuses_replayed_challenge_before_pam_and_runtime(self):
        selection = binding()
        raw = B.encode(selection)
        with patch.object(B, "boot_guard", return_value=(selection["nonce"], B.pin(raw)["sha256"], uuid(3))), \
             patch.object(B, "read", return_value=raw), patch.object(B, "check_mounts"), \
             patch.object(B, "live_session") as observed, patch.object(B, "Runtime") as runtime:
            with self.assertRaisesRegex(ValueError, "Unexpected serial checkpoint challenge"):
                B.role_main("inverse", selection["challenges"]["candidate"])
            observed.assert_not_called()
            runtime.assert_not_called()

    def test_inverse_does_not_retry_after_ambiguous_commit(self):
        selection = binding()
        raw = B.encode(selection)
        with TemporaryDirectory() as temp, patch.object(B, "WORK", Path(temp)), \
             patch.object(B, "boot_guard", return_value=(selection["nonce"], B.pin(raw)["sha256"], uuid(3))), \
             patch.object(B, "read", return_value=raw), patch.object(B, "check_mounts"), \
             patch.object(B, "call", return_value=SimpleNamespace(stdout=b"active\n")), \
             patch.object(B, "live_session", return_value=session()), patch.object(B, "previous_state"), \
             patch.object(B, "Runtime") as runtime:
            (Path(temp) / "serial.lock").touch()
            runtime.return_value.inverse.side_effect = ValueError("ambiguous commit")
            for message in ("ambiguous commit", "File exists"):
                with self.assertRaisesRegex((ValueError, FileExistsError), message):
                    B.role_main("inverse", selection["challenges"]["inverse"])
            runtime.return_value.inverse.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
