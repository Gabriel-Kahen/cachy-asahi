# SPDX-License-Identifier: MIT
"""No-guest controls for the two-lifetime integration."""
import json
import os
from pathlib import Path
from runpy import run_path
import socket
import stat
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from types import SimpleNamespace

from cold_actor import KIND, GUEST_KIND, ROOT_UUID, disk_uuid, parse_contract, qemu_args, admitted
from common import PACKET_SHA, dump, encode, pin
from console import PREFIX, ROLES, Stream, frames, recover, shutdown
from observe import replay, validate_serial
from raw_ext4 import recovery_fixture

NONCE = "a" * 32
DIGEST = "b" * 64
BOOT = "12345678-0000-4000-8000-123456789abc"
CHALLENGES = {role: str(i) * 32 for i, role in enumerate(ROLES, 1)}
SECRET = b"secret-that-never-enters-test-evidence-123"
AUTH = b"$6$abcdefgh$" + b"x" * 86 + b"\n"
PHASE = {"kind": GUEST_KIND, "nonce": NONCE, "root_uuid": ROOT_UUID, "packet_sha256": PACKET_SHA,
         "input_uuid": disk_uuid(NONCE, "INPUT"), "result_uuid": disk_uuid(NONCE, "RESULT"),
         "password_hash_sha256": pin(AUTH)["sha256"], "challenges": CHALLENGES}


def marker(role, token, session=None):
    fields = (role, token, BOOT) + ((session,) if session else ())
    return PREFIX + " ".join(fields).encode() + b"\r\n"


def uart_bytes():
    sessions = ("c1", "c1", "c2", "c2")
    return marker("ready", NONCE) + b"".join(marker(role, CHALLENGES[role], session)
                                             for role, session in zip(ROLES, sessions)) + marker("cleanup", NONCE)


class ActorControls(unittest.TestCase):
    def test_exact_qemu_topology(self):
        out = Path("/out/cold")
        argv = qemu_args(out, Path("/inputs/Image"), NONCE, DIGEST)
        want = ("result.raw,format=raw,readonly=off", "inputs.raw,format=raw,readonly=on",
                "root.raw,format=raw,readonly=off")
        drives = [argv[i + 1] for i, word in enumerate(argv) if word == "-drive"]
        self.assertEqual(len(drives), 3)
        self.assertTrue(all(entry.endswith(suffix) for entry, suffix in zip(drives, want)))
        self.assertEqual([word for word in argv if word.startswith("virtio-blk-device,")],
                         ["virtio-blk-device,drive=result", "virtio-blk-device,drive=inputs",
                          "virtio-blk-device,drive=root"])
        self.assertIn("fstab=no systemd.unit=multi-user.target", argv[argv.index("-append") + 1])
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        self.assertFalse({"-snapshot", "-loadvm", "-incoming", "-enable-kvm", "-bios"} & set(argv))

    def test_invalid_qemu_binding(self):
        with self.assertRaises(ValueError):
            qemu_args(Path("/out/unsafe,path"), Path("/inputs/Image"), NONCE, DIGEST)
        with self.assertRaises(ValueError):
            qemu_args(Path("/out/cold"), Path("/inputs/Image"), NONCE, "invalid")

    def test_bound_disk_challenges_password(self):
        self.assertEqual(parse_contract(PHASE, NONCE, AUTH), PHASE)
        for changes in ({"result_uuid": PHASE["input_uuid"]}, {"root_uuid": BOOT},
                        {"challenges": dict.fromkeys(ROLES, CHALLENGES["inverse"])},
                        {"password_hash_sha256": "0" * 64}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_contract(PHASE | changes, NONCE, AUTH)

    def test_authority_refuses_unissued_expired_and_insufficient_window(self):
        now = 1800000000
        base = {"kind": KIND, "issuer": "Root", "approval_status": "UNAPPROVED", "nonce": NONCE,
                "not_before": now - 10, "not_after": now + 1200, "packet_sha256": PACKET_SHA,
                "a_observation": {"bytes": 1, "sha256": DIGEST}, "tools": {},
                "guest_contract": {"bytes": 1, "sha256": DIGEST}, "sources": {}}
        with TemporaryDirectory() as parent:
            folder = Path(parent)
            valid = folder / "valid.json"
            dump(valid, base)
            self.assertEqual(admitted(valid, pin(encode(base))["sha256"], now), base)
            for i, invalid in enumerate(({"issuer": None}, {"not_after": now - 1}, {"not_after": now + 1199})):
                path = folder / f"bad-{i}.json"
                record = base | invalid
                dump(path, record)
                with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "Fresh scoped"):
                    admitted(path, pin(encode(record))["sha256"], now)


class ProtocolControls(unittest.TestCase):
    def test_fresh_pam_session_and_exact_marker_order(self):
        transcript = uart_bytes()
        self.assertEqual(frames(transcript, NONCE, CHALLENGES)["sessions"]["restored"], "c2")
        for tampered in (transcript.replace(b"c2", b"c1"),
                         transcript.replace(CHALLENGES["inverse"].encode(), b"c" * 32),
                         transcript.rsplit(PREFIX, 1)[0], transcript + transcript):
            with self.assertRaises(ValueError):
                frames(tampered, NONCE, CHALLENGES)

    def test_guest_shutdown_required(self):
        row = {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"}}
        self.assertEqual(shutdown([row]), row)
        for events in ([], [row, row], [row, {"event": "RESET"}],
                       [row | {"data": {"guest": False, "reason": "host-qmp-quit"}}]):
            with self.assertRaises(ValueError):
                shutdown(events)

    def test_uart_two_logins_and_serial_completion(self):
        client, console = socket.socketpair()
        errors = []

        def login(stream, *, prompt_sent=False):
            if not prompt_sent:
                stream.write(b"\r\nfixture login: ")
            self.assertEqual(stream.readline(), b"asahi629-recovery\n")
            stream.write(b"\r\nPassword: ")
            self.assertEqual(stream.readline(), SECRET + b"\n")
            stream.write(b"\r\n[serial ~]$ ")

        def fake_console():
            try:
                with console, console.makefile("rwb", buffering=0) as stream:
                    stream.write(b"fixture login: \r\n" + marker("ready", NONCE))
                    login(stream, prompt_sent=True)
                    for role in ROLES:
                        parsed = stream.readline().decode().split()
                        self.assertEqual(parsed, ["sudo", "-n", "/usr/local/libexec/asahi629-glib-recovery",
                                                  role, CHALLENGES[role]])
                        prefix = b"\r\n\x1b[?2004l\r\x1b]3008;type=tty\x1b\\"
                        stream.write(prefix + marker(role, CHALLENGES[role], "c1" if role in ROLES[:2] else "c2"))
                        stream.write(b"[serial ~]$ ")
                        if role in ("inverse", "finish"):
                            self.assertEqual(stream.readline(), b"exit\n")
                        if role == "inverse":
                            login(stream)
                    stream.write(b"\r\n" + marker("cleanup", NONCE))
            except BaseException as exc:
                errors.append(exc)

        worker = threading.Thread(target=fake_console)
        worker.start()
        with client:
            stream = Stream(client, time.monotonic() + 5, 1 << 18)
            result = recover(stream, NONCE, CHALLENGES, SECRET)
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(result, frames(uart_bytes(), NONCE, CHALLENGES))
        self.assertNotIn(SECRET, stream.data)

    def test_reopened_result_requires_real_serial_session_records(self):
        expected = frames(uart_bytes(), NONCE, CHALLENGES)
        base = {"kind": GUEST_KIND, "nonce": NONCE, "binding": DIGEST, "boot_id": BOOT}
        result = {}
        for role in ROLES:
            row = base | {"role": role, "challenge": CHALLENGES[role], "session": {
                "Id": expected["sessions"][role], "User": "63129", "Name": "asahi629-recovery",
                "TTY": "ttyAMA0", "Service": "login", "Active": "yes", "Remote": "no", "Class": "user-light", "Type": "tty",
                "Leader": "109",
            }}
            if role != "finish":
                row["state"] = {}
            result[role + ".json"] = encode(row)
        result["cleanup.json"] = encode(base | {"role": "cleanup", "launcher_removed": True, "session_retired": "c2",
                                                "covered_accounts": ["passwd", "group", "shadow", "gshadow"]})
        self.assertEqual(validate_serial(result, PHASE, DIGEST, expected)["inverse"]["role"], "inverse")
        touched = json.loads(result["inverse.json"])
        touched["session"]["TTY"] = "pts/0"
        with self.assertRaisesRegex(ValueError, "serial PAM"):
            validate_serial(result | {"inverse.json": encode(touched)}, PHASE, DIGEST, expected)
        removal = json.loads(result["cleanup.json"])
        removal["launcher_removed"] = False
        with self.assertRaisesRegex(ValueError, "cleanup"):
            validate_serial(result | {"cleanup.json": encode(removal)}, PHASE, DIGEST, expected)


class IndependentReadbackControls(unittest.TestCase):
    def test_disposable_fixture_residue_prevents_stopped_pass(self):
        class FixtureTree:
            residue = False
            def path(self, name, **_):
                if name.startswith("etc/") and name.split("/")[-1] in ("passwd", "group", "shadow", "gshadow"):
                    return ((2, stat.S_IFREG | 0o600, 0, 0, 3), 2)
                if name.endswith("90-asahi629-recovery") or name.endswith("asahi629-glib-recovery.service"):
                    return ((2, stat.S_IFREG | 0o600, 0, 0, 3) if self.residue else None, 2)
                if name.endswith("/asahi629-glib-recovery"):
                    return (None, 2)
                return ((2, stat.S_IFDIR | 0o755, 0, 0, None), 2)

            def details(self, _):
                return ({"uid": 0, "gid": 0, "links": 1, "mode": 0o600}, "synthetic")

            def content(self, *_):
                return b"abc"

        tree = FixtureTree()
        clear = recovery_fixture(tree, "original")
        self.assertEqual(clear["accounts"]["shadow"]["pin"], pin(b"abc"))
        tree.residue = True
        with self.assertRaisesRegex(ValueError, "residue"):
            recovery_fixture(tree, "original")

    def test_pinned_inverse_gpg_journal_and_installed_root_replay(self):
        packet = Path(os.environ.get("CACHY_ASAHI_GLIB_CONTROL_PACKET", "/nonexistent"))
        if not packet.exists():
            self.skipTest("selected packet signature replay")
        selected = json.loads((packet / "PACKET.UNISSUED.json").read_bytes())
        payloads = json.loads((packet / "evidence/glib-payloads.json").read_bytes())
        init = json.loads((packet / "evidence/original-boot-artifacts.json").read_bytes())["baseline"]
        repo = Path(__file__).resolve().parents[3]
        trial = SimpleNamespace(**run_path(str(repo / "scripts/install/overlay583_trial/trial.py")))
        core = run_path(str(repo / "scripts/install/asahi_maintenance_trial/guest.py"))
        signer = "68B3537F39A313B3E574D06777193F152BDBE6A6"
        context = {}
        trust = {}
        for version in ("2.88.3-1", "2.90.1-1"):
            raw = (packet / f"trust/glib2-{version}-aarch64.pkg.tar.xz.sig.status").read_bytes()
            context[f"trust-{version}.status"] = raw
            trust[version] = core["signature"](trial, raw, signer)
        journal = (b"[ALPM] transaction started\n[ALPM] downgraded glib2 (2.90.1-1 -> 2.88.3-1)\n"
                   b"[ALPM] transaction completed\n")
        context["inverse.alpm.log"] = journal

        def checkpoint(label, ver):
            return {"lock": selected["files"][f"evidence/{label}.lock"], "reason": 1,
                    "platform": selected["files"]["evidence/platform.lock.json"], "initramfs": init,
                    "payloads": pin(encode(payloads[ver])), "installed_root": {
                        "device": "/dev/vda", "uuid": ROOT_UUID, "bytes": 16 << 30},
                    "machine": "aarch64", "page_size": 16384, "pid1": "/usr/lib/systemd/systemd",
                    "command_line": (f"root=/dev/vda fstab=no systemd.unit=multi-user.target "
                                     f"asahi629_glib_nonce={NONCE} asahi629_glib_binding={DIGEST}"),
                    "gio": {"version": ver.split("-")[0], "loader": "libglib-2.0.so.0 libgio-2.0.so.0"}}

        new, old = checkpoint("candidate", "2.90.1-1"), checkpoint("original", "2.88.3-1")
        records = {"candidate": {"state": new}, "restored": {"state": old}, "inverse": {
            "state": {"initial": new, "restored": old, "trust": trust,
                      "prepared": {"add": {"glib2": "2.88.3-1"}, "remove": {}, "conflicts": []},
                      "alpm_log": pin(journal)}}}
        self.assertEqual(set(replay(records, context, packet, selected, PHASE, DIGEST)), set(trust))
        records["restored"] = {"state": old | {"pid1": "/usr/bin/bash"}}
        with self.assertRaisesRegex(ValueError, "Serial evidence"):
            replay(records, context, packet, selected, PHASE, DIGEST)


if __name__ == "__main__":
    unittest.main(verbosity=2)
