# SPDX-License-Identifier: MIT
"""Documents commissioning controls without a guest, FUSE device or mount."""

from contextlib import nullcontext
import json
import os
from pathlib import Path
from runpy import run_path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
G = SimpleNamespace(**run_path(str(HERE / "commission.py")))
C = G.C
L = G.L
NONCE = "12345678" + "a" * 24
ARGS = {"kind": C.KIND, "nonce": NONCE, "actor": C.ACTOR, "pins": C.PINS}


def sealed_argv(nonce=NONCE):
    partition = f"{int(nonce[:8], 16) or 1:08x}-01"
    base = C.BASE + [
        "-kernel", "/out/qt629/Image", "-append",
        f"root=PARTUUID={partition} rootfstype=ext4 rootflags=noload ro rootwait "
        f"console=ttyAMA0,115200n8 init=/overlay583-init cachy_overlay583_nonce={nonce} "
        + "cachy_overlay583_plan=" + "b" * 64 + " cachy_overlay583_worker=" + "c" * 64,
        "-serial", "stdio", "-name", "overlay583-" + nonce, "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
    ]
    for disk, mode in (("boot", "on"), ("inputs", "on"), ("scratch", "off"), ("result", "off")):
        base.extend(["-drive", f"if=none,id={disk},file=/out/qt629/{disk}.raw,format=raw,readonly={mode}",
                     "-device", f"virtio-blk-device,drive={disk}"])
    return base


def layout():
    return {str(i): (point, fstype, "/code" if point == str(G.CODE) else "/", flags, [], f"0:{i}")
            for i, (point, (fstype, flags)) in enumerate(G.OPTIONS.items(), start=1)}


def private_layout(base):
    device = G.baseline(base)
    extras = {
        "101": (str(G.as_guest(G.HELPER)), "ext4", str(G.HELPER), {"ro", "nodev"}, [], device),
        "102": (str(G.TARGET / "dev"), "tmpfs", "/", {"rw", "nosuid", "noexec"}, [], "0:80"),
        "103": (str(G.TARGET / "run"), "tmpfs", "/", {"rw", "nosuid", "nodev", "noexec"}, [], "0:81"),
        "104": (str(G.TARGET / "tmp"), "tmpfs", "/", {"rw", "nosuid", "nodev", "noexec"}, [], "0:82"),
    }
    return base | extras, device


class CommissionTests(unittest.TestCase):
    def test_exact_sealed_argv_only_adds_documents_authority_operands(self):
        base = sealed_argv()
        argv = C.derive(base, base_sha256=C.argv_digest(base), **ARGS)
        self.assertEqual([i for i, item in enumerate(argv) if item != base[i]], [12, 23, 25, 41])
        self.assertEqual(argv[11:14], ["-m", "3072", "-nodefaults"])
        self.assertEqual(argv[23], "/out/qt629/Documents-Image")
        self.assertEqual(argv[25], base[25] + " " + " ".join(C.MARKERS))
        self.assertEqual(argv[41], base[41] + ",cache=none")
        self.assertEqual(len(argv), 48)
        C.boot_markers(argv[25].split(), selected=True)

    def test_zero_prefix_nonce_uses_the_controller_partition_fallback(self):
        nonce = "0" * 8 + "c" * 24
        base = sealed_argv(nonce)
        argv = C.derive(base, base_sha256=C.argv_digest(base), **(ARGS | {"nonce": nonce}))
        self.assertIn("root=PARTUUID=00000001-01", argv[25])

    def test_refuses_changed_argv_even_if_resigned_or_old_marker_reused(self):
        for index, detail in {12: "4095", 23: "/tmp/Replacement", 25: "noncanonical",
                              33: "readonly=off", 41: "cache=unsafe", 44: "-nic"}.items():
            with self.subTest(index=index):
                base = sealed_argv()
                base[index] = detail
                with self.assertRaises(ValueError):
                    C.derive(base, base_sha256=C.argv_digest(base), **ARGS)
        for token in (*C.MARKERS, "cachy_asahi_qt629_screencast_request=0", "cachy_asahi_virtual_proof=1"):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "Documents-only"):
                C.boot_markers([*C.MARKERS, token], selected=True)
        for key, value in (("actor", "sha256:" + "1" * 64), ("pins", {}), ("nonce", "0" * 32)):
            base = sealed_argv()
            with self.subTest(key=key), self.assertRaises(ValueError):
                C.derive(base, base_sha256=C.argv_digest(base), **(ARGS | {key: value}))

    def test_guest_guard_runs_before_any_namespace_or_device_changes(self):
        fail = ValueError("offline ARM64 16 KiB required")
        effect = Mock()
        with patch.object(G.P, "selected_boot", side_effect=fail), patch.dict(
             G.run.__globals__, {"snapshot": effect, "mount": effect, "stage": effect}):
            with self.assertRaisesRegex(ValueError, "offline ARM64"):
                G.run(NONCE, {})
            effect.assert_not_called()

    def test_code_media_requires_the_reviewed_read_only_code_bind(self):
        base = layout()
        G.baseline(base)
        key, row = next((key, row) for key, row in base.items() if row[0] == str(G.CODE))
        with self.assertRaisesRegex(ValueError, "partial guest mount"):
            G.baseline(base | {key: row[:2] + ("/",) + row[3:]})
        with self.assertRaisesRegex(ValueError, "target mount set"):
            G.baseline(base | {"109": (str(G.CODE / "scripts"), "tmpfs", "/", {"rw"}, [], "0:91")})

    def test_proc_census_uses_ppid_without_proc_children_support(self):
        glob = L.children.__globals__
        # Model the retained config: only numeric stat entries are available.
        with patch.dict(glob, {"PROC": SimpleNamespace(iterdir=lambda: map(Path, ("self", "18", "99", "103"))),
                               "process": Mock(side_effect=[(18, 30, 70), FileNotFoundError(), (103, 40, 1)])}):
            self.assertEqual(L.children(70), {18})

    def test_private_mount_rules_fail_closed_on_regular_or_stacked_suid(self):
        base = layout()
        actual, device = private_layout(base)
        G.staged(actual, base, device)
        helper = actual["101"]
        for wrong in (helper[:3] + ({"ro", "nodev", "nosuid"},) + helper[4:],
                      helper[:3] + ({"rw", "nodev"},) + helper[4:],
                      helper[:4] + (["shared:41"],) + helper[5:],
                      helper[:2] + ("/usr/bin",) + helper[3:],
                      helper[:5] + ("0:87",)):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                G.staged(actual | {"101": wrong}, base, device)
        with self.assertRaisesRegex(ValueError, "four"):
            G.staged(actual | {"105": helper}, base, device)
        target = next(key for key, row in base.items() if row[0] == str(G.TARGET))
        row = actual[target]
        with self.assertRaisesRegex(ValueError, "Inherited mount changed"):
            G.staged(actual | {target: row[:3] + ({"rw", "nodev"},) + row[4:]}, base, device)

    def test_witness_staging_is_traversable_under_guest_umask(self):
        with tempfile.TemporaryDirectory() as private:
            target = Path(private)
            (target / "tmp").mkdir()
            old = os.umask(0o077)
            try:
                with patch.dict(G.stage_witness.__globals__, {"TARGET": target}):
                    witness = G.stage_witness(dict.fromkeys(G.SOURCES, b"source"))
            finally:
                os.umask(old)
            self.assertEqual(witness, Path("/tmp/documents-witness") / G.SOURCES[0])
            for path in (target / "tmp/documents-witness").rglob("*"):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755 if path.is_dir() else 0o444)

    def test_documents_authority_does_not_apply_to_ordinary_launchers(self):
        self.assertIn("--no-new-privs", G.ORDINARY)
        self.assertIn("--bounding-set=-all", G.ORDINARY)
        self.assertIn("--clear-groups", G.ORDINARY)
        self.assertNotIn("--no-new-privs", G.DOCUMENTS)
        self.assertEqual(G.DOCUMENTS[-2:], ["--bounding-set=-all,+sys_admin,+dac_read_search,+setuid",
                                           str(G.P.DOCUMENTS_EXEC)])
        self.assertEqual(G.L.HELPER_CAPS, 0x200084)

    def test_helper_requires_one_live_exact_child(self):
        entry = (111, 998, 110, 111, 111, b"S")
        namespace = L.bind_helper.__wrapped__.__globals__
        for changes in ({"children": lambda _: set()}, {"children": lambda _: {111, 112}},
                        {"pidfd_exited": lambda _: True},
                        {"identity": Mock(side_effect=[entry, (111, 999, 110, 111, 111, b"S")])}):
            with self.subTest(changes=changes), patch.dict(namespace, {
                "children": lambda _: {111}, "identity": lambda *_: entry, "pidfd_exited": lambda _: False,
                "pidfd": lambda _: nullcontext(9), "credentials": Mock(), **changes,
            }), self.assertRaises(ValueError):
                with L.bind_helper(110, object(), object()):
                    self.fail("An ambiguous helper was accepted")

    def test_retirement_rejects_timeout_wrong_parent_and_nonzero_exit(self):
        row = (111, 998, L.os.getpid(), 111, 111, b"Z")
        for changes in ({"pidfd_exited": lambda *_: False}, {"process": lambda _: row[:2] + (1,) + row[3:]},
                        {"process": lambda _: (111, 999, *row[2:])}, {"waitpid": lambda *_: (111, 1 << 8)}):
            with self.subTest(changes=changes), patch.dict(L.reap_helper.__globals__, {
                "pidfd_exited": lambda *_: True, "process": lambda _: row, "children": lambda _: {111}
            }), patch.object(L.os, "waitpid", changes.pop("waitpid", lambda *_: (111, 0))),                     patch.dict(L.reap_helper.__globals__, changes), self.assertRaises(ValueError):
                L.reap_helper((111, 998, 9))

    def test_stopped_observer_requires_two_absent_samples_in_same_namespace(self):
        with patch.object(Path, "exists", return_value=False):
            mount = Mock(side_effect=[True, True])
            namespace = Mock(side_effect=[True, True])
            L.stopped(44, mount, namespace, pause=lambda _: None)
            self.assertEqual((mount.call_count, namespace.call_count), (2, 2))
            for mounts, namespaces in (([True, False], [True, True]), ([True, True], [True, False])):
                with self.subTest(mounts=mounts, namespaces=namespaces), self.assertRaisesRegex(ValueError, "survived"):
                    L.stopped(44, Mock(side_effect=mounts), Mock(side_effect=namespaces), pause=lambda _: None)
        with patch.object(Path, "exists", return_value=True), self.assertRaises(ValueError):
            L.stopped(44, lambda: True, lambda: True)

    def test_real_subreaper_tracks_detached_worker_child_without_mounting(self):
        doc = r"""
import os
import signal
import sys
import threading
signal.alarm(7)
reader, writer = os.pipe()

def worker():
    helper = 'import os, signal; signal.alarm(6); print(os.getpid(), flush=True); assert os.read(42, 1) == b""'
    os.posix_spawn(sys.executable, [sys.executable, "-I", "-B", "-c", helper], os.environ,
                   file_actions=[(os.POSIX_SPAWN_DUP2, reader, 42)], setsid=True)
    signal.pause()

threading.Thread(target=worker, daemon=True).start()
signal.pause()
"""
        # Spawn from an active worker and require the Documents TGID to be
        # recorded as the helper's PPID until the supervisor adopts it.
        supervisor = """
import ctypes
import json
import os
from pathlib import Path
from runpy import run_path
import signal
import subprocess
import sys
assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0
life = run_path(sys.argv[1])
bind = life['bind_helper']
bind.__wrapped__.__globals__['credentials'] = lambda *a, **kw: None
signal.alarm(8)
with subprocess.Popen([sys.executable, '-I', '-B', '-c', sys.argv[2]], stdout=subprocess.PIPE,
                      start_new_session=True) as doc:
    pid = int(doc.stdout.readline())
    assert pid in life['children'](doc.pid)
    ns = Path('/proc/self/ns/mnt').stat()
    binary = Path(sys.executable).stat()
    with bind(doc.pid, binary, ns) as helper:
        assert helper[0] == pid
        doc.terminate()
        assert doc.wait(timeout=3) == -signal.SIGTERM
        receipt = life['reap_helper'](helper)
        life['stopped'](pid, lambda: True, lambda: True)
    assert not life['children'](os.getpid())
print(json.dumps(receipt))
"""
        done = subprocess.run([sys.executable, "-I", "-B", "-c", supervisor, str(HERE / "lifetime.py"), doc],
                              capture_output=True, timeout=10)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        receipt = json.loads(done.stdout)
        self.assertIs(receipt["adopted"], True)
        self.assertEqual(receipt["exit"], 0)
        self.assertGreater(receipt["start_ticks"], 0)


if __name__ == "__main__":
    unittest.main()
