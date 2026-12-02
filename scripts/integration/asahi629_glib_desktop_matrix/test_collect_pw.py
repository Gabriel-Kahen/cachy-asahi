# SPDX-License-Identifier: MIT

import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import collect_pw as P

NONCE = "0123456789abcdef" * 2
IDS = (65534,) * 4
STATUS = dict.fromkeys(P.C.PW_CAPS, "0") | {"NoNewPrivs": "1"}
TOOLS = ("pipewire", "wireplumber", "pw-cat", "pw-link", "pw-dump", "dbus-daemon")


class PipeWireTests(unittest.TestCase):
    def test_authority_boundary(self):
        self.assertEqual(P.authority(IDS, [], STATUS)["capabilities"], dict.fromkeys(P.C.PW_CAPS, 0))
        for ids, groups, status in (((0, 0, 0, 0), [], STATUS), (IDS, [65534], STATUS),
                                    (IDS, [], STATUS | {"NoNewPrivs": "0"}),
                                    *((IDS, [], STATUS | {cap: "0001"}) for cap in P.C.PW_CAPS)):
            with self.subTest(ids=ids, groups=groups, status=status):
                with self.assertRaisesRegex(ValueError, "unprivileged"):
                    P.authority(ids, groups, status)

    def test_live_entry_refuses_ordinary_host_before_any_command(self):
        with patch.object(P.os, "getuid", return_value=1000), patch.object(P.N, "command") as command:
            with self.assertRaisesRegex(ValueError, "unprivileged"):
                P.collect(b"{}", b"unselected", {})
            command.assert_not_called()

    def test_boot_requires_exact_binding_and_nonce_tokens(self):
        proc = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="asahi629-pw-proc-")))
        (proc / "self").mkdir()
        (proc / "self/status").write_text("".join(f"{key}: {value}\n" for key, value in STATUS.items()))
        random = proc / "sys/kernel/random"
        random.mkdir(parents=True)
        (random / "boot_id").write_text("12345678-1234-1234-1234-123456789abc\n")
        pins = {path: {"bytes": 100, "sha256": "d" * 64} for path in P.C.NM_HELPERS}
        report = {"kind": P.KIND, "nonce": NONCE, "source_revision": "a" * 40,
                  "sealed_root_sha256": "b" * 64, "helpers": pins}
        raw = json.dumps(report).encode()
        tokens = f"{P.N.BOOT_SWITCH}={NONCE} {P.SWITCH}={P.C.pin(raw)['sha256']}"
        cmdline = proc / "cmdline"
        cmdline.write_text(tokens)
        with (patch.object(P, "PROC", proc),
              patch.object(P.N, "kernel_interfaces", return_value=["lo"]),
              patch.multiple(P.os, getuid=lambda: 65534, geteuid=lambda: 65534, getgid=lambda: 65534,
                             getegid=lambda: 65534, getgroups=lambda: [], sysconf=lambda _key: 16384,
                             uname=lambda: SimpleNamespace(machine="aarch64"))):
            run, observed, _credentials = P.guest(raw)
            self.assertEqual(run["nonce"], NONCE)
            self.assertEqual(observed, pins)
            with self.assertRaisesRegex(ValueError, "command line does not select"):
                P.guest(raw + b" ")
            cmdline.write_text(tokens + " " + tokens)
            with self.assertRaisesRegex(ValueError, "command line does not select"):
                P.guest(raw)

    def test_mismatched_lock_and_executable_refuse_before_services(self):
        with (patch.object(P, "guest", return_value=({}, {}, {})),
              patch.object(P.N, "executable") as executable,
              patch.object(P.N, "service") as service):
            with self.assertRaisesRegex(ValueError, "exact 629-row"):
                P.collect(b"{}", b"glib2 2.88.3-1\n", {})
            executable.assert_not_called()
            with (patch.object(P.C, "candidate"),
                  patch.object(P.N, "executable", side_effect=ValueError("Executable digest differs"))):
                with self.assertRaisesRegex(ValueError, "Executable digest differs"):
                    P.collect(b"{}", b"synthetic", {})
            service.assert_not_called()

    def test_graph_rejects_duplicate_ids_old_core_and_hardware(self):
        kind = P.C.PW_INTERFACE
        core = {"type": kind + "Core", "id": 0, "info": {"version": "1.6.9"}}
        self.assertEqual(P.C.pw_graph([core]), {0: core})
        for rows in ([core, core], [core | {"info": {"version": "1.6.8"}}],
                     [core, {"id": 10, "type": kind + "Device"}]):
            with self.subTest(rows=rows):
                with self.assertRaises(ValueError):
                    P.C.pw_graph(rows)

    def test_forced_retirement_never_emits_success_record(self):
        out = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="asahi629-service-")))
        marker = out / "ready"
        retired = {}
        with (out / "log").open("xb") as log:
            with patch.object(P.V, "await_terminal", side_effect=P.V.Refused("simulated retirement deadline")):
                with self.assertRaisesRegex(ValueError, "forced retirement"):
                    code = ("import signal,sys,time; from pathlib import Path; "
                            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                            "Path(sys.argv[1]).touch(); time.sleep(30)")
                    with P.N.service([sys.executable, "-I", "-B", "-c", code, str(marker)], P.A.ENV, retired,
                                     "uncooperative", log) as process:
                        P.N.wait(lambda: True if marker.is_file() else None, (process,), 3, "owned control ready")
        self.assertEqual(process.returncode, -9)
        self.assertEqual(retired, {})
        self.assertFalse(P.A.group_signal(process.pid, 0))

    @unittest.skipUnless(os.geteuid() != 0 and all(Path("/usr/bin", item).is_file() for item in TOOLS),
                         "private native control needs an ordinary user and local PipeWire tools")
    def test_unprivileged_real_private_graph_bytes_and_retirement(self):
        version = subprocess.check_output(["/usr/bin/pipewire", "--version"], env=P.A.ENV, timeout=5, text=True)
        if "Linked with libpipewire 1.6.9" not in version:
            self.skipTest("exact PipeWire core API fixture is 1.6.9")
        row = {}
        original = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (P.MAX_FILE, original[1]))
        try:
            with tempfile.TemporaryDirectory(prefix="asahi629-pw-native-") as work:
                P.observe(Path(work), NONCE, row)
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, original)
        self.assertEqual(row["sent_hex"], P.C.pcm(NONCE).hex())
        self.assertEqual(row["received_hex"], row["sent_hex"])
        self.assertEqual(P.C.pcm_offset(bytes.fromhex(row["capture_hex"]), P.C.pcm(NONCE)), row["capture_offset"])
        self.assertTrue(row["socket_removed"] and row["bus_socket_removed"] and row["graph_retired"])
        self.assertEqual(len(row["retired"]), 5)
        self.assertTrue(all(value["term_requested"] and value["group_absent_twice"] for value in row["retired"].values()))
        self.assertEqual(row["retired"]["sink"]["exit"], 1)
        self.assertFalse(any(P.A.group_signal(value["pid"], 0) for value in row["retired"].values()))
        self.assertLess(len(json.dumps(row)), 128 << 10)


if __name__ == "__main__":
    unittest.main()
