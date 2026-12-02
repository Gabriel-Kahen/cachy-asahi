# SPDX-License-Identifier: MIT

from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import collect_nm as N

NONCE = "1" * 32
HELPERS = {path: {"bytes": 1000, "sha256": "2" * 64} for path in N.HELPERS}
BINDING = {"kind": N.KIND, "nonce": NONCE, "source_revision": "3" * 40, "sealed_root_sha256": "4" * 64,
           "helpers": HELPERS}
RAW = json.dumps(BINDING, sort_keys=True).encode()
CMDLINE = f"root=/dev/vda {N.BOOT_SWITCH}={NONCE} {N.BIND_SWITCH}={N.C.pin(RAW)['sha256']}"


class CollectorTests(unittest.TestCase):
    def test_binding_selects_exact_bytes_and_tokens(self):
        self.assertEqual(N.binding(RAW, CMDLINE), BINDING)
        for raw, cmdline in ((RAW + b" ", CMDLINE), (RAW, CMDLINE + f" {N.BOOT_SWITCH}=unselected"),
                             (RAW, "root=/dev/vda"), (RAW, CMDLINE + f" {N.BIND_SWITCH}")):
            with self.subTest(raw=raw[-10:], cmdline=cmdline[-45:]):
                with self.assertRaisesRegex(ValueError, "command line does not select"):
                    N.binding(raw, cmdline)

    def test_missing_or_unbounded_tool_pins_are_refused(self):
        for helpers in ({}, HELPERS | {"/usr/bin/dbus-daemon": {"bytes": 1 << 25, "sha256": "2" * 64}}):
            with self.subTest(helpers=helpers):
                with self.assertRaisesRegex(ValueError, "Invalid"):
                    N.binding(json.dumps(BINDING | {"helpers": helpers}).encode(), CMDLINE)

    def test_non_guest_refuses_before_any_subprocess(self):
        with patch.object(N.os, "getuid", return_value=65534):
            with patch.object(N, "command") as command:
                with self.assertRaisesRegex(ValueError, "selected installed"):
                    N.collect(RAW, b"unselected", {})
                command.assert_not_called()

    def test_wrong_inventory_refused_before_mount(self):
        with (patch.object(N, "guest", return_value=({}, HELPERS)),
              patch.object(N.C, "candidate", return_value=dict.fromkeys(N.C.NM_PACKAGES, "test")),
              patch.object(N, "executable", side_effect=lambda _path, pin: pin),
              patch.object(N, "command", return_value="glib2 2.88.3-1\n"),
              patch.object(N, "private_mounts") as mounts):
            with self.assertRaisesRegex(ValueError, "Installed full inventory differs"):
                N.collect(RAW, b"glib2 2.90.1-1\n", {})
        mounts.assert_not_called()

    def test_wrong_executable_refused_before_package_query(self):
        with (patch.object(N, "guest", return_value=({}, HELPERS)),
              patch.object(N.C, "candidate"),
              patch.object(N, "executable", side_effect=ValueError("wrong archive member")),
              patch.object(N, "inventory") as inventory,
              patch.object(N, "private_mounts") as mounts):
            with self.assertRaisesRegex(ValueError, "wrong archive member"):
                N.collect(RAW, b"synthetic", {})
        inventory.assert_not_called()
        mounts.assert_not_called()

    def test_bus_reply_shapes(self):
        payload = '{"type":"ao","data":[["/org/freedesktop/NetworkManager/Devices/1"]]}'
        self.assertEqual(N.bus_value(payload, "ao"), ["/org/freedesktop/NetworkManager/Devices/1"])
        self.assertEqual(N.bus_value('{"type":"s","data":"1.58.1"}', "s", scalar=True), "1.58.1")
        with self.assertRaisesRegex(ValueError, "Unexpected D-Bus s reply"):
            N.bus_value('{"type":"s","data":["1.58.1"]}', "s", scalar=True)
        for raw in ('{"type":"s","data":[1]}', '{"type":"ao","data":[]}',
                    '{"type":"ao","type":"s","data":[[]]}'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    N.bus_value(raw, "ao")

    def test_observation_routes_owned_bus_and_emits_verifier_checkpoint(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cachy-nm-route-")))
        path = folder / "bus"
        device = N.NM_PATH + "/Devices/1"
        tool_pins = N.C.NM_BINARIES | HELPERS
        packages = dict.fromkeys(N.C.NM_PACKAGES, "selected") | {"networkmanager": "1.58.1-1"}
        row = {"executables": tool_pins, "before": N.C.CANDIDATE, "after": N.C.CANDIDATE, "packages": packages}
        devices = iter(([], [device]))

        @contextmanager
        def fake_service(argv, env, retired, role, log):
            pid = {"dbus": 100, "daemon": 101}[role]
            self.assertEqual(env["DBUS_SYSTEM_BUS_ADDRESS"], "unix:path=" + str(path))
            if role == "dbus":
                path.touch()
            try:
                yield SimpleNamespace(pid=pid)
            finally:
                retired[role] = {"pid": pid, "exit": 0, "group_absent_twice": True}
                if role == "dbus":
                    path.unlink()

        def fake_command(argv, env):
            self.assertEqual(env["DBUS_SYSTEM_BUS_ADDRESS"], "unix:path=" + str(path))
            if argv[0] == "/usr/bin/nmcli":
                return {"--version": "nmcli tool, version 1.58.1-1\n", "general": "running\n",
                        "status": "lo:loopback\n", "--active": ""}[argv[-1]]
            self.assertIn("--auto-start=no", argv)
            if "GetDevices" in argv:
                signature, value = "ao", next(devices)
            else:
                key = argv[-3] if "call" in argv else argv[-1]
                signature, value = {"NameHasOwner": ("b", True), "GetNameOwner": ("s", ":1.7"),
                                    "GetConnectionUnixProcessID": ("u", 101), "Interface": ("s", "lo"),
                                    "Version": ("s", "1.58.1")}[key]
            return json.dumps({"type": signature, "data": value if "get-property" in argv else [value]})

        with (patch.object(N, "service", side_effect=fake_service),
              patch.object(N, "command", side_effect=fake_command),
              patch.object(N.V, "terminal", return_value=None),
              patch.object(N, "peer", side_effect=lambda _path, pid: pid),
              patch.object(N, "kernel_interfaces", return_value=["lo"])):
            N.observe(folder, row)
        N.C.networkmanager(row, {}, packages)
        self.assertEqual(row["dbus_devices"], {device: "lo"})
        self.assertEqual(sum("GetDevices" in command["argv"] for command in row["commands"]), 2)

    @unittest.skipUnless(os.geteuid() != 0 and all(Path("/usr/bin", tool).is_file() for tool in ("dbus-daemon", "busctl")),
                         "real private bus control requires ordinary user and local D-Bus tools")
    def test_real_unprivileged_private_bus_peer_and_natural_retirement(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cachy-nm-")))
        config, sock = folder / "system.conf", folder / "bus"
        config.write_text(N.bus_config(sock))
        retired = {}
        with (folder / "logs").open("xb") as log:
            with N.service(["/usr/bin/dbus-daemon", "--nofork", "--nopidfile", "--config-file=" + str(config)],
                           N.A.ENV, retired, "dbus", log) as bus:
                self.assertEqual(N.wait(lambda: N.peer(sock, bus.pid) if sock.exists() else None, (bus,), 3,
                                        "test bus"), bus.pid)
                with self.assertRaisesRegex(ValueError, "socket peer"):
                    N.peer(sock, os.getpid())
                reply = N.command(["/usr/bin/busctl", "--address=unix:path=" + str(sock), "--json=short",
                                   "--auto-start=no", "--timeout=2s", "call", N.DBUS, "/org/freedesktop/DBus",
                                   N.DBUS, "GetConnectionUnixProcessID", "s", N.DBUS])
                self.assertEqual(N.bus_value(reply, "u"), bus.pid)
        self.assertEqual(retired["dbus"], {"pid": bus.pid, "exit": 0, "group_absent_twice": True,
                                           "term_requested": True})
        self.assertFalse(sock.exists())


if __name__ == "__main__":
    unittest.main()
