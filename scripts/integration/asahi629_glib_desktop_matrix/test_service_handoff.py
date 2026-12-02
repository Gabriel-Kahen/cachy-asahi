# SPDX-License-Identifier: MIT

from contextlib import contextmanager
import copy
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

import service_guest as G
import service_readback as R
import test_checkpoint as T

P = R.P
HOST = "fedcba98-7654-3210-fedc-ba9876543210"
NONCE = T.NONCE
PROTECTED = P.pin(b"independent package selection")
FIXTURE_PLATFORM = {f"boot/{index:03d}": None for index in range(362)}
PLATFORM_BYTES = P.encode(FIXTURE_PLATFORM)
CANDIDATE = P.pin(T.LOCK)
INITRAMFS = {"gid": 0, "links": 1, "mode": 0o600, "mtime_ns": 123, "pin": P.pin(b"fixture"), "uid": 0}
HELPERS = {name: {"bytes": 1000, "sha256": "e" * 64} for name in R.C.NM_HELPERS}
QMP = b'{"QMP":{"version":{}}}\n{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}\n'


class HandoffTests(unittest.TestCase):
    def setUp(self):
        for api in (T.C, R.C):
            self.enterContext(patch.object(api, "CANDIDATE", CANDIDATE))
        self.enterContext(patch.dict(R.C.candidate.__globals__, {"CANDIDATE": CANDIDATE}))
        self.enterContext(patch.dict(R.C.networkmanager.__globals__, {"CANDIDATE": CANDIDATE}))
        self.enterContext(patch.object(R.C, "PLATFORM", P.pin(PLATFORM_BYTES)))
        self.state = {"ext4_uuid": P.ROOT_UUID, "initramfs": INITRAMFS, "platform": FIXTURE_PLATFORM,
                      "alpm": {"inventory": CANDIDATE, "protected": PROTECTED, "glib_install_reason": 1}}
        root = {"dev": 44, "inode": 777, "bytes": 16 << 30, "nlink": 1, "at_ns": 100, "uuid": P.ROOT_UUID,
                "sha256": "a" * 64, "state_sha256": P.pin(P.encode(self.state))["sha256"], "fsck_exit": 0}
        boot = ("root=/dev/vda rootfstype=ext4 rw fstab=no init=/usr/lib/systemd/systemd "
                "systemd.unit=multi-user.target " + " ".join("systemd.mask=" + name for name in P.MASKS)
                + f" cachy_asahi_glib_desktop={NONCE}")
        self.selection = {
            "kind": "ASAHI629_GLIB_DESKTOP_SERVICE_SELECTION_UNISSUED_V1", "nonce": NONCE,
            "scope": list(P.ROLE_NAMES), "launch_order": list(P.ROLE_NAMES), "source_revision": "b" * 40,
            "boot": {"network": "none", "input_mount": "/inputs", "input_access": "read-only",
                     "command_line": boot, "required_masked_units": list(P.MASKS)},
            "installed_inventory": CANDIDATE, "protected_entries": 362, "protected_platform": P.pin(PLATFORM_BYTES),
            "protected_inventory": PROTECTED, "authority": None, "execution": "NOT RUN",
            "guest_inputs": {name + ".binding.json": P.pin(name.encode()) for name in P.ROLE_NAMES},
            "collectors": {name: P.role_spec(name) for name in P.ROLE_NAMES}, "helper_executables": HELPERS.copy(),
            "sealed_candidate": {"record": root},
        }
        self.binding = {"kind": P.KIND, "nonce": NONCE, "selection": P.pin(P.encode(self.selection)),
                        "entry": P.pin(b"entry"), "protocol": P.pin(b"protocol"), "initramfs": INITRAMFS}
        self.raw = P.encode(self.binding)
        self.run = P.run_context(self.selection, T.RUN["boot_id"])
        self.owner = {
            "kind": R.OWNER_KIND, "nonce": NONCE, "boot_id": self.run["boot_id"], "host_boot_id": HOST,
            "binding_sha256": P.pin(self.raw)["sha256"], "result_uuid": P.media_uuid(NONCE, "result"),
            "qemu": {"pid": 50, "pid_namespace": 1000, "start_ticks": 7}, "natural": True,
            "started_ns": 200, "qemu_exited_ns": 300, "outer_exited_ns": 310, "qemu_exit": 0, "outer_exit": 0,
            "absence": [{"at_ns": point, "scope": False, "containers": [], "qemu": []} for point in (320, 330)],
            "entry_root": P.pin(b"prelaunch root"), "result": {"bytes": P.RESULT_BYTES, "sha256": "c" * 64},
        }
        self.results = {"before.lock": T.LOCK, "after.lock": T.LOCK, "before-platform.json": PLATFORM_BYTES,
                        "after-platform.json": PLATFORM_BYTES}
        self.rows = {role: fixture() | {"status": "PASS", "run": self.run.copy(), "lock": CANDIDATE,
                     "binding": self.selection["guest_inputs"][role + ".binding.json"]}
                     for role, fixture in (("networkmanager", T.networkmanager), ("pipewire", T.pipewire))}
        self.entry = {"root": root | {"inode": 778, "at_ns": 180}, "e2fsck": {"exit": 0}, "state": self.state}
        self.stop = {"root": root | {"inode": 778, "at_ns": 350, "sha256": "f" * 64},
                     "e2fsck": {"exit": 0}, "state": self.state}

    def envelope(self):
        data = self.results | {role + ".json": P.encode(row) for role, row in self.rows.items()}
        manifest = {"kind": P.KIND, "status": "PASS_SERVICE_COLLECTION", "run": self.run, "binding": P.pin(self.raw),
                    "result_uuid": self.owner["result_uuid"], "input_uuid": P.media_uuid(NONCE, "input"),
                    "files": {name: P.pin(data[name]) for name in P.RESULT_DATA},
                    "masked_units": {name: {"load": "masked", "active": "inactive"} for name in P.MASKS},
                    "cgroup_quiet_twice": True}
        data["guest.json"] = P.encode(manifest)
        return data, P.marker(self.run, self.raw, data["guest.json"]) + b"\r\n"

    def join(self, data, uart, qmp=QMP):
        owner = self.owner | {"uart": P.pin(uart), "qmp": P.pin(qmp)}
        R.owner_check(owner, self.selection, self.raw, HOST, 400)
        return R.join(data, self.selection, self.raw, owner, uart, qmp, T.PACKAGES)

    def test_complete_scoped_join_and_distinct_readback(self):
        data, uart = self.envelope()
        output = self.join(data, uart)
        self.assertEqual(output["checks"], {"networkmanager": "PASS", "pipewire": "PASS"})
        self.assertEqual(output["status"], "PASS_STOPPED_ASAHI629_GLIB_SERVICES_ONLY")
        self.assertEqual(output["vendor_tiffgt"], "NOT RUN")
        R.root_readbacks(self.selection, self.binding, self.owner, self.entry, self.stop, self.state)

    def test_required_guest_mask_and_duplicate_boot_selectors(self):
        P.selected(self.binding, self.selection, P.encode(self.selection))
        words = P.cmdline(self.selection, self.raw).split()
        self.assertEqual(G.boot_values(words), (NONCE, P.pin(self.raw)["sha256"]))
        for extra in (words[-1], "asahi629_glib_nonce=" + NONCE, "systemd.mask=other.service", "ro"):
            with self.subTest(extra=extra):
                with self.assertRaises(ValueError):
                    G.boot_values(words + [extra])
        with self.assertRaisesRegex(ValueError, "Wrong root or recovery mask"):
            G.boot_values([word for word in words if word != "systemd.mask=" + P.MASKS[0]])

    def test_media_uuid_and_superblock_refusals(self):
        for role in ("input", "result"):
            selected = P.media_uuid(NONCE, role)
            self.assertEqual(G.uuid_for(NONCE, role), selected)
            content = bytearray(1024)
            content[104:120] = UUID(selected).bytes
            with self.assertRaisesRegex(ValueError, "Wrong selected media filesystem"):
                G.ext4_uuid(bytes(content))
            content[56:58] = b"\x53\xef"
            self.assertEqual(G.ext4_uuid(bytes(content)), selected)
        self.assertNotEqual(P.media_uuid(NONCE, "input"), P.media_uuid(NONCE, "result"))

    def test_live_platform_keeps_empty_regular_files_and_rejects_added_paths(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="asahi629-test-protected-")))
        (root / "boot").mkdir()
        (root / "etc").mkdir()
        path = root / "boot/empty"
        path.touch()

        def info(rel, kind):
            row = (root / rel).lstat()
            return {"uid": row.st_uid, "gid": row.st_gid, "links": row.st_nlink,
                    "mode": stat.S_IMODE(row.st_mode), "type": kind}

        expected = {"boot": info("boot", "directory"), "boot/empty": info("boot/empty", "file") | {"pin": P.pin(b"")},
                    "etc/fstab": None, "etc/crypttab": None}
        self.assertEqual(G.platform(root, expected, INITRAMFS), expected)
        (root / "boot/extra").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected protected entry"):
            G.platform(root, expected, INITRAMFS)

    def test_guard_refuses_host_before_any_mount_tool(self):
        with patch.object(G.os, "getuid", return_value=1000), patch.object(G, "command") as command:
            with self.assertRaisesRegex(ValueError, "Expected offline"):
                G.serve()
            command.assert_not_called()

    def test_guest_entry_exports_then_retires_before_uart_and_poweroff(self):
        workspace = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="asahi629-service-entry-")))
        inputs, results = workspace / "inputs", workspace / "results"
        inputs.mkdir()
        results.mkdir()
        (results / "lost+found").mkdir()
        service = inputs / G.LANE / "service_protocol.py"
        service.parent.mkdir(parents=True)
        service.write_bytes(b"fixture protocol")
        binding = self.binding | {"entry": P.pin(Path(G.__file__).read_bytes()), "protocol": P.pin(service.read_bytes())}
        raw = P.encode(binding)
        for filename, data in (("service.binding.json", raw), ("service-selection.json", P.encode(self.selection)),
                               ("candidate.lock", T.LOCK), ("platform.lock.json", PLATFORM_BYTES)):
            (inputs / filename).write_bytes(data)
        words = P.cmdline(self.selection, raw).split()
        events = []
        masked = {name: {"load": "masked", "active": "inactive"} for name in P.MASKS}

        @contextmanager
        def fake_media(where, _identity, readonly):
            events.append(("mount", where, readonly))
            yield
            events.append(("unmount", where, readonly))

        def dispatch(argv, _timeout, *, cooperative):
            role = P.ROLE_NAMES[sum(event[0] == "collector" for event in events)]
            self.assertEqual(argv, P.role_spec(role)["argv"])
            self.assertTrue(cooperative)
            events.append(("collector", role))
            return 0, P.encode(self.rows[role]), b""

        def poweroff(*_args):
            self.assertEqual(events[-3:], [("unmount", results, False), ("unmount", inputs, True), ("console",)])
            events.append(("poweroff",))

        console = io.StringIO()

        def serial_marker(message):
            events.append(("console",))
            console.write(message.decode("ascii"))

        with (patch.multiple(G, INPUT=inputs, RESULT=results, guard=lambda: (NONCE, P.pin(raw)["sha256"], words,
                                                                              self.run["boot_id"]),
                             early_tools=lambda: None, mounted=lambda *_args: None, mount_rows=lambda *_args: [],
                             block_device=lambda name, *_args: (Path("/dev", name), "fake"), media=fake_media,
                             verify_tree=lambda *_args: None, launchers=lambda *_args: None,
                             mask_checks=lambda *_args: masked, no_children=lambda: None, command=dispatch,
                             ok=lambda _argv: T.LOCK, platform=lambda *_args: FIXTURE_PLATFORM,
                             run_path=lambda _path: vars(P), serial_marker=serial_marker),
              patch.object(G.Path, "is_block_device", return_value=True),
              patch.object(G.os, "execve", side_effect=poweroff),
              patch.object(G.resource, "setrlimit")):
            # The selected helper is the only protected executable read by the mocked entry.
            real_read = G.read

            def read(path, cap):
                return b"fixture pacman" if path == Path("/usr/bin/pacman") else real_read(path, cap)

            self.selection["helper_executables"]["/usr/bin/pacman"] = P.pin(b"fixture pacman")
            for row in self.rows.values():
                row["executables"]["/usr/bin/pacman"] = P.pin(b"fixture pacman")
            binding["selection"] = P.pin(P.encode(self.selection))
            raw = P.encode(binding)
            words[:] = P.cmdline(self.selection, raw).split()
            (inputs / "service.binding.json").write_bytes(raw)
            (inputs / "service-selection.json").write_bytes(P.encode(self.selection))
            with patch.object(G, "read", side_effect=read):
                G.serve()
        self.assertEqual([event for event in events if event[0] == "collector"],
                         [("collector", "networkmanager"), ("collector", "pipewire")])
        self.assertEqual(set(p.name for p in results.iterdir()), P.RESULT_FILES | {"lost+found"})
        self.assertEqual(console.getvalue().strip().encode(), P.marker(self.run, raw, (results / "guest.json").read_bytes()))

    def test_role_privilege_and_boot_binding_refusals(self):
        selection = copy.deepcopy(self.selection)
        selection["collectors"]["pipewire"]["argv"].remove("--no-new-privs")
        with self.assertRaisesRegex(ValueError, "collector privilege"):
            P.profile(selection, "pipewire")
        self.rows["pipewire"]["run"]["boot_id"] = HOST
        with self.assertRaisesRegex(ValueError, "common boot"):
            self.join(*self.envelope())
        self.rows["pipewire"]["run"] = self.run.copy()
        self.rows["pipewire"]["binding"] = self.selection["guest_inputs"]["networkmanager.binding.json"]
        with self.assertRaisesRegex(ValueError, "role binding"):
            self.join(*self.envelope())

    def test_missing_files_and_resealed_wrong_candidate_refused(self):
        data, uart = self.envelope()
        data.pop("pipewire.json")
        with self.assertRaisesRegex(ValueError, "Incomplete or unexpected"):
            self.join(data, uart)
        self.results["after.lock"] = T.LOCK.replace(b"glib2 2.90.1-1", b"glib2 2.88.3-1")
        with self.assertRaisesRegex(ValueError, "exact 629-row"):
            self.join(*self.envelope())

    def test_uart_holds_duplicate_success_and_qmp_host_shutdown(self):
        data, uart = self.envelope()
        for log in (b"random\n", uart + uart, uart + P.KIND.encode() + b" HOLD timeout\n"):
            with self.subTest(log=log[-40:]):
                with self.assertRaisesRegex(ValueError, "UART completion"):
                    self.join(data, log)
        with self.assertRaisesRegex(ValueError, "guest-originated shutdown"):
            self.join(data, uart, QMP.replace(b"guest-shutdown", b"host-qmp-quit"))

    def test_owner_scope_and_observation_order_refusals(self):
        data, uart = self.envelope()
        self.owner["absence"][0]["scope"] = True
        with self.assertRaisesRegex(ValueError, "Two independent"):
            self.join(data, uart)
        self.owner["absence"][0]["scope"] = False
        self.owner["absence"][0]["at_ns"] = self.owner["outer_exited_ns"]
        with self.assertRaisesRegex(ValueError, "observation order"):
            self.join(data, uart)

    def test_clone_custody_and_stopped_platform_refusals(self):
        self.stop["root"]["inode"] = self.selection["sealed_candidate"]["record"]["inode"]
        with self.assertRaisesRegex(ValueError, "clone.*custody"):
            R.root_readbacks(self.selection, self.binding, self.owner, self.entry, self.stop, self.state)
        self.stop["root"]["inode"] = self.entry["root"]["inode"]
        self.stop["state"] = self.state | {"platform": {}}
        with self.assertRaisesRegex(ValueError, "stopped candidate lock"):
            R.root_readbacks(self.selection, self.binding, self.owner, self.entry, self.stop, self.state)

    @unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"), "ext4 fixture tools required")
    def test_real_small_stopped_ext4_result_files_and_wrong_uuid(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="asahi629-test-services-result-")))
        tree, image = directory / "tree", directory / "result.raw"
        tree.mkdir()
        bodies, uart = self.envelope()
        for key, body in bodies.items():
            leaf = tree / key
            leaf.write_bytes(body)
            leaf.chmod(0o600)
        with image.open("wb") as file:
            file.truncate(P.RESULT_BYTES)
        subprocess.run([shutil.which("mke2fs"), "-F", "-q", "-t", "ext4", "-b", "4096", "-O", "^orphan_file",
                        "-U", self.owner["result_uuid"], "-d", str(tree), str(image)], check=True, timeout=10)
        commands = directory / "ownership"
        commands.write_text("".join(f"set_inode_field /{key} {field} 0\n"
                                    for key in bodies for field in ("uid", "gid")))
        subprocess.run([shutil.which("debugfs"), "-w", "-f", commands, image],
                       check=True, capture_output=True, timeout=10)
        expected, _info = R.hash_result(image)
        result = R.result_files(image, self.owner["result_uuid"], expected)
        self.assertEqual(result, bodies)
        self.assertEqual(self.join(result, uart)["checks"], {"networkmanager": "PASS", "pipewire": "PASS"})
        with self.assertRaisesRegex(ValueError, "filesystem UUID"):
            R.result_files(image, P.media_uuid(NONCE, "input"), expected)


if __name__ == "__main__":
    unittest.main()
