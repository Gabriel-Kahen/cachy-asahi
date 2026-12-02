# SPDX-License-Identifier: MIT

from contextlib import nullcontext
import shutil
from pathlib import Path
from runpy import run_path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import service_actor as G
import service_host as H
import service_owner_plan as A

NONCE = "01" * 16
BOOT = "10293847-1122-3344-5566-abcdef012345"
HOST = "00112233-4455-6677-8899-aabbccddeeff"
PIN = A.pin(b"exact finite packet")
OWNED = run_path(str(A.HERE.parent / "arm16k_perl5423_vm/frozen/owned_process.py"))
SLEEP = str(Path(shutil.which("sleep")).resolve())


class OwnerTests(unittest.TestCase):
    def directory(self):
        work = self.enterContext(tempfile.TemporaryDirectory(prefix="asahi-services-owner-"))
        return Path(work).resolve()

    def authority(self):
        return {"kind": A.GRANT, "issuer": "Root", "scope": "sole-local-networkmanager-pipewire",
                "nonce": NONCE, "plan": PIN, "host_boot": HOST, "not_before": 100, "not_after": 3000}

    def test_exact_root_grant_and_full_window(self):
        row = self.authority()
        A.grant(row, {"nonce": NONCE}, PIN, HOST, 3000 - A.BUDGET)
        for changed in ({"issuer": None}, {"host_boot": BOOT}, {"plan": A.pin(b"other")},
                        {"scope": "desktop-all"}, {"nonce": "20" * 16}, {"not_before": 100.0}):
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(ValueError, "sole-slot"):
                    A.grant(row | changed, {"nonce": NONCE}, PIN, HOST, 500)
        with self.assertRaisesRegex(ValueError, "full budget"):
            A.grant(row, {"nonce": NONCE}, PIN, HOST, 3000 - A.BUDGET + 1)

    def test_qemu_order_root_rw_inputs_ro_and_offline(self):
        argv = A.qemu(NONCE, "root=/dev/vda")
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        self.assertIn("-S", argv)
        drives = [argv[i + 1] for i, value in enumerate(argv) if value == "-drive"]
        self.assertEqual([value.split(",")[1] for value in drives], ["id=result", "id=input", "id=root"])
        self.assertEqual([value.rsplit(",", 1)[1] for value in drives], ["readonly=off", "readonly=on", "readonly=off"])
        self.assertTrue(all("/out/vm/" in value and "/sealed/" not in value for value in drives))
        self.assertEqual(argv[argv.index("-append") + 1], "root=/dev/vda")
        with self.assertRaisesRegex(ValueError, "Invalid exact QEMU"):
            A.qemu(NONCE, "root=/dev/vda\n-nic user")

    def process(self, argv, **kwargs):
        child = self.enterContext(subprocess.Popen(argv, start_new_session=True, **kwargs))
        self.addCleanup(child.kill)
        return child

    def identity(self, child, argv):
        raw = A.argv_bytes(argv)
        return raw, {"start_ticks": OWNED["_stat"](child.pid)[4], "executable": G.inode(Path(argv[0])),
                     "expected_argv": A.pin(raw)}

    def observe(self, child, raw, proof, seconds=2):
        G.capture_identity(child.pid, OWNED["_stat"], raw, proof, threading.Event(), time.monotonic() + seconds)

    def test_wrapper_exec_needs_exact_executable_and_two_stable_samples(self):
        argv = [SLEEP, "4"]
        wrapper = "import os, sys; sys.stdin.read(1); os.execv(sys.argv[1], sys.argv[1:])"
        child = self.process([sys.executable, "-c", wrapper, *argv], stdin=subprocess.PIPE)
        raw, proof = self.identity(child, argv)
        self.assertFalse(G.sample_identity(child.pid, OWNED["_stat"], raw, proof))
        self.assertNotEqual(proof["first_unmatched"]["executable"], proof["executable"])
        child.stdin.write(b"x")
        child.stdin.flush()
        self.observe(child, raw, proof)
        first, second = proof["stable"]
        self.assertGreaterEqual(second["at_ns"] - first["at_ns"], A.IDENTITY_INTERVAL_NS)
        self.assertEqual(proof["last"]["argv"], A.pin(raw))

    def test_permanent_wrong_argv_or_executable_refused(self):
        for argv, live, executable in (
                ([SLEEP, "3"], [SLEEP, "4"], SLEEP),
                ([SLEEP, "-c", "import time; time.sleep(4)"], None, sys.executable)):
            with self.subTest(executable=executable):
                child = self.process(live or argv, executable=executable)
                raw, proof = self.identity(child, argv)
                with self.assertRaisesRegex(ValueError, "did not match"):
                    self.observe(child, raw, proof, seconds=0.18)
                self.assertNotIn("stable", proof)
                last = proof["last_unmatched"]
                self.assertEqual(last["argv"], A.pin(A.argv_bytes(live or argv)))
                self.assertEqual(last["argv_first_difference"], len(SLEEP) + 1 if live else None)

    def test_exited_helper_never_starts_monitor_and_retains_diagnostics(self):
        work = self.directory()
        helper = work / "helper"
        helper.write_text("#!/bin/sh\nprintf 'helper exited' >&2\nexit 7\n")
        helper.chmod(0o500)
        with patch.object(G, "monitor") as monitor:
            result = G.owned_vm(work, [str(helper)], {}, {}, OWNED)
        monitor.assert_not_called()
        self.assertIn("exited before cont", result["identity_failure"])
        self.assertEqual(result["qemu_identity"]["terminal"]["status"], 7)
        self.assertEqual(result["retirement"]["exit"], 7)
        self.assertEqual(result["retirement"]["output"], b"helper exited")
        self.assertNotIn("cont_requested_ns", result["qemu_identity"])

    def test_monitor_rechecks_identity_before_cont_and_host_checks_proof(self):
        argv = [SLEEP, "4"]
        started = time.monotonic_ns()
        child = self.process(argv)
        raw, proof = self.identity(child, argv)
        self.observe(child, raw, proof)
        for selected in ([SLEEP, "5"], argv):
            with self.subTest(argv=selected):
                stream = Mock(data=b"")
                stream.receive.return_value = b""
                broker = Mock()
                cold = {"connect": lambda *_: nullcontext(None), "Stream": lambda *_, **__: stream,
                        "Qmp": lambda _: broker}
                outcome = {"qemu_identity": proof.copy(), "qemu": {"start_ticks": proof["start_ticks"]},
                           "started_ns": started}
                G.monitor(self.directory(), child, cold, outcome, threading.Event(), time.monotonic() + 2,
                          OWNED["_stat"], A.argv_bytes(selected))
                if selected != argv:
                    broker.command.assert_called_once_with("qmp_capabilities")
                    self.assertIn("monitor_failure", outcome)
                    self.assertNotIn("cont_requested_ns", outcome["qemu_identity"])
                else:
                    self.assertEqual(broker.command.call_args_list, [call("qmp_capabilities"), call("cont")])
                    outcome["qemu_exited_ns"] = time.monotonic_ns()
                    H.check_qemu_identity(outcome, argv)
                    with self.assertRaisesRegex(ValueError, "Missing stable exact"):
                        H.check_qemu_identity(outcome, [SLEEP, "5"])

    def test_exact_tree_and_no_output_overlap(self):
        root = self.directory()
        d = root / "guest"
        d.mkdir()
        (d / "only").write_bytes(b"exact")
        self.assertEqual(A.staged_tree(d, {"only": A.pin(b"exact")}), {"only": b"exact"})
        (d / "extra").symlink_to("only")
        with self.assertRaisesRegex(ValueError, "Unexpected staged input"):
            A.staged_tree(d, {"only": A.pin(b"exact")})
        plan = {"paths": {name: str(root / name) for name in
                          ("source", "stage", "references", "sealed", "packet", "kernel", "output")}}
        A.paths(plan)
        plan["paths"]["output"] = str(root / "sealed/output")
        with self.assertRaisesRegex(ValueError, "overlaps"):
            A.paths(plan)

    def test_bootstrap_commands_exact_scope_and_occupied_destination(self):
        staged = self.directory()
        script = G.bootstrap_commands(staged, True).decode().splitlines()
        self.assertEqual(script[0], "mkdir /usr/local/libexec")
        self.assertIn("set_inode_field /usr/local/libexec/asahi629-desktop-services.py mode 0100500", script)
        self.assertEqual(script[-1], f"symlink {G.LINK} {G.TARGET}")
        for value in script:
            self.assertNotIn("/sealed", value)
        occupied = G.BOOTSTRAP["asahi629-desktop-services.py"][0][1:]

        def path(name, *, optional, owner):
            self.assertTrue(owner)
            return ((22, 0o40755, 0, 0, None), 3) if name == occupied or name in (
                "usr/local/libexec", "etc/systemd/system", "etc/systemd/system/multi-user.target.wants") else (None, 3)

        with self.assertRaisesRegex(ValueError, "destination already exists"):
            G.bootstrap_plan(SimpleNamespace(path=path))

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("mke2fs", "e2fsck", "debugfs")),
                         "ext4 fixture tools required")
    def test_exact_small_input_and_empty_result_images(self):
        root = self.directory()
        reader = A.R.load_exact(A.R.RESULT_READER, A.R.RESULT_READER_SHA)["Ext4Reader"]
        sample = b"only selected bytes"
        tree = root / "tree"
        tree.mkdir()
        (tree / "selected").write_bytes(sample)
        (tree / "selected").chmod(0o444)
        ownership = root / "ownership"
        ownership.write_text("set_inode_field /selected uid 0\nset_inode_field /selected gid 0\n")
        by_role = {"input": (A.P.INPUT_BYTES, tree, {"selected": sample}),
                   "result": (A.P.RESULT_BYTES, None, {})}
        command = G.command

        def fixture_command(argv, timeout):
            executable, *arguments = argv
            return command([shutil.which(Path(executable).name), *arguments], timeout)

        for role, (size, tree, files) in by_role.items():
            uuid = A.P.media_uuid(NONCE, role)
            image = root / (role + ".raw")
            with patch.object(G, "command", side_effect=fixture_command):
                G.filesystem(image, uuid, size, tree)
            if files:
                subprocess.run([shutil.which("debugfs"), "-w", "-f", ownership, image],
                               check=True, capture_output=True, timeout=10)
            row = {"bytes": size, "uuid": uuid}
            G.media_inventory(reader, image, row, files)
            with self.assertRaisesRegex(ValueError, "filesystem or selected small media UUID"):
                G.media_inventory(reader, image, row | {"uuid": BOOT}, files)
        inputs = root / "input.raw"
        with self.assertRaisesRegex(ValueError, "bytes or permissions"):
            G.media_inventory(reader, inputs, {"bytes": A.P.INPUT_BYTES, "uuid": A.P.media_uuid(NONCE, "input")},
                              {"selected": b"mutated"})

    def test_actor_boundary_refuses_native_host_before_packet(self):
        with patch.object(G.os, "getuid", return_value=1000), patch.object(G.A, "records") as read:
            with self.assertRaisesRegex(ValueError, "isolated offline rootless"):
                G.actor("a" * 64, "b" * 64)
            read.assert_not_called()

    def test_natural_terminal_requires_measured_peak_and_no_oom(self):
        state = {"ExitCode": 0, "Status": "exited", "Running": False, "Pid": 0, "OOMKilled": False, "Error": ""}
        H.check_attach(state, 0, 4 * A.GIB)
        for selection, status, peak in ((state | {"OOMKilled": True}, 0, 1), (state, 0, 0),
                                        (state, 0, 5 * A.GIB + 1), (state, 137, 1),
                                        (state | {"Running": True}, 0, 1)):
            with self.assertRaisesRegex(ValueError, "Missing measured"):
                H.check_attach(selection, status, peak)

    def test_outer_absence_rechecks_all_resource_owners(self):
        output = self.directory()
        timer = {"calls": 0}
        state = {"LoadState": "not-found", "ControlGroup": ""}
        terminal = {"scope": "/user.slice/reviewed", "cgroup": str(output / "not-held"), "cid": "c" * 64}
        guards = {"scope_state": lambda _name: state, "qemu_pids": lambda: []}
        def listed(*args):
            timer["calls"] += 1
            return ""
        legacy = {"Docker": object, "listed": listed}
        seen = H.absent_twice({"nonce": NONCE}, terminal, guards, legacy)
        self.assertEqual(timer["calls"], 4)
        self.assertLess(seen[0]["at_ns"], seen[1]["at_ns"])
        with self.assertRaisesRegex(ValueError, "QEMU still present"):
            H.absent_twice({"nonce": NONCE}, terminal, guards | {"qemu_pids": lambda: [20]}, legacy)

    def test_uart_boot_binding_and_duplicate_completion_refusals(self):
        binding = b"immutable guest"
        line = f"{A.P.KIND} PASS {NONCE} {BOOT} {A.pin(binding)['sha256']} {'a' * 64}\n".encode()
        self.assertEqual(G.extract_boot(line, NONCE, binding), BOOT)
        for bad in (line + line, b"", line.replace(NONCE.encode(), b"2" * 32)):
            with self.assertRaisesRegex(ValueError, "stale nonce-bound"):
                G.extract_boot(bad, NONCE, binding)
        with self.assertRaisesRegex(ValueError, "stale nonce-bound"):
            G.extract_boot(line, NONCE, b"other")

    def test_reflink_and_media_guard_do_not_fallback(self):
        # Assert the command contract used by the actor's only clone call.
        with patch.object(G, "container_boundary"), patch.object(G.A, "records",
                  side_effect=[({"nonce": NONCE, "qemu": {}}, PIN), (self.authority(), PIN)]), \
             patch.object(G.A, "boot_id", return_value=HOST), patch.object(G.A, "grant"), \
             patch.object(G.A, "verify", side_effect=ValueError("before clone")), patch.object(G, "command") as cmd:
            with self.assertRaisesRegex(ValueError, "before clone"):
                G.actor("a" * 64, "b" * 64)
            cmd.assert_not_called()


if __name__ == "__main__":
    unittest.main()
