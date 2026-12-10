# SPDX-License-Identifier: MIT
"""Controls for source projection and the native callback/result joins."""

import base64
from contextlib import ExitStack
from copy import deepcopy
from io import BytesIO
import json
import os
from pathlib import Path
import resource
from runpy import run_path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "actor.py")))
S = A.S
REBIND = SimpleNamespace(**run_path(str(HERE / "rebind.py")))
SURFACE = SimpleNamespace(**run_path(str(HERE / "surface_session.py")))
DIAGNOSTICS = SimpleNamespace(**run_path(str(HERE / "diagnostics.py")))
FUSE = S.REPO / S.P.FUSE
OLD = run_path(str(FUSE / "test_screencast_readback.py"))
NONCE = OLD["NONCE"]


def surface(nonce, compositor, pid=160):
    tail = f"Cachy-Asahi-{nonce} asahi629-{nonce} {pid} {compositor} 42 0 Virtual-1 1280x800 1\n"
    frame = f"ASAHI629_GLIB_WAYLAND_V2 FRAME {tail}"
    sync = f"ASAHI629_GLIB_WAYLAND_V2 CLOSE_SYNC {tail}"
    proof = SURFACE.marker(frame.encode(), nonce, pid, compositor, "FRAME")
    return proof | {"peer": {"pid": compositor, "uid": 65534, "gid": 65534, "inode": 5, "device": 9},
                    "frame_transcript": frame, "close_sync_transcript": sync,
                    "retirement": {"pid": pid, "exit": 0, "group_absent_twice": True}}


class CandidatePortal(unittest.TestCase):
    def setUp(self):
        packed = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.code = S.P.project(S.REPO)
        for leaf, body in self.code.items():
            destination = packed / leaf
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(body)
        self.receipt = run_path(str(packed / S.P.FUSE / "screencast_receipt.py"))
        self.docs = run_path(str(packed / S.P.FUSE / "receipt.py"))["validate"]
        self.sdk = run_path(str(packed / S.P.PORTAL / "preflight.py"))["SDK"]
        self.session = run_path(str(packed / S.P.PORTAL / "session.py"))

    def test_exact_sdk_and_stopped_retirement_source(self):
        self.assertEqual(self.sdk, self.receipt["SDK"])
        self.assertEqual(self.sdk["glib2"], "2.90.1-1")
        self.assertEqual(self.sdk | S.P.SDK_EXTENSION, self.sdk)
        self.assertEqual(self.session["QT_PROVIDER"]["6.12.0-3"], "qt6-base")
        self.assertEqual(self.session["PICKER_INSPECTION_SECONDS"], 8)
        self.assertIn(b'stack.enter_context(reaping_scope(lifetime))', self.code[S.P.PORTAL + "session.py"])
        self.assertEqual(self.code[S.P.PORTAL + "session.py"].count(S.P.LOCAL_PACMAN.encode()), 2)
        self.assertEqual(self.code[S.P.PORTAL + "preflight.py"].count(S.P.LOCAL_PACMAN.encode()), 1)

    def test_services_ready_before_mapping_and_capture_after_mapping(self):
        session = self.code[S.P.PORTAL + "session.py"].decode()
        stages = (
            'await_name("Hyprland backend", BACKEND, backend)',
            'trace.probe_backend(ATSPI, address, env, cleanup, "before_surface")',
            'await_name("portal frontend", PORTAL, portal)',
            'trace.mark("frontend_interface")',
            'SURFACE.owned_surface(',
            'trace.probe_backend(ATSPI, address, env, cleanup, "after_surface")',
            'witness = trace.launched("client"',
            'captured = frame(stdout, request, portal.pid, args.width, args.height)',
        )
        positions = [session.index(stage) for stage in stages]
        self.assertEqual(positions, sorted(positions))

    def test_screencast_only_keeps_the_full_portal_and_omits_the_extra_client(self):
        source = S.P.project(S.REPO, S.P.SCREENCAST_ONLY)
        self.assertFalse(set(source) & S.P.SURFACE)
        self.assertNotIn(b"SURFACE.owned_surface", source[S.P.PORTAL + "session.py"])
        self.assertIn(b"PICKER_INSPECTION_SECONDS = 8", source[S.P.PORTAL + "session.py"])
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        validator = root / "receipt.py"
        validator.write_bytes(source[S.P.FUSE + "screencast_receipt.py"])
        portal = run_path(str(validator))
        row = OLD["receipt"]()
        row.update(kind=S.P.SCREENCAST_KIND, status=S.P.STATUS, sdk=row["sdk"] | {"glib2": "2.90.1-1"})
        row["session"]["packages"]["glib2"] = "2.90.1-1"
        self.assertEqual(portal["validate"](row, NONCE, self.docs), row)
        with self.assertRaises(ValueError):
            self.receipt["validate"](row, NONCE, self.docs)
        with self.assertRaises(ValueError):
            portal["validate"](row | {"session": row["session"] | {"surface": {}}}, NONCE, self.docs)

    def test_native_only_requires_observation_sync_and_owned_socket_retirement(self):
        source = S.code_files(S.P.NATIVE_ONLY)
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        for leaf, data in source.items():
            path = root / leaf
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        rendered = source[S.P.PORTAL + "session.py"].decode()
        selected = rendered[rendered.index("def run(args):"):rendered.index("def main():")]
        self.assertIn("SURFACE.owned_surface", selected)
        self.assertNotIn('start("backend"', selected)
        self.assertNotIn('start("portal"', selected)
        self.assertNotIn('start("witness"', selected)
        self.assertIn('"wayland_sockets_absent_twice"] = True', selected)
        self.assertIn('env | {"WAYLAND_DEBUG": "server"}', selected)
        self.assertNotIn(b"WAYLAND_DEBUG", self.code[S.P.PORTAL + "session.py"])
        header = S.P.LANE + "native_socket_loop.h"
        client_source = S.P.LANE + "surface.c"
        self.assertEqual(source[header], self.code[header])
        self.assertIn(header, run_path(str(root / S.P.PORTAL / "preflight.py"))["SOURCES"])
        self.assertIn(header.encode(), self.code[S.P.PORTAL + "preflight.py"])
        for body in (self.code[client_source], source[client_source]):
            post_frame = body.split(b'emit("FRAME"', 1)[1]
            self.assertIn(b"sync_observation(display, &surface)", post_frame)
            self.assertNotIn(b"wl_display_roundtrip", post_frame)
        self.assertNotIn(b"#define PORTAL_SYNC_PROGRESS", self.code[client_source])
        self.assertIn(b"#define PORTAL_SYNC_PROGRESS", source[client_source])

        portal = run_path(str(root / S.P.FUSE / "screencast_receipt.py"))
        native = run_path(str(root / S.P.LANE / "surface_session.py"))
        row = OLD["receipt"]()
        row.update(kind=S.P.NATIVE_KIND, status=S.P.NATIVE_STATUS, sdk=self.sdk, native_stage_retired=True)
        del row["screen_cast_staged_retired"]
        row["binaries"]["surface"] = {"bytes": 9900, "sha256": "4" * 64}
        session = row["session"]
        for leaf in ("picker", "frame", "transcript"):
            del session[leaf]
        session["packages"]["glib2"] = "2.90.1-1"
        session["retired"] = {name: proof for name, proof in session["retired"].items() if name in portal["SERVICES"]}
        compositor = session["retired"]["compositor"]
        compositor["exit"] = 0
        proof = surface(NONCE, compositor["pid"])
        proof["observation_sync_transcript"] = proof.pop("close_sync_transcript").replace("CLOSE_SYNC", "OBSERVATION_SYNC")
        proof["sync_progress_transcript"] = native["SYNC_PROGRESS"].decode("ascii")
        session.update(surface=proof, wayland_sockets_absent_twice=True)
        self.assertEqual(portal["validate"](row, NONCE, self.docs), row)
        with self.assertRaises(ValueError):
            self.receipt["validate"](row, NONCE, self.docs)
        with self.assertRaisesRegex(ValueError, "socket retirement"):
            portal["validate"](row | {"session": session | {"wayland_sockets_absent_twice": False}}, NONCE, self.docs)
        with self.assertRaisesRegex(ValueError, "sync progress"):
            broken = proof | {"sync_progress_transcript": proof["sync_progress_transcript"].replace("sync_acknowledged", "sync_deadline")}
            portal["validate"](row | {"session": session | {"surface": broken}}, NONCE, self.docs)
        with self.assertRaisesRegex(ValueError, "sync progress"):
            broken = proof | {"sync_progress_transcript": proof["sync_progress_transcript"] +
                "ASAHI629_WAYLAND_SYNC_HOLD callback=12 send_queue=768 read_queue=0\n"}
            portal["validate"](row | {"session": session | {"surface": broken}}, NONCE, self.docs)
        with self.assertRaisesRegex(ValueError, "compositor differs|distinct owned service"):
            changed = deepcopy(row)
            changed["session"]["retired"]["compositor"]["exit"] = -15
            portal["validate"](changed, NONCE, self.docs)
        with self.assertRaises(ValueError):
            proof["observation_sync_transcript"] = proof["observation_sync_transcript"].replace("OBSERVATION_SYNC", "CLOSE_SYNC")
            portal["validate"](row, NONCE, self.docs)

    @unittest.skipUnless(hasattr(os, "memfd_create"), "Linux memfd is required for the Wayland allocation fixture")
    def test_owned_child_memfd_grows_with_unchanged_limits_and_bounded_log_drains(self):
        with ExitStack() as stack:
            trace = DIAGNOSTICS.Trace(NONCE, stack)
            stdout, stderr = trace.stream("client_stdout"), trace.stream("client_stderr")
            retired = {}
            expected_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
            script = (f"import os, resource, sys; assert resource.getrlimit(resource.RLIMIT_FSIZE) == {expected_limit!r}; "
                      "fd = os.memfd_create('picker-shm'); os.ftruncate(fd, 593920); assert os.fstat(fd).st_size == 593920; "
                      "sys.stdout.buffer.write(b'frame\\n'); sys.stderr.buffer.write(b'native\\x00log\\n')")
            argv = [sys.executable, "-I", "-B", "-c", script]
            atspi = self.session["ATSPI"]
            with atspi.owned(argv, atspi.ENV, retired, "client", output=stdout, error_output=stderr) as process:
                trace.launched("client", process)
                self.assertEqual(process.wait(timeout=5), 0)
            self.assertEqual(trace.body("client_stdout"), b"frame\n")
            self.assertEqual(trace.body("client_stderr"), b"native\x00log\n")
            self.assertTrue(retired["client"]["group_absent_twice"])

    def test_rebind_rejects_old_sdk_and_preserves_both_frame_witnesses(self):
        # A synthetic positive receipt exercises only the verifier.
        row = OLD["receipt"]()
        with self.assertRaises(ValueError):
            self.receipt["validate"](row, NONCE, self.docs)
        row.update(kind=S.P.KIND, status=S.P.STATUS, sdk=self.sdk)
        row["binaries"]["surface"] = {"bytes": 9900, "sha256": "4" * 64}
        session = row["session"]
        session["packages"]["glib2"] = "2.90.1-1"
        compositor = session["retired"]["compositor"]["pid"]
        session["surface"] = surface(NONCE, compositor)
        self.assertEqual(self.receipt["validate"](row, NONCE, self.docs), row)
        cases = (
            ("surface", None),
            ("surface", surface(NONCE, compositor, pid=session["retired"]["witness"]["pid"])),
            ("transcript", session["transcript"].replace("FRAME_SESSION_CLOSED", "FRAME_ONLY")),
            ("packages", session["packages"] | {"glib2": "2.88.3-1"}),
        )
        for key, tampered in cases:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.receipt["validate"](row | {"session": session | {key: tampered}}, NONCE, self.docs)

    def test_mapped_native_client_and_bound_peer_across_session_close(self):
        proof = surface(NONCE, 101)
        self.assertEqual(SURFACE.validate(proof, NONCE, 101), proof)
        for section, key, bad in (("peer", "pid", 31), ("peer", "uid", 0), ("retirement", "exit", -9)):
            changed = deepcopy(proof)
            changed[section][key] = bad
            with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                SURFACE.validate(changed, NONCE, 101)
        for first, second in (("Virtual-1", "Virtual-2"), ("1280x800", "1024x768"), ("42 0", "43 0"),
                              (" 1\n", " 2\n"), ("CLOSE_SYNC", "FRAME"), (proof["app_id"], "other")):
            changed = proof | {"close_sync_transcript": proof["close_sync_transcript"].replace(first, second)}
            with self.subTest(field=first), self.assertRaises(ValueError):
                SURFACE.validate(changed, NONCE, 101)
        missing = proof.copy()
        del missing["close_sync_transcript"]
        with self.assertRaises(ValueError):
            SURFACE.validate(missing, NONCE, 101)

    def test_callback_requires_one_exact_line(self):
        proof = surface(NONCE, 101)
        data = proof["frame_transcript"].encode()
        for tampered in (data * 2, data.replace(b"160 101", b"160 102"), data.replace(b"42 0", b"42 4294967296")):
            with self.assertRaises(ValueError):
                SURFACE.marker(tampered, NONCE, 160, 101, "FRAME")

    def test_cold_control_uses_the_documents_reference_pin(self):
        generic_size, generic_sha = S.C.REFERENCES["baseline"]
        self.assertEqual(S.CONTROL["bytes"], generic_size)
        self.assertNotEqual(S.CONTROL["sha256"], generic_sha)
        self.assertEqual(S.CONTROL["sha256"], "825613f10f54f560f78fdd9829cecd93ef967c26e37d3a6f62dc260ec9028b1c")

    def test_rebind_admits_only_exact_historical_bytes_at_the_current_identity(self):
        room = Path(self.enterContext(TemporaryDirectory())).resolve()
        root, observation, proof = (room / name for name in ("root.raw", "historical.json", "rebind.json"))
        original = b"sealed candidate disk"
        root.write_bytes(original)
        root.chmod(0o400)
        info = root.lstat()
        historical = {"bytes": len(original), "sha256": S.pin(original)["sha256"], "dev": info.st_dev + 1,
                      "inode": info.st_ino, "nlink": info.st_nlink, "fsck_exit": 0, "uuid": S.SEALED_UUID,
                      "state_sha256": S.SEALED_STATE}
        observation.write_bytes(S.wire({"sealed": historical, "owner": {"natural": True}}))
        observation_pin = S.pin(observation.read_bytes())
        body_pin = S.pin(original)
        bindings = {"OBSERVATION": observation_pin, "SEALED_ROOT": body_pin}
        with patch.dict(S.candidate_seal.__globals__, bindings), patch.dict(REBIND.S.sealed_observation.__globals__, bindings), \
                patch.multiple(REBIND.S, **bindings):
            with self.assertRaisesRegex(ValueError, "inode changed"):
                S.same_candidate(root, S.candidate_seal(observation)[0])
            self.assertEqual(S.candidate_seal(observation), (historical, None))
            checked = REBIND.observe(root, observation)
            proof.write_bytes(S.wire(checked))
            approved = S.pin(proof.read_bytes())
            rebound, observed = S.candidate_seal(observation, proof, approved["sha256"])
            self.assertEqual(observed, approved)
            self.assertEqual(rebound | {"dev": historical["dev"], "rebound_times": None},
                             historical | {"rebound_times": None})
            self.assertEqual(S.same_candidate(root, rebound)[0], info.st_dev)
            with self.assertRaisesRegex(ValueError, "approved"):
                S.candidate_seal(observation, proof)
            with self.assertRaisesRegex(ValueError, "file bytes"):
                S.candidate_seal(observation, proof, "f" * 64)
            for changed in (checked | {"inode": checked["inode"] + 1}, checked | {"body": S.pin(b"replacement")}):
                proof.write_bytes(S.wire(changed))
                with self.assertRaisesRegex(ValueError, "re-attestation differs"):
                    S.candidate_seal(observation, proof, S.pin(proof.read_bytes()))
            os.utime(root, ns=(info.st_atime_ns, info.st_mtime_ns + 1000))
            with self.assertRaisesRegex(ValueError, "timestamps changed"):
                S.same_candidate(root, rebound)
            root.chmod(0o600)
            root.write_bytes(original[::-1])
            root.chmod(0o400)
            with self.assertRaisesRegex(ValueError, "image digest differs"):
                REBIND.observe(root, observation)
        self.assertEqual(S.pin(observation.read_bytes()), observation_pin)

    def test_authority_rejects_unissued_live(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        path = root / "unissued.json"
        ref, argv = S.pin(b"recipe"), "a" * 64
        selection = {"nonce": NONCE, "qemu_sha256": argv}
        binding = {"kind": A.UNISSUED, "phase": "cold", "nonce": NONCE, "preparation": ref, "qemu_sha256": argv}
        data = S.wire(binding)
        S.write(path, data)
        self.assertEqual(A.admitted(path, S.pin(data)["sha256"], "cold", selection, ref), S.pin(data))
        with self.assertRaises(ValueError):
            A.admitted(path, S.pin(data)["sha256"], "live", selection, ref)

    def test_uart_requires_report_digest_after_retirement(self):
        digest = "b" * 64
        line = f"ASAHI629_GLIB_PORTAL {NONCE} PASS {digest}\n".encode()
        A.exact_uart(b"kernel banner\r\n" + line, NONCE, digest)
        for invalid in (line * 2, line.replace(b"PASS", b"HOLD"), b"kernel banner\n"):
            with self.assertRaises(ValueError):
                A.exact_uart(invalid, NONCE, digest)

    def test_uart_persists_the_primary_bounded_hold_reason(self):
        text = b"X" * 1500
        wire = (b"Candidate portal guest held: " + text + b"\r\n" +
                f"ASAHI629_GLIB_PORTAL {NONCE} HOLD portal\r\n".encode())
        with self.assertRaisesRegex(ValueError, "Guest HOLD during portal") as failure:
            A.uart_pass_digest(wire, NONCE)
        self.assertTrue(str(failure.exception).endswith("X" * 384))
        self.assertLess(len(str(failure.exception)), 430)

    @unittest.skipUnless(shutil.which("pacman"), "pacman is required for an offline local database fixture")
    def test_local_query_suppresses_only_ambient_sync_warning(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        local = root / "var/lib/pacman/local"
        pkg = local / "test-package-1-1"
        pkg.mkdir(parents=True)
        (local / "ALPM_DB_VERSION").write_text("9\n")
        (pkg / "desc").write_text("%NAME%\ntest-package\n\n%VERSION%\n1-1\n\n")
        config = root / "with-sync.conf"
        config.write_text("[options]\nArchitecture = auto\n\n[core]\nServer = file:///offline-test-repository\n")
        query = ["/usr/bin/pacman", "--root", str(root)]
        env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
        ambient = subprocess.run(query + ["--config", str(config), "-Q"], env=env, capture_output=True, timeout=5, check=True)
        clean = subprocess.run(query + list(S.G.LOCAL_INVENTORY[1:]), env=env, capture_output=True, timeout=5, check=True)
        expected = b"test-package 1-1\n"
        self.assertEqual(ambient.stdout, clean.stdout)
        self.assertIn(b"warning: database file for 'core' does not exist", ambient.stderr)
        with self.assertRaisesRegex(ValueError, r"entry, exit=0, rows=1.*stderr_bytes=[1-9]"):
            S.G.validate_inventory(ambient, expected, "entry")
        S.G.validate_inventory(clean, expected, "entry")
        with self.assertRaisesRegex(ValueError, "retirement"):
            S.G.validate_inventory(clean, b"test-package 2-1\n", "retirement")


class StartupDiagnostics(unittest.TestCase):
    def test_picker_first_and_last_attempt_details_are_exact(self):
        old = b"ASAHI629_PICKER_PENDING 87 registered=0 apps=0\n"
        current = b"ASAHI629_PICKER_PENDING 87 registered=1 window=1 screen=1 restore=1 active=0 showing=-1\n"
        with ExitStack() as stack:
            trace = DIAGNOSTICS.Trace(NONCE, stack)
            for evidence in (old, current):
                trace.picker("inspect", "unfocused", subprocess.CompletedProcess([], 75, b"", evidence))
            row = trace.picker_samples["inspect unfocused"]
            self.assertEqual(row["attempts"], 2)
            self.assertLessEqual(row["first"]["elapsed_ms"], row["last"]["elapsed_ms"])
            for phase, marker in (("first", old), ("last", current)):
                self.assertEqual(row[phase]["exit"], 75)
                self.assertEqual(base64.b64decode(row[phase]["stderr"]["base64"]), marker)

    def test_startup_trace_retains_owner_observations_and_exact_log_bytes(self):
        terminal = SimpleNamespace(buffer=BytesIO())
        with ExitStack() as stack:
            trace = DIAGNOSTICS.Trace(NONCE, stack)
            trace.stream("backend")
            raw = b"x" * 800 + b"\x00\x1b[31mfrontend\n" * 120
            trace.stream("frontend").write(raw)
            backend = trace.launched("backend", SimpleNamespace(pid=72, poll=lambda: None))
            frontend = trace.launched("frontend", SimpleNamespace(pid=84, poll=lambda: None))
            trace.owner("org.freedesktop.impl.portal.desktop.hyprland", backend, 72)
            trace.owner("org.freedesktop.portal.Desktop", frontend, None)
            trace.phase = "portal frontend D-Bus ownership"
            trace.note("wayland_frame", b"frame marker\n")
            wire = trace.report()
        with patch.object(sys, "stderr", terminal):
            detail = DIAGNOSTICS.forward(wire + b"Owned ScreenCast held: portal frontend\n", NONCE)
            self.assertEqual(detail, b"Owned ScreenCast held: portal frontend")
            self.assertEqual(terminal.buffer.getvalue(), wire)
            self.assertRaises(ValueError, DIAGNOSTICS.forward, wire * 2, NONCE)
            self.assertRaises(ValueError, DIAGNOSTICS.forward, wire, "0" * 32)
        row = json.loads(wire[len(DIAGNOSTICS.PREFIX):])
        self.assertEqual(row["ownership"]["org.freedesktop.portal.Desktop"]["missing"], 1)
        self.assertIsNone(row["ownership"]["org.freedesktop.portal.Desktop"]["last_exit"])
        self.assertIsNone(row["roles"]["client"])
        retained = row["streams"]["frontend"]
        self.assertEqual(retained["total_bytes"], len(raw))
        self.assertEqual(retained["offset"], len(raw) - DIAGNOSTICS.TAIL)
        self.assertEqual(base64.b64decode(retained["base64"]), raw[-DIAGNOSTICS.TAIL:])

    def test_oversized_client_stream_keeps_a_bounded_tail_and_refuses_acceptance(self):
        raw = b"x" * (DIAGNOSTICS.CLIENT_CAP + 4096) + b"end\n"
        with ExitStack() as stack:
            trace = DIAGNOSTICS.Trace(NONCE, stack)
            self.assertEqual(trace.stream("client_stdout").write(raw), len(raw))
            with self.assertRaisesRegex(ValueError, "exceeded its bounded transcript"):
                trace.body("client_stdout")
            self.assertEqual(len(trace.files["client_stdout"].body), DIAGNOSTICS.CLIENT_CAP)
            record = json.loads(trace.report()[len(DIAGNOSTICS.PREFIX):])["streams"]["client_stdout"]
            self.assertEqual(record["total_bytes"], len(raw))
            self.assertEqual(base64.b64decode(record["base64"]), raw[-DIAGNOSTICS.TAIL:])

    def test_picker_process_diagnostic_checks_the_exact_generation(self):
        raw = Path("/proc/self/stat").read_bytes().rpartition(b") ")[2].split()
        ticks = int(raw[19])
        live = DIAGNOSTICS.picker_proc((os.getpid(), ticks))
        self.assertEqual(live["start_ticks"], ticks)
        self.assertEqual(live["state"], "R")
        self.assertEqual(DIAGNOSTICS.picker_proc((os.getpid(), ticks + 1))["state"], "replaced")

    def test_selected_backend_get_all_is_bounded_and_preserves_reply_or_timeout(self):
        calls = []
        body = b'a{sv} 2 "version" u 5 "AvailableSourceTypes" u 1\n'
        cleanup = object()

        def command(argv, env, **limits):
            calls.append((argv, limits))
            if len(calls) == 2:
                raise ValueError("Probe helper timed out")
            return subprocess.CompletedProcess(argv, 0, body, b"")

        with ExitStack() as stack:
            trace = DIAGNOSTICS.Trace(NONCE, stack)
            for phase in ("before_surface", "after_surface"):
                trace.probe_backend(SimpleNamespace(command=command), "unix:path=/tmp/test-bus", {}, cleanup, phase)
            self.assertEqual(calls[0], calls[1])
            argv, limits = calls[0]
            self.assertIn("--auto-start=no", argv)
            self.assertEqual(argv[-3:], ["GetAll", "s", "org.freedesktop.impl.portal.ScreenCast"])
            self.assertEqual(limits, {"seconds": 4, "limit": 4096, "cleanup": cleanup})
            before = trace.queries["before_surface"]
            self.assertEqual(base64.b64decode(before["stdout"]["base64"]), body)
            self.assertEqual(before["exit"], 0)
            self.assertTrue(trace.queries["after_surface"]["timeout"])

            refused = ValueError("Probe helper timed out")
            refused.add_note("cleanup held")
            trace.queries.clear()

            def failure(*args, **kwargs):
                raise refused

            with self.assertRaises(ValueError):
                trace.probe_backend(SimpleNamespace(command=failure), "unix:path=/tmp/test-bus", {}, cleanup,
                                    "before_surface")


class StoppedResult(unittest.TestCase):
    @unittest.skipUnless(shutil.which("mke2fs"), "ext4 fixture tools are required")
    def test_control_runtime_pack_keeps_file_directory_and_alias_distinct(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        archives = root / "archives"
        modules, mpdecimal = (archives / name for name in S.C.RUNTIME_PACKAGES)
        modules.parent.mkdir(parents=True)
        library = "usr/lib/python3.14"
        file_paths = ("usr/bin/python3.14", "usr/lib/libpython3.14.so.1.0", library + "/os.py")

        def put(archive, name):
            raw = b"fixture runtime\n"
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            archive.addfile(info, BytesIO(raw))

        with tarfile.open(modules, "w:xz") as archive:
            directory = tarfile.TarInfo(library)
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            for name in file_paths:
                put(archive, name)
        with tarfile.open(mpdecimal, "w:xz") as archive:
            put(archive, "usr/lib/libmpdec.so.4.0.1")
            alias = tarfile.TarInfo("usr/lib/libmpdec.so.4")
            alias.type = tarfile.SYMTYPE
            alias.linkname = "libmpdec.so.4.0.1"
            archive.addfile(alias)

        packed = root / "packed"
        manifest = A.runtime_manifest(archives, packed, {})
        files, aliases, dirs = manifest
        self.assertIn("runtime/" + library, dirs)
        self.assertNotIn("runtime/" + library, files)
        self.assertEqual(aliases, {"runtime/usr/lib/libmpdec.so.4": "libmpdec.so.4.0.1"})
        base = root / "input.raw"
        with base.open("xb") as image:
            image.truncate(32 << 20)
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-O", "^orphan_file", "-d",
                        str(packed), str(base)], check=True, timeout=8, capture_output=True)
        S.C.verify_input(SimpleNamespace(**run_path(str(A.READER))), base, manifest)

    @unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"), "ext4 fixture tools are required")
    def test_clean_root_owned_result_is_reopened_and_hashed(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        base = root / "result.raw"
        with base.open("xb") as image:
            image.truncate(A.RESULT_SIZE)
        body = b'{"fixture_only":true}\n'
        leaf = root / "receipt"
        leaf.write_bytes(body)
        edits = root / "fixture.debugfs"
        edits.write_text(f"mkdir /evidence\nset_inode_field /evidence mode 040700\n"
                         f"write {leaf} /{A.RESULT_LEAF}\nset_inode_field /{A.RESULT_LEAF} mode 0100600\n")
        calls = (["mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-O", "^orphan_file", "-U",
                  A.uuid_for(NONCE, "OV583_RESULT"), str(base)], ["debugfs", "-w", "-f", str(edits), str(base)])
        for call in calls:
            subprocess.run(call, check=True, timeout=8, capture_output=True)
        expected = A.disk_pin(base)
        self.assertEqual(A.read_result(base, NONCE, expected), body)
        with self.assertRaises(ValueError):
            A.read_result(base, "0" * 32, expected)


if __name__ == "__main__":
    unittest.main()
