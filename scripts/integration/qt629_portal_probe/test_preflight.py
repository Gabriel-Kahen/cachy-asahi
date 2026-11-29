# SPDX-License-Identifier: MIT
"""Source and receipt controls for the unissued ARM64 ScreenCast preflight."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from runpy import run_path
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


A = SimpleNamespace(**run_path(str(Path(__file__).with_name("prepare_checkpoint.py"))))
P = SimpleNamespace(**A.P)
S = SimpleNamespace(**run_path(str(Path(__file__).with_name("session.py"))))
M = SimpleNamespace(**run_path(str(Path(__file__).with_name("test_handoff.py"))))
NONCE = M.NONCE
SOURCE = {"bytes": 7123, "sha256": M.PLAN}


def outcome(*, full_request=False):
    row = {"kind": P.PROFILE, "nonce": NONCE, "checkpoint": P.CHECKPOINT, "source": SOURCE,
            "binaries": dict.fromkeys(P.WITNESSES, {"bytes": 1024, "sha256": M.WORKER}), "sdk": P.SDK,
            "proof": {"kind": "qt629-r132-mmio-screencast-v1", "connector": "Virtual-1",
                      "devices": ["dri/card0=226:0", "dri/renderD128=226:128", "input/event0=13:64"],
                      "private_seat": {"pid": 123, "exit": 0, "group_absent_twice": True},
                      "session": {"status": "PASS_DRM_GBM_PREFLIGHT", "nonce": NONCE, "connector": "Virtual-1",
                                  "packages": {P.PROVIDER: P.QT}, "screencast": "NOT RUN", "physical_m2": "NOT RUN",
                                  "allocator": {"renderer": "llvmpipe", "prime_caps": 3,
                                                "modifier": 0, "verified_pixels": 4096}}}}
    if full_request:
        row["kind"] = P.FULL_PROFILE
        session = row["proof"]["session"]
        session.pop("screencast")
        session.update(status="PASS", monitor_label="Screen 0 at 0, 0 (1280x800) (Virtual-1)",
                       packages=S.PACKAGES | {P.PROVIDER: P.QT})
        session["picker"] = [
            "QT629_PICKER 111 frame push-button check-box " + item
            for item in ("unfocused inspect", "unfocused focus", "focused inspect", "focused select")
        ]
        session["retired"] = {name: {"pid": pid, "exit": 0, "group_absent_twice": True}
                              for pid, name in enumerate(sorted(P.SESSION_ROLES), 200)}
        session["frame"] = {"portal_pid": session["retired"]["portal"]["pid"], "portal_owner": ":1.9",
                            "node": 42, "width": 1280, "height": 800, "sha256": M.WORKER}
    return row


class PreflightTests(unittest.TestCase):
    def test_render_keeps_shared_helper_separate_from_optional_desktop_selection(self):
        retained = """SOURCES = frozenset({
})
DESKTOP_SOURCES = frozenset({
    'scripts/integration/qt629_atspi_probe/run.py', 'optional-one', 'optional-two',
})
def diagnostic_scope(pins):
    selected = DESKTOP_SOURCES & pins.keys()
    if selected and selected != DESKTOP_SOURCES:
        raise ValueError("Incomplete Qt desktop diagnostic source selection")
    return bool(selected)

def run():
    def desktop(phase):
        return None
"""
        rendered = A.guest("\n" + retained)
        self.assertIn("    'scripts/integration/qt629_portal_probe/preflight.py',", rendered)
        self.assertEqual(rendered.count("portal.guest(T, G, selected, CODE, nonce, phase)"), 1)
        namespace = {}
        exec(compile(rendered, "guest_entry.py", "exec"), namespace)
        scope = namespace["diagnostic_scope"]
        self.assertFalse(scope(dict.fromkeys(P.SOURCES)))
        self.assertTrue(scope(dict.fromkeys(P.SOURCES | {"optional-one", "optional-two"})))
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            scope(dict.fromkeys(P.SOURCES | {"optional-one"}))
        with self.assertRaises(ValueError):
            A.guest("\n" + retained.replace("    def desktop(phase):", "    def changed(phase):"))

    def test_qt_replacement_is_checked_by_its_real_package_name(self):
        for version, provider in (("6.12.0-3", "qt6-base"), (P.QT, P.PROVIDER)):
            expected = S.PACKAGES | {provider: version}

            def command(step, argv, _env):
                if argv[1] == "-Qoq":
                    self.assertEqual(step, "Picker package ownership")
                    return b"xdg-desktop-portal-hyprland\n"
                self.assertEqual(step, "Package inventory")
                self.assertEqual(argv[:3], ["/usr/bin/pacman", "-Q", "--"])
                self.assertEqual(set(argv[3:]), expected.keys())
                return "".join(f"{name} {pin}\n" for name, pin in expected.items()).encode()

            with patch.dict(S.installed.__globals__, {"checked_command": command}), \
                    patch.object(S.ATSPI, "executable", return_value=S.PICKER_ARCHIVE_MEMBER):
                self.assertEqual(S.installed(version, {}), expected)

    def test_replacement_selects_the_boot_profile_and_plan_weston_socket(self):
        for full_request in (False, True):
            with self.subTest(full_request=full_request), TemporaryDirectory() as temporary:
                target = Path(temporary)
                (target / "tmp").mkdir()
                calls = []
                mode = (1280, 800)
                socket = M.H.WESTON_SOCKET
                row = outcome(full_request=full_request)

                def verify(nonce, width, height, *, weston_socket, full_request):
                    calls.append(("guest", nonce, (width, height), weston_socket, full_request))

                def handoff(**kwargs):
                    calls.append(("run", kwargs["nonce"], (kwargs["width"], kwargs["height"]),
                                  kwargs["weston_socket"], not kwargs["preflight_only"]))
                    return row["proof"]

                capsule = SimpleNamespace(KIND="qt629-r132-mmio-screencast-v1", MODE=mode,
                                          request_enabled=lambda _cmdline: full_request)
                module = SimpleNamespace(CAPSULE=capsule, WESTON_SOCKET=socket, guest=verify, run=handoff)
                selected = {"nonce": NONCE, "code": dict.fromkeys(P.SOURCES, SOURCE),
                            "qt_replacement": {"wayland_socket": socket}}
                source = SimpleNamespace(read=lambda *args, **options: b"selected source")
                guest = SimpleNamespace(pinned_module=lambda *args: module)
                uart = StringIO()
                with (patch.dict(P.guest.__globals__, {"TARGET": target, "build": lambda *_: row["binaries"]}),
                      patch.object(Path, "read_text", return_value="modeled guest cmdline"), redirect_stdout(uart)):
                    P.guest(source, guest, selected, Path("/trial-code"), NONCE, P.CHECKPOINT)
                    with self.assertRaisesRegex(ValueError, "fixture socket"):
                        P.guest(source, guest, selected | {"qt_replacement": {"wayland_socket": None}},
                                Path("/trial-code"), NONCE, P.CHECKPOINT)
                self.assertEqual(calls, [("guest", NONCE, mode, socket, full_request),
                                         ("run", NONCE, mode, socket, full_request)])
                self.assertEqual(P.from_uart(uart.getvalue().encode(), NONCE, SOURCE, kind=row["kind"]), row)
                self.assertFalse(list((target / "tmp").iterdir()))

    def test_three_witnesses_build_as_ordinary_user_and_seal_aarch64(self):
        with TemporaryDirectory() as temporary:
            target = Path(temporary)
            root = target / "fixture"
            root.mkdir()
            commands = []
            valid_elf = bytearray(64)
            valid_elf[:7] = b"\x7fELF\x02\x01\x01"
            valid_elf[18:20] = b"\xb7\x00"

            def command(argv, _env, *, seconds):
                self.assertEqual(argv[:2], ["/usr/bin/chroot", str(target)])
                self.assertIn("--bounding-set=-all", argv)
                binary, *options = argv[10:]
                commands.append((binary, options, seconds))
                stdout = b""
                if binary == "/usr/bin/pacman":
                    stdout = "".join(f"{name} {version}\n" for name, version in P.SDK.items()).encode()
                elif binary == "/usr/bin/pkg-config":
                    stdout = b"-I/usr/include/fixture -lfixture\n"
                else:
                    self.assertEqual(binary, "/usr/bin/cc")
                    output = options[options.index("-o") + 1].lstrip("/")
                    (target / output).write_bytes(valid_elf)
                return subprocess.CompletedProcess(argv, 0, stdout, b"")

            a = SimpleNamespace(ENV={}, USER=65534, command=command, executable=lambda path: P.pin(path.read_bytes()))
            h = SimpleNamespace(ATSPI=a)
            with patch.dict(P.build.__globals__, {"TARGET": target}), patch.object(P.os, "chown"):
                self.assertEqual(P.build(h, root), dict.fromkeys(P.WITNESSES, P.pin(valid_elf)))
                valid_elf[18] = 62
                refused = target / "refused"
                refused.mkdir()
                with self.assertRaisesRegex(ValueError, "AArch64 ELF"):
                    P.build(h, refused)
            libraries = [row[1][2:] for row in commands if row[0] == "/usr/bin/pkg-config"][:3]
            self.assertEqual(libraries, [list(entry[1]) for entry in P.WITNESSES.values()])

    def test_receipt_requires_selected_source_and_disallows_portal_claims(self):
        row = outcome()
        frame = P.PREFIX + P.wire(row) + b"\r\n"
        self.assertEqual(P.from_uart(frame, NONCE, SOURCE), row)
        for invalid in (frame + frame, frame.replace(b"llvmpipe", b"hardware"), frame.replace(b"NOT RUN", b"PASS"),
                        frame.replace(b"226:128", b"226:120"), frame.replace(b"4096", b"0")):
            with self.assertRaises(ValueError):
                P.from_uart(invalid, NONCE, SOURCE)
        with self.assertRaises(ValueError):
            P.from_uart(frame, NONCE, SOURCE | {"sha256": M.WORKER})

    def test_full_receipt_requires_ordered_picker_frame_and_retirement(self):
        row = outcome(full_request=True)
        full = P.FULL_PREFIX + P.wire(row) + b"\n"
        preflight = P.PREFIX + P.wire(outcome()) + b"\n"
        self.assertEqual(P.from_uart(full, NONCE, SOURCE, kind=P.FULL_PROFILE), row)
        with self.assertRaises(ValueError):
            P.from_uart(full, NONCE, SOURCE)
        without_render = outcome(full_request=True)
        without_render["proof"]["devices"].pop(1)
        for invalid in (preflight, full + preflight, P.FULL_PREFIX + P.wire(without_render),
                        full.replace(b'"width":1280', b'"width":1024'),
                        full.replace(b'"portal_pid":', b'"foreign_pid":'),
                        full.replace(b'focused select', b'unfocused select'),
                        full.replace(b'"group_absent_twice":true', b'"group_absent_twice":false')):
            with self.assertRaises(ValueError):
                P.from_uart(invalid, NONCE, SOURCE, kind=P.FULL_PROFILE)

    def test_seal_checks_exact_original_argv_and_remains_unissued(self):
        packet = {"kind": "QT629_CONTROLLER_PREPARATION_UNISSUED_V1", "authority": None,
                  "preparation": "GUEST_FRAGMENT_STAGED", "pending": [], "execution": "NOT RUN",
                  "nonce": NONCE, "parity_profile": {"project_version": P.QT},
                  "retained": {"actor_image": A.C["ACTOR_IMAGE"]}, "qt_source": dict.fromkeys(P.SOURCES, SOURCE),
                  "staged": {"plan": {"sha256": M.PLAN}, "worker": {"sha256": M.WORKER}}}
        base = M.legacy_argv()
        sealed = A.sealed_packet(packet, lambda *_args: base, Path("/out/qt629"))
        self.assertIsNone(sealed["authority"])
        self.assertEqual(sealed["execution"], "NOT RUN")
        self.assertNotIn("screencast", packet)
        choice = P.profile(sealed, A.C)
        self.assertEqual(P.argv(base, choice, A.C)[-1], "virtio-keyboard-device")
        full = A.sealed_packet(packet, lambda *_args: base, Path("/out/qt629"), full_request=True)
        full_choice = P.profile(full, A.C)
        self.assertEqual(full_choice["kind"], P.FULL_PROFILE)
        self.assertIsNone(full["authority"])
        self.assertEqual(full["execution"], "NOT RUN")
        self.assertEqual(P.argv(base, full_choice, A.C)[25], P.argv(base, choice, A.C)[25] + " " + A.C["REQUEST"])
        self.assertNotIn("resource_profile", full_choice)
        low = A.sealed_packet(packet, lambda *_args: base, Path("/out/qt629"), full_request=True, low_memory=True)
        self.assertEqual(low, full | {"screencast": full_choice | {"resource_profile": "3072-mib-scratch-cache-none"}})
        low_choice = P.profile(low, A.C)
        low_argv = P.argv(base, low_choice, A.C)
        memory = low_argv.index("-m") + 1
        self.assertEqual(low_argv[memory:memory + 2], ["3072", "-nodefaults"])
        self.assertEqual(low_argv[41], base[41] + ",cache=none")
        for bad in (choice | {"resource_profile": P.LOW_MEMORY_PROFILE}, full_choice | {"resource_profile": None},
                    full_choice | {"resource_profile": "4096-mib-scratch-cache-none"}):
            with self.assertRaisesRegex(ValueError, "resource profile"):
                P.profile(full | {"screencast": bad}, A.C)
        with self.assertRaisesRegex(ValueError, "requires a full ScreenCast request"):
            A.sealed_packet(packet, lambda *_args: base, Path("/out/qt629"), low_memory=True)
        with self.assertRaises(ValueError):
            A.sealed_packet(packet | {"authority": "issued"}, lambda *_args: base, Path("/out/qt629"))
        with self.assertRaises(ValueError):
            P.argv(base, choice | {"base_argv_sha256": M.WORKER}, A.C)

    def test_stopped_receipt_joins_uart_to_pinned_retired_qemu(self):
        argv = ["modeled QEMU command"]
        qemu = P.wire({"argv": argv, "exit": 0, "output_complete": True, "reaped": True})
        uart = P.PREFIX + P.wire(outcome()) + f"\r\nOVERLAY583 {NONCE} PASS 16384\r\n".encode()
        artifacts = {"qemu.json": qemu, "qemu.stdout": uart}

        def read(path, cap, expected):
            body = artifacts[path.name]
            if len(body) > cap or P.pin(body) != expected:
                raise ValueError("stopped bytes differ")
            return body, P.pin(body)

        codec = SimpleNamespace(read=read, json_body=lambda body, **_unused: json.loads(body))
        packet = {"qt_source": {P.LANE + "preflight.py": SOURCE}, "staged": {"plan": SOURCE},
                  "screencast": {"kind": P.PROFILE}}
        exported = {"nonce": NONCE, "result_disk": SOURCE, "receipt": SOURCE, "stopped_observation": SOURCE}
        inner = {"qemu": P.pin(qemu), "serial": P.pin(uart), "result_disk": SOURCE}
        result = P.stopped(codec, Path("/modeled"), NONCE, packet, inner, argv, exported)
        self.assertEqual(result["status"], "PASS_DRM_GBM_PREFLIGHT")
        self.assertEqual(result["receipt"], outcome())
        full = packet | {"screencast": {"kind": P.FULL_PROFILE}}
        with self.assertRaises(ValueError):
            P.stopped(codec, Path("/modeled"), NONCE, full, inner, argv, exported)
        full_uart = P.FULL_PREFIX + P.wire(outcome(full_request=True)) + uart[uart.index(b"\r\n"):]
        artifacts["qemu.stdout"] = full_uart
        full_result = P.stopped(codec, Path("/modeled"), NONCE, full,
                                inner | {"serial": P.pin(full_uart)}, argv, exported)
        self.assertEqual(full_result["status"], "PASS_SCREENCAST_FRAME_SESSION_CLOSED")
        base = M.legacy_argv()
        full_choice = {"kind": P.FULL_PROFILE, "nonce": NONCE, "base_argv_sha256": A.C["argv_digest"](base)}
        low_choice = full_choice | {"resource_profile": P.LOW_MEMORY_PROFILE}
        low_argv = P.argv(base, low_choice, A.C)
        low_qemu = P.wire(json.loads(qemu) | {"argv": low_argv})
        artifacts["qemu.json"] = low_qemu
        low_inner = inner | {"serial": P.pin(full_uart), "qemu": P.pin(low_qemu)}
        low = full | {"screencast": low_choice}
        self.assertEqual(P.stopped(codec, Path("/modeled"), NONCE, low, low_inner, low_argv, exported)["receipt"],
                         full_result["receipt"])
        with self.assertRaisesRegex(ValueError, "argv"):
            P.stopped(codec, Path("/modeled"), NONCE, low, low_inner, P.argv(base, full_choice, A.C), exported)
        artifacts["qemu.json"] = qemu
        artifacts["qemu.stdout"] = uart
        with self.assertRaises(ValueError):
            P.stopped(codec, Path("/modeled"), NONCE, packet, inner, ["other command"], exported)
        artifacts["qemu.stdout"] = uart.replace(b"PASS 16384", b"HOLD lifecycle")
        with self.assertRaisesRegex(ValueError, "stopped bytes differ"):
            P.stopped(codec, Path("/modeled"), NONCE, packet, inner, argv, exported)
        with self.assertRaisesRegex(ValueError, "guest terminal"):
            P.stopped(codec, Path("/modeled"), NONCE, packet,
                      inner | {"serial": P.pin(artifacts["qemu.stdout"])}, argv, exported)


if __name__ == "__main__":
    unittest.main()
