# SPDX-License-Identifier: MIT
"""Model the selected argv, R132 sysfs graph and chroot boundaries without devices."""

from contextlib import ExitStack
import os
from pathlib import Path
from runpy import run_path
import socket
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


H = SimpleNamespace(**run_path(str(Path(__file__).with_name("handoff.py"))))
C = H.CAPSULE
D = H.DEVICES
NONCE = "4" * 32
PLAN = "5" * 64
WORKER = "6" * 64


def legacy_argv():
    cmdline = ("root=PARTUUID=789abcde-01 rootfstype=ext4 rootflags=noload ro rootwait "
               f"console=ttyAMA0,115200n8 init=/overlay583-init cachy_overlay583_nonce={NONCE} "
               f"cachy_overlay583_plan={PLAN} cachy_overlay583_worker={WORKER}")
    base = [*C.BASE, "-kernel", "/owned/attempt/Image", "-append", cmdline, "-serial", "stdio",
            "-name", "overlay583-" + NONCE, "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
    for disk, mode in (("boot", "on"), ("inputs", "on"), ("scratch", "off"), ("result", "off")):
        base += ["-drive", f"if=none,id={disk},file=/owned/attempt/{disk}.raw,format=raw,readonly={mode}",
                 "-device", "virtio-blk-device,drive=" + disk]
    return base


def mmio(sysfs, slot, index, driver, device):
    transport = sysfs / "devices/platform" / (slot + ".virtio_mmio")
    child = transport / ("virtio" + str(index))
    child.mkdir(parents=True)
    for path, linked in (
        (transport / "driver", sysfs / "bus/platform/drivers/virtio-mmio"), (transport / "subsystem", sysfs / "bus/platform"),
        (child / "driver", sysfs / "bus/virtio/drivers" / driver), (child / "subsystem", sysfs / "bus/virtio"),
    ):
        linked.mkdir(parents=True, exist_ok=True)
        path.symlink_to(linked)
    (child / "device").write_text(device + "\n")
    (child / "features").write_text("0" * 32 + "1" + "0" * 31 + "\n")
    return transport, child


def graph(sysfs):
    class_drm = sysfs / "class/drm"
    class_drm.mkdir(parents=True)
    transport, gpu = mmio(sysfs, "a003a00", 4, "virtio_gpu", "0x0010")
    for name, number in (("card0", "226:0"), ("renderD128", "226:128")):
        path = transport / "drm" / name
        path.mkdir(parents=True)
        (path / "device").symlink_to(transport)
        (path / "dev").write_text(number + "\n")
        (class_drm / name).symlink_to(path)
    connector = transport / "drm/card0/card0-Virtual-1"
    connector.mkdir()
    (connector / "status").write_text("connected\n")
    (class_drm / connector.name).symlink_to(connector)

    class_input = sysfs / "class/input"
    class_input.mkdir()
    _, child = mmio(sysfs, "a003c00", 5, "virtio_input", "0x0012")
    parent = child / "input/input0"
    event = parent / "event0"
    event.mkdir(parents=True)
    (parent / "id").mkdir()
    (parent / "name").write_text("QEMU Virtio Keyboard\n")
    (parent / "phys").write_text("virtio5/input0\n")
    for attr, value in (("bustype", "0006"), ("vendor", "0627"), ("product", "0001"), ("version", "0001")):
        (parent / "id" / attr).write_text(value + "\n")
    (event / "device").symlink_to(parent)
    (event / "dev").write_text("13:64\n")
    (class_input / event.name).symlink_to(event)
    return transport, gpu, parent


def mountinfo():
    fixtures = [
        ("/", "ext4", "ro"), ("/dev", "devtmpfs", "rw"), ("/sys", "sysfs", "ro,nosuid,nodev,noexec"),
        ("/trial-scratch", "ext4", "rw,nosuid,nodev"), ("/trial-scratch/dev", "tmpfs", "rw,nosuid,noexec"),
        ("/trial-scratch/run", "tmpfs", "rw,nosuid,nodev,noexec"),
        ("/trial-scratch/proc", "proc", "ro,nosuid,nodev,noexec"), ("/trial-scratch/sys", "sysfs", "ro,nosuid,nodev,noexec"),
    ]
    return "".join(f"{i} 0 0:{i} / {point} {flags} - {kind} src {flags}\n"
                   for i, (point, kind, flags) in enumerate(fixtures, 1))


class HandoffTests(unittest.TestCase):
    def test_exact_arg_derivation_and_drift(self):
        base = legacy_argv()
        profile = dict(kind=C.KIND, nonce=NONCE, width=1280, height=800, actor_image=C.ACTOR_IMAGE,
                       base_sha256=C.argv_digest(base), pins=C.PINS.copy())
        argv = C.derive(base, **profile)
        self.assertEqual(argv[-6:], ["-global", "virtio-mmio.force-legacy=false",
                                     "-device", "virtio-gpu-device", "-device", "virtio-keyboard-device"])
        self.assertEqual(argv[25], base[25] + " " + " ".join((*C.MARKERS, C.mode_marker(1280, 800))))
        self.assertEqual(argv[:25] + argv[26:-6], base[:25] + base[26:])
        C.boot_binding(argv[25], NONCE, 1280, 800, selected=True)
        with self.assertRaisesRegex(ValueError, "screencast_mode"):
            C.boot_binding(argv[25].replace("1280x800", "1024x768"), NONCE, 1280, 800, selected=True)
        for drift in ({"kind": "weston"}, {"height": True}, {"actor_image": "unreviewed"}, {"base_sha256": PLAN}):
            with self.assertRaises(ValueError):
                C.derive(base, **(profile | drift))
        for index, item in ((19, "tap"), (25, base[25] + " " + C.MARKERS[1]), (39, "virtio-gpu-device")):
            drift = base.copy()
            drift[index] = item
            with self.assertRaises(ValueError):
                C.derive(drift, **(profile | {"base_sha256": C.argv_digest(drift)}))

    def test_full_request_boot_marker_is_separately_selected(self):
        base = legacy_argv()
        profile = dict(kind=C.KIND, nonce=NONCE, width=1280, height=800, actor_image=C.ACTOR_IMAGE,
                       base_sha256=C.argv_digest(base), pins=C.PINS)
        preflight = C.derive(base, **profile)
        full = C.derive(base, **profile, full_request=True)
        self.assertEqual(full[25], preflight[25] + " " + C.REQUEST)
        self.assertEqual(full[:25] + full[26:], preflight[:25] + preflight[26:])
        self.assertTrue(C.request_enabled(full[25]))
        self.assertFalse(C.request_enabled(preflight[25]))
        C.boot_binding(full[25], NONCE, 1280, 800, selected=True, full_request=True)
        for line, full_request in ((preflight[25], True), (full[25], False),
                                   (full[25] + " " + C.REQUEST, True),
                                   (full[25].replace(C.REQUEST, C.REQUEST[:-1] + "0"), True)):
            with self.assertRaisesRegex(ValueError, "request"):
                C.boot_binding(line, NONCE, 1280, 800, selected=True, full_request=full_request)
        foreign_base = base.copy()
        foreign_base[25] += " " + C.REQUEST
        with self.assertRaisesRegex(ValueError, "request"):
            C.derive(foreign_base, **(profile | {"base_sha256": C.argv_digest(foreign_base)}), full_request=True)

    def test_low_memory_changes_only_original_ram_and_scratch_options(self):
        base = legacy_argv()
        profile = dict(kind=C.KIND, nonce=NONCE, width=1280, height=800, actor_image=C.ACTOR_IMAGE,
                       base_sha256=C.argv_digest(base), pins=C.PINS)
        full = C.derive(base, **profile, full_request=True)
        selected = C.derive(base, **profile, full_request=True, low_memory=True)
        expected = full.copy()
        memory = expected.index("-m") + 1
        self.assertEqual(expected[memory:memory + 2], ["4096", "-nodefaults"])
        expected[memory] = "3072"
        expected[41] += ",cache=none"
        self.assertEqual(selected, expected)
        self.assertEqual(base, legacy_argv())
        for request, low_memory in ((False, True), (True, "3072")):
            with self.assertRaisesRegex(ValueError, "requires a full ScreenCast request"):
                C.derive(base, **profile, full_request=request, low_memory=low_memory)
        with self.assertRaisesRegex(ValueError, "Base QEMU disk operands differ"):
            changed = base.copy()
            changed[45] += ",cache=none"
            C.derive(changed, **(profile | {"base_sha256": C.argv_digest(changed)}),
                     full_request=True, low_memory=True)

    def test_full_request_shm_is_fresh_private_tmpfs_child_and_retires(self):
        with TemporaryDirectory() as temporary:
            target = Path(temporary)
            (target / "dev").mkdir()
            shm = target / "dev/shm"
            with patch.dict(H.add_shm.__globals__, {"TARGET": target}):
                with ExitStack() as stack:
                    H.add_shm(stack)
                    self.assertEqual(stat.S_IMODE(shm.stat().st_mode), 0o1777)
                    self.assertEqual(shm.stat().st_dev, (target / "dev").stat().st_dev)
                    self.assertEqual(list(shm.iterdir()), [])
                self.assertFalse(shm.exists())
                shm.symlink_to("foreign")
                with self.assertRaises(FileExistsError), ExitStack() as stack:
                    H.add_shm(stack)
                self.assertTrue(shm.is_symlink())

    def test_real_mmio_shape_and_no_legacy_or_physical_device_substitution(self):
        with TemporaryDirectory() as directory:
            sysfs = Path(directory)
            transport, gpu, parent = graph(sysfs)
            card, connector, render = D.gpu(sysfs)
            self.assertEqual((card.relative, card.major, card.minor, connector), ("dri/card0", 226, 0, "Virtual-1"))
            self.assertEqual(render[0].relative, "dri/renderD128")
            self.assertEqual(D.keyboard(sysfs).relative, "input/event0")
            (gpu / "features").write_text("0" * 64 + "\n")
            with self.assertRaisesRegex(ValueError, "modern virtio GPU"):
                D.gpu(sysfs)
            (parent / "name").write_text("Built-in Keyboard\n")
            with self.assertRaisesRegex(ValueError, "QEMU keyboard"):
                D.keyboard(sysfs)
            card_device = transport / "drm/card0/device"
            card_device.unlink()
            card_device.symlink_to(gpu)
            with self.assertRaisesRegex(ValueError, "MMIO transport parent"):
                D.gpu(sysfs)

    def test_mounts_require_private_api_and_deny_device_replacement(self):
        raw = mountinfo()
        H.check_mounts(raw)
        for altered in (
            raw.replace("/dev rw - devtmpfs", "/dev rw - tmpfs", 1),
            raw.replace("/trial-scratch/dev rw,nosuid,noexec", "/trial-scratch/dev rw,nosuid,nodev,noexec", 1),
            raw.replace("/trial-scratch/run rw,nosuid,nodev", "/trial-scratch/run rw,nosuid", 1),
            raw + "31 1 0:31 / /trial-scratch/dev/dri rw - tmpfs src rw\n",
        ):
            with self.assertRaises(ValueError):
                H.check_mounts(altered)

    def test_guard_refuses_before_discovering_or_materializing_devices(self):
        args = dict(kind=C.KIND, nonce=NONCE, width=1280, height=800, qt_version="6.12.0-3",
                    source="/tmp/qt629-screencast-" + NONCE, pins={}, preflight_only=True)
        with patch.object(C, "boot_binding", side_effect=ValueError("no boot marker")), \
                patch.object(D, "gpu") as gpu, patch.object(H.os, "mknod") as make:
            with self.assertRaisesRegex(ValueError, "no boot marker"):
                H.run(**args)
            gpu.assert_not_called()
            make.assert_not_called()

    def test_replacement_preserves_only_the_exact_existing_weston_runtime(self):
        with TemporaryDirectory() as temp:
            target = Path(temp)
            run = target / "run"
            run.mkdir()
            runtime = run / "qt629-wl"
            endpoint = runtime / "wayland-0"
            real_lstat = Path.lstat

            def owned_lstat(path):
                info = real_lstat(path)
                if path not in (runtime, endpoint):
                    return info
                fields = list(info)
                fields[4] = fields[5] = H.ATSPI.USER
                return os.stat_result(fields)

            with patch.dict(H.runtime_state.__globals__, {"TARGET": target}), patch.object(Path, "lstat", owned_lstat):
                self.assertEqual(H.runtime_state(None), ())
                runtime.mkdir(mode=0o700)
                with socket.socket(socket.AF_UNIX) as compositor:
                    compositor.bind(str(endpoint))
                    original = H.runtime_state(H.WESTON_SOCKET)
                    self.assertEqual(len(original), 2)
                    neighbor = run / "systemd"
                    neighbor.mkdir()
                    self.assertEqual(H.runtime_state(H.WESTON_SOCKET), original)
                    self.assertTrue(neighbor.is_dir())
                    with self.assertRaisesRegex(ValueError, "fresh"):
                        H.runtime_state(None)
                    stale = run / "seatd.sock"
                    with socket.socket(socket.AF_UNIX) as occupied:
                        occupied.bind(str(stale))
                        with self.assertRaisesRegex(ValueError, "unused private seatd socket"):
                            H.runtime_state(H.WESTON_SOCKET)
                        self.assertTrue(stale.is_socket())
                    stale.unlink()
                    stale.symlink_to("missing")
                    with self.assertRaisesRegex(ValueError, "unused private seatd socket"):
                        H.runtime_state(H.WESTON_SOCKET)
                    self.assertTrue(stale.is_symlink())
                    stale.unlink()
                    with self.assertRaisesRegex(ValueError, "selected existing Weston"):
                        H.runtime_state("/run/unselected/wayland-0")
                    endpoint.unlink()
                    endpoint.symlink_to("foreign")
                    with self.assertRaisesRegex(ValueError, "Selected Weston runtime or socket differs"):
                        H.runtime_state(H.WESTON_SOCKET)
                    endpoint.unlink()
                    with socket.socket(socket.AF_UNIX) as replacement:
                        replacement.bind(str(endpoint))
                        self.assertNotEqual(H.runtime_state(H.WESTON_SOCKET), original)

    def test_partial_node_handoff_removes_only_created_nodes(self):
        with TemporaryDirectory() as temporary:
            target = Path(temporary)
            (target / "dev").mkdir()
            (target / "dev/null").touch()
            nodes = (
                SimpleNamespace(relative="dri/card0", major=226, minor=0, verify=lambda root: root / "dri/card0"),
                SimpleNamespace(relative="input/event0", major=13, minor=64, verify=lambda root: root / "input/event0"),
            )

            def modeled_mknod(path, _mode, _dev):
                if path.name == "event0":
                    raise OSError("injected node refusal")
                path.touch()

            with patch.dict(H.add_nodes.__globals__, {"TARGET": target}), \
                    patch.object(H.os, "mknod", side_effect=modeled_mknod), patch.object(H.os, "chown"):
                with self.assertRaisesRegex(OSError, "injected"), ExitStack() as stack:
                    H.add_nodes(stack, nodes)
            self.assertEqual([path.name for path in (target / "dev").iterdir()], ["null"])

    def test_probe_argv_drops_root_and_binds_selected_seat(self):
        source = "/tmp/qt629-screencast-" + NONCE
        pins = {name: PLAN for name in ("gbm-probe", "picker-atspi", "screencast")}
        argv = H.probe_argv(["/usr/bin/chroot", "/trial-scratch"], source, NONCE, 1280, 800, "6.12.0-3", pins, 89, True)
        self.assertEqual(argv[2:10], ["/usr/bin/setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                                     "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all"])
        self.assertEqual(argv[argv.index("--seat-socket") + 1], "/run/seatd.sock")
        self.assertEqual(argv[argv.index("--seat-pid") + 1], "89")
        self.assertEqual(argv[-1], "--preflight-only")


if __name__ == "__main__":
    unittest.main()
