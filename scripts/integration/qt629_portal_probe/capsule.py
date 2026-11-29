# SPDX-License-Identifier: MIT
"""Derive, but never launch, the explicitly selected R132 ScreenCast QEMU argv."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat


KIND = "qt629-r132-mmio-screencast-v1"
MARKERS = ("cachy_asahi_virtual_proof=1", "cachy_asahi_qt629_screencast=1")
REQUEST = "cachy_asahi_qt629_screencast_request=1"
QEMU = "/usr/bin/qemu-system-aarch64"
ACTOR_IMAGE = "sha256:52958d534193d739aeb6d3c9239ed31b97f8fb357a618e14391293068b28cd2a"
PINS = {
    "kernel": (9019400, "36066ded2f5721fd9bb257cebb2e4cb32084f45c3717f4d7a45430fe3cdcc494"),
    "config": (71585, "b8bc8c636ae7e58e8e338e7dba87d84a390d0555fa7307fc76217e0d56553d7f"),
    "qemu": (34622584, "6f16cea44da813a65a1076886f63687350a0173e188873ba227dcc06f5c16b27"),
    "device_help": (19362, "859062181bcf46d8b1fa7682ef49bb8f63d7aa0fd57675962f71abef33bf6399"),
}
DEVICES = ("virtio-gpu-device", "virtio-keyboard-device")
MODE = (1280, 800)
LOW_MEMORY_MIB = "3072"
BASE = [QEMU, "-machine", "virt", "-accel", "tcg,thread=multi", "-rtc", "base=utc,clock=host",
        "-cpu", "max", "-smp", "4", "-m", "4096", "-nodefaults", "-no-user-config", "-display", "none",
        "-monitor", "none", "-nic", "none", "-no-reboot"]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def argv_digest(argv):
    return hashlib.sha256(json.dumps(argv, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def selected_mode(width, height):
    need(type(width) is int and type(height) is int and (width, height) == MODE,
         "Expected the selected 1280x800 ScreenCast mode")


def mode_marker(width, height):
    selected_mode(width, height)
    return f"cachy_asahi_qt629_screencast_mode={width}x{height}"


def request_enabled(cmdline):
    key = REQUEST.partition("=")[0]
    matches = [word for word in cmdline.split() if word.partition("=")[0] == key]
    need(matches in ([], [REQUEST]), "ScreenCast request boot marker differs")
    return bool(matches)


def boot_binding(cmdline, nonce, width, height, *, selected, full_request=False):
    tokens = cmdline.split()
    need(re.fullmatch("[0-9a-f]{32}", nonce) and
         [t for t in tokens if t == "cachy_overlay583_nonce" or t.startswith("cachy_overlay583_nonce=")] == ["cachy_overlay583_nonce=" + nonce],
         "ScreenCast boot nonce differs")
    for marker in (*MARKERS, mode_marker(width, height)):
        key = marker.split("=")[0]
        need([t for t in tokens if t == key or t.startswith(key + "=")] == ([marker] if selected else []),
             "ScreenCast boot marker differs: " + key)
    need(type(full_request) is bool and request_enabled(cmdline) is (selected and full_request),
         "ScreenCast request mode differs from the selected boot")


def derive(base, *, kind, nonce, width, height, base_sha256, actor_image, pins, full_request=False, low_memory=False):
    """Apply the same pure derivation in launch and stopped readback."""
    need(kind == KIND and actor_image == ACTOR_IMAGE and pins == PINS, "Exact R132 MMIO actor selection required")
    need(type(low_memory) is bool and (not low_memory or full_request is True),
         "The low-memory selection requires a full ScreenCast request")
    resolution = mode_marker(width, height)
    need(type(base) is list and len(base) == 48 and all(type(item) is str and item for item in base)
         and argv_digest(base) == base_sha256 and base[:len(BASE)] == BASE, "Sealed base QEMU argv differs")
    need(base[22:23] == ["-kernel"] and base[24:25] == ["-append"] and
         base[26:32] == ["-serial", "stdio", "-name", "overlay583-" + nonce, "-sandbox",
                         "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"],
         "Base QEMU boot and sandbox operands differ")
    kernel = re.fullmatch(r"(/[^,\s]+)/Image", base[23])
    need(kernel is not None, "Expected selected absolute kernel and disk paths")
    out = kernel[1]
    expected = []
    for disk, mode in (("boot", "on"), ("inputs", "on"), ("scratch", "off"), ("result", "off")):
        expected += ["-drive", f"if=none,id={disk},file={out}/{disk}.raw,format=raw,readonly={mode}",
                     "-device", f"virtio-blk-device,drive={disk}"]
    need(base[32:] == expected, "Base QEMU disk operands differ")
    boot_binding(base[25], nonce, width, height, selected=False, full_request=full_request)
    need(re.fullmatch(r"root=PARTUUID=[0-9a-f]{8}-01 rootfstype=ext4 rootflags=noload ro rootwait "
                      r"console=ttyAMA0,115200n8 init=/overlay583-init cachy_overlay583_nonce=[0-9a-f]{32} "
                      r"cachy_overlay583_plan=[0-9a-f]{64} cachy_overlay583_worker=[0-9a-f]{64}", base[25]),
         "Base QEMU kernel arguments differ")
    argv = base.copy()
    argv[25] += " " + " ".join((*MARKERS, resolution))
    if full_request:
        argv[25] += " " + REQUEST
    if low_memory:
        argv[BASE.index("-m") + 1] = LOW_MEMORY_MIB
        argv[41] += ",cache=none"
    return argv + ["-global", "virtio-mmio.force-legacy=false",
                   "-device", DEVICES[0], "-device", DEVICES[1]]


def verify_inputs(paths):
    """Read retained artifacts without starting the selected executable."""
    need(paths.keys() == PINS.keys(), "Exact R132 input roles required")
    for role, (size, digest) in PINS.items():
        path = Path(paths[role])
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            before = os.fstat(stream.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_size == size, "R132 input size or type differs: " + role)
            data = stream.read(size + 1)
            after = path.lstat()
            identity = lambda info: (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size)
            need(identity(before) == identity(after) == identity(os.fstat(stream.fileno()))
                 and len(data) == size and hashlib.sha256(data).hexdigest() == digest, "R132 input differs: " + role)
        if role == "config":
            values = {line for line in data.decode("ascii").splitlines() if line.startswith("CONFIG_")}
            needed = ("ARM64_16K_PAGES", "DEVTMPFS", "DRM", "DRM_VIRTIO_GPU", "DRM_VIRTIO_GPU_KMS",
                      "VIRTIO_MMIO", "VIRTIO_INPUT", "INPUT_EVDEV", "VT")
            need({f"CONFIG_{name}=y" for name in needed} <= values, "Required R132 devices are not built in")
        if role == "device_help":
            listed = set(re.findall(rb'^name "([^"]+)"', data, re.MULTILINE))
            need({name.encode() for name in DEVICES} <= listed, "Retained tool help omits an MMIO device")
    return PINS.copy()
