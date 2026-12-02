# SPDX-License-Identifier: MIT
"""Verify Documents commissioning artifacts and derive argv without launching."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat

KIND = "qt629-r132-documents-v1"
RELEASE = "7.1.13-generic16k-managed-gui-rtc-uiseat-fuse1"
MARKERS = ("cachy_asahi_qt629_fuse_probe=1", "cachy_asahi_qt629_documents=1")
ACTOR = "sha256:52958d534193d739aeb6d3c9239ed31b97f8fb357a618e14391293068b28cd2a"
QEMU = "/usr/bin/qemu-system-aarch64"
PINS = {
    "kernel": (9086984, "66593be99f44e4059ab15d776703d20cce2ba56714bc07cb35724f85e3a6a63f"),
    "config": (71671, "b992c3c0162c48ddc3c0a3decc39118c1ec682e7b058070743b6eec6ee4a2e71"),
    "qemu": (34622584, "6f16cea44da813a65a1076886f63687350a0173e188873ba227dcc06f5c16b27"),
}
BASE = [QEMU, "-machine", "virt", "-accel", "tcg,thread=multi", "-rtc", "base=utc,clock=host",
        "-cpu", "max", "-smp", "4", "-m", "4096", "-nodefaults", "-no-user-config",
        "-display", "none", "-monitor", "none", "-nic", "none", "-no-reboot"]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def argv_digest(argv):
    return hashlib.sha256(json.dumps(argv, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def boot_markers(tokens, *, selected):
    keys = {marker.partition("=")[0] for marker in MARKERS}
    found = [token for token in tokens if token.partition("=")[0] in keys]
    need(sorted(found) == (sorted(MARKERS) if selected else []) and not any(
        token.startswith(("cachy_asahi_qt629_screencast", "cachy_asahi_virtual_proof")) for token in tokens),
        "Expected the Documents-only boot selection")


def derive(base, *, kind, nonce, base_sha256, actor, pins):
    need(kind == KIND and actor == ACTOR and pins == PINS, "Exact Documents commissioning artifact selection required")
    need(type(base) is list and len(base) == 48 and all(type(item) is str and item for item in base)
         and argv_digest(base) == base_sha256 and base[:len(BASE)] == BASE, "Sealed base QEMU argv differs")
    need(re.fullmatch(r"[0-9a-f]{32}", nonce) and base[22] == "-kernel" and base[24] == "-append"
         and base[26:32] == ["-serial", "stdio", "-name", "overlay583-" + nonce, "-sandbox",
                             "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"],
         "Base QEMU boot and sandbox operands differ")
    kernel = re.fullmatch(r"(/[^,\s]+)/Image", base[23])
    need(kernel is not None, "Expected selected absolute kernel and disk paths")
    disks = []
    for disk, readonly in (("boot", "on"), ("inputs", "on"), ("scratch", "off"), ("result", "off")):
        disks += ["-drive", f"if=none,id={disk},file={kernel[1]}/{disk}.raw,format=raw,readonly={readonly}",
                  "-device", f"virtio-blk-device,drive={disk}"]
    need(base[32:] == disks, "Base QEMU disk operands differ")
    boot_markers(base[25].split(), selected=False)
    partition = f"{int(nonce[:8], 16) or 1:08x}-01"
    need(re.fullmatch(r"root=PARTUUID=" + partition + r" rootfstype=ext4 rootflags=noload ro rootwait "
                      r"console=ttyAMA0,115200n8 init=/overlay583-init cachy_overlay583_nonce=" + nonce +
                      r" cachy_overlay583_plan=[0-9a-f]{64} cachy_overlay583_worker=[0-9a-f]{64}", base[25]),
         "Base QEMU kernel arguments differ")
    argv = base.copy()
    argv[base.index("-m") + 1] = "3072"
    argv[23] = kernel[1] + "/Documents-Image"
    argv[25] += " " + " ".join(MARKERS)
    argv[41] += ",cache=none"
    return argv


def verify_inputs(paths):
    need(paths.keys() == PINS.keys(), "Expected all three Documents commissioning input roles")
    for role, (size, digest) in PINS.items():
        path = Path(paths[role])
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            before = os.fstat(stream.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_size == size, "Artifact size or type differs: " + role)
            raw = stream.read(size + 1)
            after = path.lstat()
            end = os.fstat(stream.fileno())
            need(os.path.samestat(before, after) and
                 (before.st_mtime_ns, before.st_ctime_ns) == (end.st_mtime_ns, end.st_ctime_ns)
                 and len(raw) == size and hashlib.sha256(raw).hexdigest() == digest, "Artifact differs: " + role)
        if role == "kernel":
            flags = int.from_bytes(raw[24:32], "little")
            need(raw[56:60] == b"ARM\x64" and (flags >> 1) & 3 == 2, "Expected an ARM64 16 KiB Image header")
        if role == "config":
            lines = set(raw.decode("ascii").splitlines())
            need({"CONFIG_ARM64_16K_PAGES=y", "CONFIG_FUSE_FS=y", "CONFIG_DEVTMPFS=y",
                  "# CONFIG_CUSE is not set", "# CONFIG_VIRTIO_FS is not set", "# CONFIG_FUSE_PASSTHROUGH is not set",
                  'CONFIG_LOCALVERSION="-generic16k-managed-gui-rtc-uiseat-fuse1"'} <= lines,
                 "Expected the selected FUSE-enabled 16 KiB kernel config")
    return PINS.copy()
