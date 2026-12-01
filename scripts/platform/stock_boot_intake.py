#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only correspondence for the exact Asahi ALARM Minimal ext4 boot inputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import zlib

from capture import MIB, bounded_command
from installed_payload_correspondence import Budget, hashed, identity, need, opened, read_reference
from installed_payload_image_reader import IMAGE_SHA, IMAGE_SIZE, listing

CAPTURE = dict(bytes=17_366, sha256="9bb0a65b3b818dab1f271c41328b9c6dd1ee7cf636534c8669cfd262be26361b")
PID1 = dict(bytes=3_843, sha256="5818efd2059285795cb7532177fd4ddf0d2509ee395f4dcbd92005d197e5f402")
SEED = dict(bytes=IMAGE_SIZE, sha256=IMAGE_SHA)
INSTALLER_SOURCE = "3cfef52bc372a7b84b59823027c75327e129d6ec"
DTB_DIR = "/usr/lib/modules/7.1.13-3-2-ARCH/dtbs"
MODELS = {"t8112-j413.dtb": "Mac14,2", "t8112-j415.dtb": "Mac14,15"}
KERNEL = "/boot/vmlinuz-linux-asahi"
INITRAMFS = "/boot/initramfs-linux-asahi.img"
ROOT_UUID = "725346d2-f127-47bc-b464-9dd46155e8d6"


def pin(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def pinned_bytes(path, ref, limit, budget):
    try:
        return read_reference(dict(path=str(path), size=ref["bytes"], sha256=ref["sha256"],
                                   identity=identity(path.lstat())), limit, budget)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path.name}: {exc}") from exc


def minimal_template(data, image_url):
    matches = [entry for entry in data["os_list"] if entry["name"] == "Asahi Alarm Minimal"]
    need(len(matches) == 1, "expected one ext4 Minimal installer entry")
    template = matches[0]
    need(template["package"] == image_url and template["boot_object"] == "m1n1.bin"
         and template["next_object"] == "m1n1/boot.bin", "unexpected installer boot handoff")
    esp, root = template["partitions"]
    need(esp["type"] == "EFI" and esp["format"] == "fat" and esp["source"] == "esp"
         and esp["copy_firmware"] is True and esp["copy_installer_data"] is True,
         "unexpected installer ESP layout")
    need(root["type"] == "Linux" and root["image"] == "root.img" and root["expand"] is True,
         "unexpected installer root layout")
    volume_id = esp["volume_id"]
    need(re.fullmatch(r"0x[0-9a-fA-F]{8}", volume_id), "unexpected FAT volume ID")
    need(re.fullmatch(r"[1-9][0-9]*B", root["size"]), "unexpected installer root minimum size")
    fat_uuid = f"{volume_id[2:6]}-{volume_id[6:]}".upper()
    return dict(fat_uuid=fat_uuid, root_template_minimum_bytes=int(root["size"][:-1]),
                root_payload_bytes=IMAGE_SIZE, esp_gpt_partuuid=None)


def compare_stage2(payload, m1n1, dtbs, uboot):
    need(payload.startswith(m1n1), "stage 2 m1n1 prefix differs from seed")
    offset = len(m1n1)
    dtb_start = offset
    models = {}
    for name, dtb in dtbs:
        need(dtb.startswith(b"\xd0\x0d\xfe\xed") and payload.startswith(dtb, offset),
             f"stage 2 DTB differs from seed: {name}")
        if name in MODELS:
            models[MODELS[name]] = dict(name=name, offset=offset, **pin(dtb))
        offset += len(dtb)
    need(set(models) == set(MODELS.values()), "stage 2 M2 Air DTB missing")
    # The retained build has one gzip member after the DTBs and no config tail.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    decoded = decoder.decompress(payload[offset:], len(uboot) + 1)
    need(decoder.eof and not decoder.unused_data and decoded == uboot,
         "stage 2 gzip U-Boot differs from seed or has trailing data")
    return dict(m1n1=pin(m1n1), kernel_dtbs=pin(payload[dtb_start:offset]), m2_air_dtbs=models,
                uboot=dict(offset=offset, **pin(uboot)))


def compare_boot_tree(read, stage2, efi, handoff, direct, readonly):
    def read_file(path, limit):
        return read(f"cat {path}", limit)

    fstab = read_file("/etc/fstab", MIB)
    need(pin(fstab) == direct["default_installed_efi"]["fstab"], "fstab differs from PID 1 evidence")
    mounts = {tuple(line.split()[:3]) for line in fstab.decode("ascii").splitlines()}
    need((f"UUID={ROOT_UUID}", "/", "ext4") in mounts
         and (f"UUID={handoff['fat_uuid']}", "/boot/efi", "vfat") in mounts,
         "fstab does not match the installer handoff")
    need(set(listing(read("ls -p /boot/efi", MIB))) == {".", ".."}, "seed ESP mountpoint is not empty")
    need(efi == read_file("/boot/grub/arm64-efi/core.efi", MIB), "ESP loader differs from seed GRUB core")
    grub = read_file("/boot/grub/grub.cfg", MIB)
    commands = [line.split() for line in grub.decode("ascii").splitlines()]
    need(["search", "--no-floppy", "--fs-uuid", "--set=root", ROOT_UUID] in commands
         and any(line[:3] == ["linux", KERNEL, f"root=UUID={ROOT_UUID}"] for line in commands)
         and ["initrd", INITRAMFS] in commands, "GRUB does not select the stock root and boot files")
    kernel = pin(read_file(KERNEL, 40 * MIB))
    initramfs = pin(read_file(INITRAMFS, 16 * MIB))
    need(kernel == direct["kernel_image"], "stock kernel differs from PID 1 evidence")
    need(initramfs == readonly["stock_initramfs"], "stock initramfs differs from read-only boot evidence")

    entries = listing(read(f"ls -p {DTB_DIR}", MIB))
    names = sorted(name for name in entries if name not in {".", ".."})
    need(len(names) == 110 and all(re.fullmatch(r"[a-z0-9-]+\.dtb", name)
                                   and entries[name]["type"] == "file" for name in names),
         "unexpected stock kernel DTB directory")
    chain = compare_stage2(stage2, read_file("/usr/lib/asahi-boot/m1n1.bin", 2 * MIB),
                           ((name, read_file(f"{DTB_DIR}/{name}", MIB)) for name in names),
                           read_file("/usr/lib/asahi-boot/u-boot-nodtb.bin", MIB))
    return dict(root_uuid=ROOT_UUID, fstab=pin(fstab), grub_config=pin(grub), kernel=kernel,
                stock_initramfs=initramfs, stage2=dict(dtb_count=len(names), **chain))


def inspect(seed, capture, previous):
    budget = Budget(time.monotonic() + 180)
    files = json.loads(pinned_bytes(capture / "capture.json", CAPTURE, MIB, budget))["files"]
    need({key: files["root.img"][key] for key in SEED} == SEED, "capture root differs from exact seed")
    data = pinned_bytes(capture / "installer_data.json", files["installer_data.json"], MIB, budget)
    archive = files["asahi-base.zip"]
    handoff = minimal_template(json.loads(data), archive["url"])
    stage2 = pinned_bytes(capture / "esp-boot.bin", files["esp-boot.bin"], 16 * MIB, budget)
    efi = pinned_bytes(capture / "esp-BOOTAA64.EFI", files["esp-BOOTAA64.EFI"], MIB, budget)
    direct = json.loads(pinned_bytes(previous / "installed-pid1-PASS.json", PID1, MIB, budget))
    readonly_pin = direct["prior_readonly_boot_receipt"]
    readonly = json.loads(pinned_bytes(previous / "readonly-PASS.json", readonly_pin, MIB, budget))
    need(direct["readonly_root_backing"] == readonly["root_image"] == SEED,
         "prior boot evidence root differs from exact seed")
    with opened(seed, budget) as (fd, info):
        need(info.st_size == IMAGE_SIZE and hashed(fd, IMAGE_SIZE, budget) == IMAGE_SHA,
             "seed does not match the retained Asahi Minimal ext4 image")
        held = f"/proc/{os.getpid()}/fd/{fd}"

        def read(command, limit):
            budget.check()
            stdout, stderr = bounded_command(["/usr/bin/debugfs", "-R", command, held], limit=limit)
            need(re.fullmatch(rb"debugfs [0-9][^\r\n]*\n", stderr), f"debugfs diagnostic: {command}")
            return stdout

        boot = compare_boot_tree(read, stage2, efi, handoff, direct, readonly)
    return dict(status="STOCK_BOOT_INPUT_CORRESPONDENCE_ONLY", schema_version=1,
                seed=SEED, capture_receipt=CAPTURE,
                installed_pid1_receipt=PID1, readonly_boot_receipt=readonly_pin, prior_pid1_status=direct["status"],
                installer=dict(reference_source_revision=INSTALLER_SOURCE, installer_data=pin(data), **handoff),
                historical_zip_pin={key: archive[key] for key in ("bytes", "sha256")},
                esp={files[name]["zip_member"]: pin(data) for name, data in
                     [("esp-boot.bin", stage2), ("esp-BOOTAA64.EFI", efi)]}, boot=boot)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", required=True, type=Path)
    parser.add_argument("--capture", required=True, type=Path)
    parser.add_argument("--direct-boot", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = inspect(args.seed.absolute(), args.capture.absolute(), args.direct_boot.absolute())
    except (OSError, ValueError, subprocess.TimeoutExpired, zlib.error) as exc:
        print(f"Stock boot intake refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
