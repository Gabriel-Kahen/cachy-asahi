#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Assemble a disposable stock Asahi EFI filesystem from retained boot objects."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from capture import MIB
from installed_payload_correspondence import Budget, hashed, need, opened
from stock_boot_intake import inspect, pin, pinned_bytes

MEMBERS = {
    "/EFI/BOOT/BOOTAA64.EFI": "esp-BOOTAA64.EFI",
    "/m1n1/boot.bin": "esp-boot.bin",
}
DIRECTORIES = ("/EFI", "/m1n1", "/EFI/BOOT")
TOOL_PATH = "/usr/bin:/usr/sbin:/bin:/sbin"
TOOLS = ("mkfs.fat", "fsck.fat", "blkid", "mmd", "mcopy", "mdir")
EPOCH = "946684800"


def fat_tools():
    tools = {name: shutil.which(name, path=TOOL_PATH) for name in TOOLS}
    need(all(tools.values()), "Required FAT tools are mkfs.fat, fsck.fat, blkid and mtools")
    return tools


def load_inputs(seed, capture, direct):
    receipt = inspect(seed, capture, direct)
    budget = Budget(time.monotonic() + 20)
    data = pinned_bytes(capture / "installer_data.json", receipt["installer"]["installer_data"], MIB, budget)
    template = next(row for row in json.loads(data)["os_list"] if row["name"] == "Asahi Alarm Minimal")
    esp = template["partitions"][0]
    need(esp["name"] == "EFI" and re.fullmatch(r"[1-9][0-9]*B", esp["size"]), "Unexpected stock EFI template")
    members = {name: pinned_bytes(capture / leaf, receipt["esp"]["esp" + name], 16 * MIB, budget)
               for name, leaf in MEMBERS.items()}
    return int(esp["size"][:-1]), receipt["installer"]["fat_uuid"], members, receipt


def assemble(output, size, uuid, members):
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
         and not os.path.lexists(output), "Expected a fresh output file in an ordinary directory")
    need(set(members) == set(MEMBERS) and all(0 < len(value) <= 16 * MIB for value in members.values())
         and 64 * MIB <= size <= 1024 * MIB and size % 512 == 0
         and re.fullmatch(r"[A-F0-9]{4}-[A-F0-9]{4}", uuid), "Unexpected FAT fixture inputs")
    tools = fat_tools()
    env = {"PATH": TOOL_PATH, "LC_ALL": "C", "TZ": "UTC", "MTOOLSRC": "/dev/null", "SOURCE_DATE_EPOCH": EPOCH}
    with tempfile.TemporaryDirectory(prefix=".asahi-stock-esp-", dir=output.parent) as temporary:
        work = Path(temporary)
        image = work / "esp.raw"

        def call(name, *args):
            result = subprocess.run([tools[name], *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=30, check=True)
            return result.stdout

        with image.open("xb") as disk:
            disk.truncate(size)
        call("mkfs.fat", "--invariant", "-F", "32", "-i", uuid.replace("-", ""), "-n", "EFI", image.name)
        for directory in DIRECTORIES:
            call("mmd", "-i", image.name, "::" + directory)
        for name, leaf in MEMBERS.items():
            (work / leaf).write_bytes(members[name])
            call("mcopy", "-i", image.name, leaf, "::" + name)

        call("fsck.fat", "-n", image.name)
        fields = dict(line.split("=", 1) for line in call("blkid", "-p", "-o", "export", image.name).decode().splitlines())
        need(all(fields.get(key) == value for key, value in
                 {"TYPE": "vfat", "VERSION": "FAT32", "LABEL": "EFI", "UUID": uuid}.items()), "FAT identity differs")
        rows = call("mdir", "-i", image.name, "-b", "-s", "::/").decode("ascii").splitlines()
        expected = {"::" + path + "/" for path in DIRECTORIES} | {"::" + path for path in MEMBERS}
        need(len(rows) == len(expected) and set(rows) == expected, "FAT file census differs")
        for name, leaf in MEMBERS.items():
            restored = leaf + ".readback"
            call("mcopy", "-i", image.name, "::" + name, restored)
            need((work / restored).read_bytes() == members[name], f"FAT member differs: {name}")
        image.chmod(0o400)
        budget = Budget(time.monotonic() + 30)
        with opened(image, budget) as (fd, info):
            need(info.st_size == size, "Unexpected FAT fixture size")
            result = {"bytes": size, "sha256": hashed(fd, size, budget)}
        os.link(image, output, follow_symlinks=False)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("seed", "capture", "direct-boot", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        size, uuid, members, basis = load_inputs(args.seed.absolute(), args.capture.absolute(), args.direct_boot.absolute())
        image = assemble(args.output.absolute(), size, uuid, members)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Stock ESP fixture refused: {error}\n")
    receipt = {"status": "PASS_OFFLINE_STOCK_ESP_FIXTURE", "image": image, "fat_uuid": uuid,
               "members": {name: pin(body) for name, body in members.items()}, "seed": basis["seed"],
               "installer": basis["installer"], "source_date_epoch": int(EPOCH),
               "firmware_boot": "NOT RUN", "physical_m2": "NOT RUN"}
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
