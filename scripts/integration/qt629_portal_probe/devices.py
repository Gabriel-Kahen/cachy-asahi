# SPDX-License-Identifier: MIT
"""Identify the selected modern virtio-MMIO DRM and evdev char nodes."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat


@dataclass(frozen=True)
class Node:
    relative: str
    major: int
    minor: int

    def verify(self, root):
        path = root / self.relative
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISCHR(info.st_mode)
             and (os.major(info.st_rdev), os.minor(info.st_rdev)) == (self.major, self.minor),
             "Guest device node differs from selected sysfs device: " + self.relative)
        return path


def need(ok, message):
    if not ok:
        raise ValueError(message)


def attr(path, cap=256):
    with path.open("rb") as stream:
        data = stream.read(cap + 1)
    need(0 < len(data) <= cap, "Empty or unbounded sysfs attribute")
    return data.decode("ascii").strip()


def instances(path, pattern):
    found = sorted(p for p in path.iterdir() if re.fullmatch(pattern, p.name))
    need(len(found) <= 32, "Virtio device census exceeds its bound")
    return found


def linked(path, target):
    return path.resolve(strict=True) == target


def modern(sysfs, virtio, driver, device):
    transport = virtio.parent
    platform = sysfs / "bus/platform"
    bus = sysfs / "bus/virtio"
    return (virtio.is_relative_to(sysfs / "devices/platform") and re.fullmatch(r"virtio[0-9]+", virtio.name)
            and re.fullmatch(r"[0-9a-f]+\.virtio_mmio", transport.name)
            and linked(transport / "driver", platform / "drivers/virtio-mmio")
            and linked(transport / "subsystem", platform)
            and linked(virtio / "subsystem", bus) and linked(virtio / "driver", bus / "drivers" / driver)
            and attr(virtio / "device") == device
            and re.fullmatch(r"[01]{33,256}", features := attr(virtio / "features", 512)) and features[32] == "1")


def node(path, directory, major, minimum, maximum):
    match = re.fullmatch(fr"{major}:([0-9]{{1,3}})", attr(path / "dev"))
    need(match and minimum <= int(match[1]) <= maximum, "Unexpected sysfs device number")
    return Node(directory + "/" + path.name, major, int(match[1]))


def gpu(sysfs=Path("/sys")):
    drm = sysfs / "class/drm"
    cards = instances(drm, r"card[0-9]+")
    need(len(cards) == 1, "Expected one guest DRM card")
    card = cards[0].resolve(strict=True)
    transport = (cards[0] / "device").resolve(strict=True)
    need(card == transport / "drm" / cards[0].name and transport.is_relative_to(sysfs / "devices/platform"),
         "Expected the R132 DRM card on its MMIO transport parent")
    children = instances(transport, r"virtio[0-9]+")
    need(len(children) == 1 and children[0].resolve(strict=True) == children[0]
         and modern(sysfs, children[0], "virtio_gpu", "0x0010"),
         "Expected one modern virtio GPU child of the DRM MMIO parent")
    connectors = [p.resolve(strict=True) for p in instances(drm, card.name + r"-[A-Za-z0-9-]+")
                  if attr(p / "status") == "connected"]
    need(len(connectors) == 1 and connectors[0].parent == card
         and re.fullmatch(card.name + r"-Virtual-[1-9][0-9]*", connectors[0].name),
         "Expected one connected synthetic output on the selected DRM card")
    render = instances(drm, r"renderD[0-9]+")
    need(len(render) <= 1 and all(p.resolve(strict=True) == transport / "drm" / p.name
                                and linked(p / "device", transport) for p in render),
         "Guest render node does not belong to the selected DRM card")
    return (node(card, "dri", 226, 0, 63), connectors[0].name.removeprefix(card.name + "-"),
            tuple(node(p, "dri", 226, 128, 191) for p in render))


def keyboard(sysfs=Path("/sys")):
    events = instances(sysfs / "class/input", r"event[0-9]+")
    need(len(events) == 1, "Expected one guest keyboard event device")
    event = events[0].resolve(strict=True)
    parent = (events[0] / "device").resolve(strict=True)
    virtio = parent.parent.parent
    need(event == parent / events[0].name and parent.parent.name == "input"
         and re.fullmatch(r"input[0-9]+", parent.name) and modern(sysfs, virtio, "virtio_input", "0x0012")
         and attr(parent / "name") == "QEMU Virtio Keyboard" and attr(parent / "phys") == virtio.name + "/input0"
         and [attr(parent / "id" / role) for role in ("bustype", "vendor", "product", "version")]
         == ["0006", "0627", "0001", "0001"], "Expected the exact modern MMIO QEMU keyboard")
    return node(event, "input", 13, 64, 95)
