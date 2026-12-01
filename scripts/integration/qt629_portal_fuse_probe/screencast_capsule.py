# SPDX-License-Identifier: MIT
"""Seal the FUSE successor and the existing full virtio ScreenCast profile."""

import hashlib
import os
from pathlib import Path
import re
from runpy import run_path
import stat
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
DOC = SimpleNamespace(**run_path(str(HERE / "capsule.py")))
SC = SimpleNamespace(**run_path(str(HERE.parent / "qt629_portal_probe/capsule.py")))
KIND = "qt629-r132-screencast-fuse-v1"
ACTOR, BASE, RELEASE = DOC.ACTOR, DOC.BASE, DOC.RELEASE
MODE = SC.MODE
INTEGRATED = "cachy_asahi_qt629_screencast_documents=1"
MARKERS = (*SC.MARKERS, SC.mode_marker(*MODE), SC.REQUEST, DOC.MARKERS[0], INTEGRATED)
PINS = DOC.PINS | {"device_help": SC.PINS["device_help"]}
DEVICE_ARGS = ["-global", "virtio-mmio.force-legacy=false",
               "-device", SC.DEVICES[0], "-device", SC.DEVICES[1]]
DOCUMENTS_STOPPED = {"bytes": 3058, "sha256": "0d2063fec4d9c8a3632d4cd956ef2b3a076e9dcbd894b1ad2bb67d9d44cc55f5"}
argv_digest = DOC.argv_digest
need = DOC.need


def boot_binding(cmdline, nonce):
    SC.boot_binding(cmdline, nonce, *MODE, selected=True, full_request=True)
    tokens = cmdline.split()
    for marker in (DOC.MARKERS[0], INTEGRATED):
        key = marker.partition("=")[0]
        need([token for token in tokens if token.partition("=")[0] == key] == [marker],
             "Expected exact ScreenCast Documents boot markers")
    need(not any(token.partition("=")[0] == DOC.MARKERS[1].partition("=")[0] for token in tokens),
         "Documents-only boot selection cannot run ScreenCast")


def derive(base, *, kind, nonce, base_sha256, actor, pins):
    need(kind == KIND and actor == ACTOR and pins == PINS, "Exact ScreenCast successor selection required")
    # Reuse the commissioned argv's stricter base, nonce, disk and sandbox validation.
    stock_documents = DOC.derive(base, kind=DOC.KIND, nonce=nonce, base_sha256=base_sha256,
                                 actor=actor, pins=DOC.PINS)
    selected = SC.derive(base, kind=SC.KIND, nonce=nonce, width=MODE[0], height=MODE[1], base_sha256=base_sha256,
                         actor_image=actor, pins=SC.PINS, full_request=True, low_memory=True)
    need(selected[12] == stock_documents[12] == "3072" and selected[41] == stock_documents[41]
         and selected[48:] == DEVICE_ARGS, "ScreenCast memory, cache or synthetic device selection differs")
    selected[23] = str(Path(stock_documents[23]).with_name("ScreenCast-Image"))
    selected[25] += f" {DOC.MARKERS[0]} {INTEGRATED}"
    boot_binding(selected[25], nonce)
    return selected


def verify_inputs(paths):
    need(paths.keys() == PINS.keys(), "Expected the selected FUSE, tool and device-help roles")
    DOC.verify_inputs({name: paths[name] for name in DOC.PINS})
    config = Path(paths["config"]).read_bytes()
    needed = ("DRM", "DRM_VIRTIO_GPU", "DRM_VIRTIO_GPU_KMS", "VIRTIO_MMIO", "VIRTIO_INPUT", "INPUT_EVDEV", "VT")
    need(hashlib.sha256(config).hexdigest() == PINS["config"][1]
         and {f"CONFIG_{name}=y".encode() for name in needed} <= set(config.splitlines()),
         "FUSE successor lacks the selected synthetic graphics or seat devices")
    path = Path(paths["device_help"])
    size, digest = PINS["device_help"]
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        info = os.fstat(handle.fileno())
        data = handle.read(size + 1)
        last = os.fstat(handle.fileno())
    need(stat.S_ISREG(info.st_mode) and info.st_size == last.st_size == size and len(data) == size
         and os.path.samestat(info, path.lstat()) and info.st_ctime_ns == last.st_ctime_ns
         and hashlib.sha256(data).hexdigest() == digest
         and {name.encode() for name in SC.DEVICES} <= set(re.findall(rb'^name "([^"]+)"', data, re.M)),
         "Retained actor device help differs")
    return PINS.copy()
