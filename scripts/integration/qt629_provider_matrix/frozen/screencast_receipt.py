# SPDX-License-Identifier: MIT
"""Validate the combined Documents and ScreenCast commissioning receipt."""

import json
import re


KIND = "qt629-r132-screencast-fuse-v1"
PHASE_KIND = "qt629-r132-screencast-fuse-qt-phase-v1"
STATUS = "PASS_SCREENCAST_FUSE_COMMISSIONING"
PROVIDERS = {
    ("qt6-base", "6.12.0-3"),
    ("cachy-asahi-qt612-gui-server-source-reference", "6.12.0-4"),
}
LEAF = "screencast-portal.json"
LIMIT = 16 << 10
MODE = (1280, 800)
PACKAGES = {
    "aquamarine": "0.15.1-1", "at-spi2-core": "2.62.1-1", "dbus": "1.16.2-1", "glib2": "2.88.3-1",
    "hyprland": "0.56.2-4", "hyprutils": "0.14.2-1", "libpipewire": "1:1.6.9-1", "mesa": "1:26.2.4-1",
    "pipewire": "1:1.6.9-1", "qt6-base": "6.12.0-3", "qt6-declarative": "6.12.0-1", "seatd": "0.9.3-1",
    "wireplumber": "0.5.18-1", "xdg-desktop-portal": "1.22.1-2", "xdg-desktop-portal-hyprland": "1.4.1-2",
}
SDK = {
    "gcc": "16.1.1+r12+g301eb08fa2c5-1", "pkgconf": "3.0.7-1", "libdrm": "2.4.134-1",
    "libglvnd": "1.7.0-3", "mesa": "1:26.2.4-1", "at-spi2-core": "2.62.1-1",
    "libpipewire": "1:1.6.9-1", "glib2": "2.88.3-1",
}
BINARIES = {"gbm-probe", "picker-atspi", "screencast"}
DEVICE_ROLES = (
    r"dri/card[0-9]+=226:(?:[0-9]|[1-5][0-9]|6[0-3])",
    r"dri/renderD[0-9]+=226:(?:12[89]|1[3-8][0-9]|19[01])",
    r"input/event[0-9]+=13:(?:6[4-9]|[78][0-9]|9[0-5])",
)
SERVICES = {"registry", "pipewire", "wireplumber", "compositor", "backend", "portal", "witness"}
OWNER = r":[0-9]{1,10}\.[0-9]{1,10}"
SHA256 = r"[0-9a-f]{64}"
REQUEST = "/org/freedesktop/portal/desktop/request/"


def need(ok, label):
    if not ok:
        raise ValueError("Unexpected ScreenCast receipt " + label)


def fields(value, names, label):
    need(type(value) is dict and value.keys() == set(names.split()), label + " fields")
    return value


def matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def pid(value):
    return type(value) is int and 2 <= value < (1 << 31)


def retired(row, role):
    fields(row, "pid exit group_absent_twice", role)
    need(pid(row["pid"]) and type(row["exit"]) is int and row["exit"] in (0, -15)
         and row["group_absent_twice"] is True, role + " retirement")
    return row["pid"]


def picker_pid(rows):
    need(type(rows) is list and len(rows) == 4 and all(type(row) is str for row in rows), "picker observations")
    first = re.fullmatch(r"QT629_PICKER ([1-9][0-9]{0,9}) frame push-button check-box unfocused inspect", rows[0])
    need(first and pid(int(first[1])), "picker identity")
    prefix = f"QT629_PICKER {first[1]} frame push-button check-box "
    need(rows == [prefix + action for action in ("unfocused inspect", "unfocused focus", "focused inspect",
                                                 "focused select")], "picker action order and focus")
    return int(first[1])


def frame_receipt(frame, transcript, nonce, portal_pid, documents_owner):
    fields(frame, "portal_pid portal_owner node width height sha256", "closed frame")
    width, height = MODE
    need(pid(frame["portal_pid"]) and frame["portal_pid"] == portal_pid and matches(frame["portal_owner"], OWNER)
         and frame["portal_owner"] != documents_owner and type(frame["node"]) is int and 0 < frame["node"] < (1 << 32)
         and type(frame["width"]) is type(frame["height"]) is int and (frame["width"], frame["height"]) == MODE
         and matches(frame["sha256"], SHA256), "closed frame and portal owner")
    need(type(transcript) is str and transcript.isascii() and 0 < len(transcript) <= 1024,
         "bounded ASCII witness transcript")
    lines = transcript.splitlines(keepends=True)
    need(len(lines) == 4, "witness transcript line count")
    first = re.fullmatch("QT629_PORTAL_REQUEST CreateSession " + REQUEST +
                         r"([0-9]{1,10}_[0-9]{1,10})/create_" + nonce + "\n", lines[0])
    need(first, "CreateSession witness")
    caller = first[1]
    need(caller not in {name[1:].replace(".", "_") for name in (frame["portal_owner"], documents_owner)},
         "witness caller identity")
    expected = [
        f"QT629_PORTAL_REQUEST SelectSources {REQUEST}{caller}/select_{nonce}\n",
        f"QT629_PORTAL_REQUEST Start {REQUEST}{caller}/start_{nonce}\n",
        f"QT629_PORTAL_FRAME_SESSION_CLOSED {nonce} {portal_pid} {frame['portal_owner']} "
        f"{frame['node']} {width}x{height} {frame['sha256']}\n",
    ]
    need(lines[1:] == expected, "ordered same-caller requests and closed frame transcript")


def validate(value, nonce, validate_documents, *, phase_provider=None, boot_nonce=None):
    kind, packages = KIND, PACKAGES
    if phase_provider is not None or boot_nonce is not None:
        need(phase_provider in PROVIDERS and matches(boot_nonce, r"[0-9a-f]{32}") and boot_nonce != nonce,
             "selected Qt phase and separate boot nonce")
        name, version = phase_provider
        kind = PHASE_KIND
        packages = {key: value for key, value in PACKAGES.items() if key != "qt6-base"} | {name: version}
    row = fields(value, "kind status nonce documents session private_seat screen_cast_staged_retired physical_m2 "
                 "binaries sdk devices", "commissioning")
    need(matches(nonce, r"[0-9a-f]{32}") and row["nonce"] == nonce and row["kind"] == kind and row["status"] == STATUS
         and row["screen_cast_staged_retired"] is True and row["physical_m2"] == "NOT RUN", "commissioning scope")
    need(row["sdk"] == SDK and type(row["binaries"]) is dict and row["binaries"].keys() == BINARIES,
         "witness SDK and binary roles")
    for name, binary in row["binaries"].items():
        fields(binary, "bytes sha256", name)
        need(type(binary["bytes"]) is int and 64 <= binary["bytes"] <= (2 << 20)
             and matches(binary["sha256"], SHA256), name + " binary pin")
    need(len({binary["sha256"] for binary in row["binaries"].values()}) == len(BINARIES),
         "distinct witness binary pins")
    devices = row["devices"]
    need(type(devices) is list and len(devices) == len(DEVICE_ROLES)
         and all(matches(value, pattern) for value, pattern in zip(devices, DEVICE_ROLES, strict=True)),
         "ordered synthetic DRM, render and keyboard devices")
    docs = validate_documents(row["documents"], boot_nonce or nonce)
    service = fields(row["session"], "status nonce packages connector monitor_label allocator picker frame retired "
                     "physical_m2 documents transcript", "session")
    width, height = MODE
    need(service["status"] == "PASS" and service["nonce"] == nonce and service["physical_m2"] == "NOT RUN"
         and service["packages"] == packages and service["connector"] == "Virtual-1"
         and service["monitor_label"] == f"Screen 0 at 0, 0 ({width}x{height}) (Virtual-1)",
         "selected inventory, synthetic monitor and completed session")
    gbm = fields(service["allocator"], "renderer prime_caps modifier verified_pixels", "allocator")
    need(type(gbm["renderer"]) is str and len(gbm["renderer"]) <= 256
         and gbm["renderer"].startswith(("llvmpipe", "softpipe")) and type(gbm["prime_caps"]) is int
         and gbm["prime_caps"] >= 0 and gbm["prime_caps"] & 3 == 3 and type(gbm["modifier"]) is int
         and gbm["modifier"] == 0 and type(gbm["verified_pixels"]) is int and gbm["verified_pixels"] == 4096,
         "software GBM allocation")
    ready = docs["retirement"]["readiness"]
    shared = fields(service["documents"], "before after bus_pid permission_store_pid", "shared Documents")
    encoded = json.dumps(ready, sort_keys=True, allow_nan=False)
    need(all(json.dumps(shared[phase], sort_keys=True, allow_nan=False) == encoded for phase in ("before", "after")),
         "Documents daemon, name owner and mount across session closure")
    process_rows = fields(service["retired"], " ".join(SERVICES), "session retirement")
    children = [retired(entry, role) for role, entry in process_rows.items()]
    owned = ready["documents"]
    children += [shared["bus_pid"], shared["permission_store_pid"], owned["pid"], owned["supervisor_pid"],
                 docs["retirement"]["helper"]["pid"], retired(row["private_seat"], "seatd"), picker_pid(service["picker"])]
    need(all(pid(child) for child in children) and len(set(children)) == len(children)
         and process_rows["witness"]["exit"] == 0, "distinct owned service, picker, seat and Documents identities")
    frame_receipt(service["frame"], service["transcript"], nonce, process_rows["portal"]["pid"], owned["owner"])
    return row
