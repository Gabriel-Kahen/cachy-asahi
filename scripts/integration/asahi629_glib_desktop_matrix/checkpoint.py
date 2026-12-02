#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify exported Asahi629 GLib desktop evidence offline or emit its viewer fixture."""

import argparse
import hashlib
import json
from pathlib import Path
import re
from runpy import run_path
import stat
import struct

HERE = Path(__file__).resolve().parent
CANDIDATE = {"bytes": 12346, "sha256": "3aeb313b24962fc55b50864f0e5409e8264d5cd30e708cbfa17859128da4fad7"}
ORIGINAL = {"bytes": 12346, "sha256": "f335e8430a1d6f8463e95e16524cf78fc224c24fb31cf8717723370490bae9fa"}
PLATFORM = {"bytes": 88933, "sha256": "b4d84a4eacba5e57264bdaca91b68034e87cbd4d997975c55e1f2da3688218a7"}
DEC01 = {"sha256": "70adde5ade56d7161c32a18127dcfd85008f11c87c2073332b9d2063148b26c9"}
TIFFGT = {"bytes": 67800, "sha256": "c5b6f82a163bd3d2cd107f976ee278c37d9b880100a97117ccd38cd113b4bf91"}
NM_HELPERS = {"/usr/bin/dbus-daemon", "/usr/bin/pacman"}
NM_PACKAGES = ("dbus", "glib2", "libnm", "networkmanager")
NM_BINARIES = {
    "/usr/bin/NetworkManager": {
        "bytes": 4530248, "sha256": "f8a246ea31d02ee1849983085ecef2bbf1ee9b80445a86e1595d13ac8c64eab8",
    },
    "/usr/bin/nmcli": {
        "bytes": 1168824, "sha256": "6883aec96ca1d6d1f0ee8dca1a98d2a198ad21f3ee1cb70bfdd8924b7d62bbef",
    },
    "/usr/bin/busctl": {
        "bytes": 136240, "sha256": "0c3ce7d688778cfe5923e793841223beff964f0392254074d8866ec6925bb0d7",
    },
    "/usr/bin/mount": {
        "bytes": 133336, "sha256": "341d84e5f5a117475a2ff02acd24c968d40037460d5c01ab00f2a960dff1ed46",
    },
}
PW_PACKAGES = ("dbus", "glib2", "libpipewire", "pipewire", "pipewire-audio", "wireplumber")
PW_BINARIES = {
    "/usr/bin/pipewire": {"bytes": 67800, "sha256": "9a44ff2fd3fadb30e94596a5b2a7e2fd44df42d1395f05503a0c834f32b19538"},
    "/usr/bin/pw-cat": {"bytes": 198872, "sha256": "7c0b9916d5d7651b36c7264dbd1a25e28db48f349c9bb76813739ed49f50df98"},
    "/usr/bin/pw-dump": {"bytes": 133408, "sha256": "f65404c417822b9d908ed6a6b304bb7607583fdb18e123dd2c75f4e576a7eb72"},
    "/usr/bin/pw-link": {"bytes": 67888, "sha256": "752e1c38fcf64b42c3465a638c61a406a1309487792f0353b76e020f1829b237"},
    "/usr/bin/wireplumber": {"bytes": 68048, "sha256": "90b35144ce8ffc8550dfa4d4b4b1fb3c332bb8654ae5bd30be1343ec659f7a0b"},
}
PW_FORMAT = {"encoding": "S16LE", "channels": 1, "rate": 48000}
PW_CAPS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
PW_CAPTURE_MAX = 16 << 10
PW_INTERFACE = "PipeWire:Interface:"
PW_PCM_FORMAT = {"mediaType": "audio", "mediaSubtype": "raw", "format": "S16LE", "rate": 48000,
              "channels": 1, "position": ["MONO"]}
PW_DSP_FORMAT = {"mediaType": "audio", "mediaSubtype": "dsp", "format": "F32P"}
VENDOR_QT = "6.12.0-3"
PROJECT_QT = "6.12.0-4"
PROJECT_QT_NAME = "cachy-asahi-qt612-gui-server-source-reference"
WIDTH, HEIGHT = 128, 96
COLOR_BANDS = ((224, 0, 0), (0, 224, 0), (0, 0, 224), (224, 224, 0))
SDK = "at-spi2-core gcc glib2 libdrm libglvnd libpipewire mesa pkgconf".split()
SESSION = ("aquamarine at-spi2-core dbus glib2 hyprland hyprutils libpipewire mesa pipewire "
           "qt6-base qt6-declarative seatd wireplumber xdg-desktop-portal xdg-desktop-portal-hyprland").split()
CHECKS = ("networkmanager", "pipewire", "tiffgt", "portal")
LOCKS = ("before.lock", "after.lock", "stopped.lock")
PLATFORMS = ("before-platform.json", "stopped-platform.json")
FILES = (*LOCKS, *PLATFORMS, *(name + ".json" for name in CHECKS))


def need(condition, message):
    if not condition:
        raise ValueError(message)


def pin(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def read(path, limit):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, f"Unusable evidence file: {path.name}")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    need(len(data) == info.st_size, f"Evidence size changed: {path.name}")
    return data


def unique(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), "Duplicate JSON key")
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=unique)


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def positive(value):
    return type(value) is int and value > 0


def executable_pin(ref):
    return (type(ref) is dict and set(ref) == {"bytes", "sha256"} and positive(ref["bytes"])
            and ref["bytes"] <= 8 << 20 and matches(ref["sha256"], r"[0-9a-f]{64}"))


def candidate(data):
    need(pin(data) == CANDIDATE, "Expected the exact 629-row GLib 2.90.1-1 candidate lock")
    rows = data.decode("ascii").splitlines()
    packages = dict(row.split(" ") for row in rows)
    need(len(rows) == len(packages) == 629 and rows == sorted(rows)
         and packages.get("glib2") == "2.90.1-1" and packages.get("qt6-base") == VENDOR_QT
         and PROJECT_QT_NAME not in packages, "Candidate inventory or vendor Qt scope differs")
    return packages


def sdk_and_session(guest, packages):
    sdk = {name: packages[name] for name in SDK}
    session = {name: packages[name] for name in SESSION}
    need(guest["sdk"] == sdk and guest["session"]["packages"] == session,
         "ScreenCast SDK or runtime packages differ from the selected inventory")
    return sdk | session


def historical(data, packages):
    need(pin(data)["sha256"] == DEC01["sha256"], "December 1 stopped receipt differs")
    row = decode(data)
    need(row["status"] == "PASS_INDEPENDENT_STOPPED_SCREENCAST_COMMISSIONING"
         and row["restored_inventory"] == ORIGINAL and row["protected_platform"] == PLATFORM
         and row["restored_packages"] == 629 and row["protected_entries"] == 362
         and row["scope_container_qemu_absent_twice"] is True, "December 1 stopped readback differs")
    guest = row["guest_screencast"]
    observed = sdk_and_session(guest, packages | {"glib2": "2.88.3-1"})
    return {"status": "PASS_REFERENCE_LINEAGE_ONLY", "reference_nonce": row["nonce"], "rows": len(observed),
            "screen_cast_frame": guest["session"]["frame"], "original_glib": observed["glib2"],
            "candidate_delta": {"glib2": [observed["glib2"], packages["glib2"]]},
            "vendor_qt": observed["qt6-base"], "candidate_desktop_matrix": "NOT RUN",
            "project_qt_screencast": "NOT RUN"}


def tiff_samples(nonce):
    need(matches(nonce, r"[0-9a-f]{32}"), "Expected a 32-hex run nonce")
    shifts = hashlib.sha256(bytes.fromhex(nonce)).digest()
    colors = [[band + (shift & 31) for band, shift in zip(base, shifts[3 * i:3 * i + 3])]
              for i, base in enumerate(COLOR_BANDS)]
    return [[WIDTH * (1 + 2 * (i % 2)) // 4, HEIGHT * (1 + 2 * (i // 2)) // 4, *color]
            for i, color in enumerate(colors)]


def tiff(nonce):
    colors = [bytes(sample[2:]) for sample in tiff_samples(nonce)]
    description = ("Asahi629 viewer " + nonce).encode("ascii") + b"\0"
    # Classic little-endian TIFF with one chunky RGB strip and top-left origin.
    extra = 8 + 2 + 13 * 12 + 4
    pixels = b"".join(colors[2 * (y >= HEIGHT // 2) + (x >= WIDTH // 2)]
                      for y in range(HEIGHT) for x in range(WIDTH))
    entries = (
        (256, 4, 1, WIDTH), (257, 4, 1, HEIGHT), (258, 3, 3, extra), (259, 3, 1, 1),
        (262, 3, 1, 2), (270, 2, len(description), extra + 6), (273, 4, 1, extra + 6 + len(description)),
        (274, 3, 1, 1), (277, 3, 1, 3), (278, 4, 1, HEIGHT), (279, 4, 1, len(pixels)),
        (284, 3, 1, 1), (339, 3, 1, 1),
    )
    return (b"II" + struct.pack("<HIH", 42, 8, len(entries))
            + b"".join(struct.pack("<HHII", *entry) for entry in entries)
            + struct.pack("<I3H", 0, 8, 8, 8) + description + pixels)


def pcm(nonce):
    need(matches(nonce, r"[0-9a-f]{32}"), "Expected a 32-hex run nonce")
    return hashlib.shake_256(b"Asahi629 PipeWire S16LE mono\0" + bytes.fromhex(nonce)).digest(512)


def retired(groups, roles):
    need(set(groups) == set(roles), "Process retirement roles differ")
    pids = []
    for role in roles:
        row = groups[role]
        need(positive(row["pid"]) and row["group_absent_twice"] is True
             and type(row["exit"]) is int and row["exit"] in roles[role], f"{role} retirement differs")
        pids.append(row["pid"])
    need(len(set(pids)) == len(pids), "Retirement PID reused across roles")


def ordinary(row):
    need(type(row["uid"]) is int and row["uid"] == 65534 and type(row["gid"]) is int and row["gid"] == 65534,
         "Expected an ordinary UID/GID 65534 client")


def networkmanager(row, _run, packages):
    need(row["packages"] == {name: packages[name] for name in NM_PACKAGES},
         "NetworkManager package checkpoint differs")
    tools = row["executables"]
    need(set(tools) == NM_HELPERS | NM_BINARIES.keys()
         and all(tools[path] == expected for path, expected in NM_BINARIES.items())
         and all(executable_pin(tools[path]) for path in NM_HELPERS),
         "NetworkManager or helper executable selection differs")
    need(row["before"] == row["after"] == CANDIDATE, "NetworkManager surrounding package inventories differ")
    groups = row["retired"]
    retired(groups, {"dbus": (0,), "daemon": (0,)})
    bus, daemon = groups["dbus"]["pid"], groups["daemon"]["pid"]
    owner = row["owner_before"]
    need(row["bus_peer_pid"] == bus and owner == row["owner_after"] and owner["pid"] == daemon
         and matches(owner["unique_name"], r":[0-9]+\.[0-9]+"), "NetworkManager private bus or service owner differs")
    devices = row["dbus_devices"]
    need(len(devices) == 1
         and all(matches(path, r"/org/freedesktop/NetworkManager/Devices/[1-9][0-9]*") and name == "lo"
                 for path, name in devices.items()), "NetworkManager GetDevices or Interface result differs")
    need(row["daemon_version"] == "1.58.1" and row["nmcli_version"] == "nmcli tool, version " + packages["networkmanager"]
         and row["nmcli_running"] == "running" and row["nmcli_devices"] == ["lo:loopback"]
         and row["nmcli_active_devices"] in ([], ["lo"])
         and row["kernel_interfaces"] == ["lo"] and row["dbus_socket_removed"] is True,
         "NetworkManager offline daemon query or private-bus cleanup differs")


def pw_graph(rows):
    need(type(rows) is list and 0 < len(rows) <= 256, "Invalid PipeWire graph size")
    indexed = {row["id"]: row for row in rows}
    need(len(indexed) == len(rows) and all(type(key) is int and key >= 0 for key in indexed),
           "Duplicate or invalid PipeWire graph objects")
    need(indexed[0]["type"] == PW_INTERFACE + "Core" and indexed[0]["info"]["version"] == "1.6.9"
           and all(row["type"] != PW_INTERFACE + "Device" for row in rows),
           "Unexpected PipeWire core version or hardware device in private graph")
    return indexed


def pw_objects(indexed, kind):
    return [row for row in indexed.values() if row["type"] == PW_INTERFACE + kind]


def pw_properties(obj):
    return obj.get("info", {}).get("props", {})


def pw_client(obj, pid, uid, gid, binary):
    if obj.get("type") != PW_INTERFACE + "Client":
        return False
    prop = pw_properties(obj)
    return (prop.get("pipewire.sec.pid") == pid and prop.get("pipewire.sec.uid") == uid
            and prop.get("pipewire.sec.gid") == gid and prop.get("pipewire.sec.socket") == "pipewire-0"
            and prop.get("application.process.binary") == binary)


def pw_endpoint(indexed, nonce, role, pid, uid, gid):
    name = f"asahi629-{role}-{nonce}"
    nodes = [node for node in pw_objects(indexed, "Node") if pw_properties(node).get("node.name") == name]
    if not nodes:
        return None
    need(len(nodes) == 1, "Duplicate PipeWire " + role)
    node = nodes[0]
    direction, alias = ("out", "output_MONO") if role == "source" else ("in", "input_MONO")
    need(pw_client(indexed.get(pw_properties(node).get("client.id"), {}), pid, uid, gid, "pw-cat"),
           "PipeWire " + role + " is owned by another client")
    ports = [port for port in pw_objects(indexed, "Port") if pw_properties(port).get("node.id") == node["id"]
             and pw_properties(port).get("port.direction") == direction]
    if not ports:
        return None
    need(len(ports) == 1 and pw_properties(ports[0]).get("port.name") == alias
           and pw_properties(ports[0]).get("audio.channel") == "MONO", "Unexpected mono " + role + " port")
    return {"id": node["id"], "pid": pid, "name": name, "port": ports[0]["id"]}


def pw_active(indexed, source, sink):
    links = pw_objects(indexed, "Link")
    if not links:
        return None
    need(len(links) == 1, "Unexpected additional PipeWire link")
    link = links[0]
    info = link["info"]
    need((info["output-node-id"], info["output-port-id"], info["input-node-id"], info["input-port-id"])
           == (source["id"], source["port"], sink["id"], sink["port"]), "PipeWire link has unexpected endpoints")
    need(info["error"] is None, "PipeWire link reported an error")
    if info["state"] != "active":
        return None
    negotiated = [indexed[role["id"]]["info"]["params"]["Format"] for role in (source, sink)]
    if [] in negotiated:
        return None
    need(negotiated == [[PW_PCM_FORMAT], [PW_PCM_FORMAT]] and info["format"] == PW_DSP_FORMAT,
           "Unexpected PipeWire pw_endpoint or DSP link format")
    return {"id": link["id"], "source": source["id"], "sink": sink["id"], "state": "active"}


def pcm_offset(capture, payload):
    need(len(capture) <= PW_CAPTURE_MAX and len(capture) % 2 == 0, "PipeWire capture exceeds the PCM envelope")
    offset = capture.find(payload)
    if offset < 0:
        return None
    need(offset % 2 == 0 and not any(capture[:offset]) and not any(capture[offset + len(payload):]),
         "PipeWire capture has misaligned or unexpected samples")
    return offset


def pipewire(row, run, packages):
    ordinary(row)
    credentials = row["credentials"]
    capabilities = credentials["capabilities"]
    need(credentials["groups"] == [] and credentials["no_new_privs"] is True
         and set(capabilities) == set(PW_CAPS) and all(type(value) is int and value == 0 for value in capabilities.values()),
         "PipeWire ordinary-user authority differs")
    need(row["packages"] == {name: packages[name] for name in PW_PACKAGES}
         and row["before"] == row["after"] == CANDIDATE, "PipeWire package checkpoint differs")
    tools = row["executables"]
    need(set(tools) == NM_HELPERS | PW_BINARIES.keys()
         and all(tools[path] == expected for path, expected in PW_BINARIES.items())
         and all(executable_pin(tools[path]) for path in NM_HELPERS), "PipeWire or helper executable selection differs")
    groups = row["retired"]
    retired(groups, {"dbus": (0,), "daemon": (0,), "policy": (0,), "source": (0, 1), "sink": (1,)})
    need(all(group.get("term_requested") is True for group in groups.values()),
         "Missing deliberate, non-forced PipeWire role retirement")
    need(row["core_version"] == "1.6.9" and row["socket_peer_pid"] == groups["daemon"]["pid"]
         and row["bus_peer_pid"] == groups["dbus"]["pid"] and row["socket_removed"] is True
         and row["bus_socket_removed"] is True and row["graph_retired"] is True,
         "PipeWire core identity or socket/graph cleanup differs")
    source, sink, link = (row[role] for role in ("source", "sink", "link"))
    need(all(positive(item["id"]) for item in (source, sink, link))
         and len({item["id"] for item in (source, sink, link)}) == 3
         and source["name"] == "asahi629-source-" + run["nonce"] and sink["name"] == "asahi629-sink-" + run["nonce"]
         and source["pid"] == groups["source"]["pid"] and sink["pid"] == groups["sink"]["pid"]
         and link["source"] == source["id"] and link["sink"] == sink["id"] and link["state"] == "active"
         and row["format"] == PW_FORMAT, "PipeWire active graph or negotiated stream format differs")
    snapshot = pw_graph(row["graph"])
    need(pw_endpoint(snapshot, run["nonce"], "source", source["pid"], row["uid"], row["gid"]) == source
         and pw_endpoint(snapshot, run["nonce"], "sink", sink["pid"], row["uid"], row["gid"]) == sink
         and pw_active(snapshot, source, sink) == link
         and any(pw_client(obj, groups["policy"]["pid"], row["uid"], row["gid"], "wireplumber")
                 for obj in pw_objects(snapshot, "Client")), "Raw PipeWire graph does not reproduce the active PCM link")
    payload = pcm(run["nonce"])
    evidence = row["capture_hex"]
    need(matches(evidence, rf"[0-9a-f]{{1,{2 * PW_CAPTURE_MAX}}}") and len(evidence) % 2 == 0,
         "Invalid PipeWire raw capture")
    offset = pcm_offset(bytes.fromhex(evidence), payload)
    need(offset is not None and type(row["capture_offset"]) is int and row["capture_offset"] == offset
         and row["sent_hex"] == row["received_hex"] == payload.hex(), "PipeWire graph payload differs")


def tiffgt(row, run, packages):
    ordinary(row)
    need(row["packages"] == {name: packages[name] for name in ("glib2", "libtiff", "xorg-xwayland")}
         and row["owner"] == "libtiff" and row["executable"] == TIFFGT
         and type(row["loader_exit"]) is int and row["loader_exit"] == 0,
         "Installed vendor tiffgt identity or loader differs")
    groups = row["retired"]
    retired(groups, {"viewer": (0,), "xwayland": (0, -15)})
    nonce = run["nonce"]
    window = row["window"]
    need(row["fixture_name"] == f"asahi629-{nonce}.tiff" and row["fixture"] == pin(tiff(nonce))
         and row["display_peer_pid"] == groups["xwayland"]["pid"] and row["display_is_private"] is True
         and positive(window["xid"]) and window["pid"] == groups["viewer"]["pid"] and window["viewable"] is True
         and window["samples"] == tiff_samples(nonce) and row["display_socket_removed"] is True,
         "Vendor TIFF viewer window, fixture pixels or private-display cleanup differs")


def portal(row, run, packages):
    ordinary(row)
    guest = row["guest"]
    sdk_and_session(guest, packages)
    nonce = run["nonce"]
    session = guest["session"]
    docs = guest["documents"]
    retirement = docs["retirement"]
    before = session["documents"]["before"]
    need(guest["status"] == "PASS_SCREENCAST_FUSE_COMMISSIONING" and session["status"] == "PASS"
         and docs["status"] == "PASS_DOCUMENTS_FUSE_COMMISSIONING"
         and guest["nonce"] == session["nonce"] == docs["nonce"] == before["nonce"] == nonce
         and before == session["documents"]["after"] == retirement["readiness"]
         and before["mount"]["filesystem"] == "fuse.portal" and positive(before["mount"]["id"])
         and matches(before["documents"]["owner"], r":[0-9]+\.[0-9]+")
         and all(positive(before["documents"][key]) for key in ("pid", "start_ticks", "mount_namespace"))
         and retirement["documents_exit"] == 0 and retirement["helper"]["adopted"] is True
         and retirement["helper"]["exit"] == 0 and retirement["mount_absent_twice"] is True
         and docs["staging_retired"] is True and guest["screen_cast_staged_retired"] is True,
         "ScreenCast could not be joined to the same retired live Documents mount")
    groups = session["retired"]
    retired(groups, {"backend": (0, -15), "compositor": (0,), "pipewire": (0,), "portal": (0, -15),
                     "registry": (0, -15), "wireplumber": (0,), "witness": (0,)})
    retired({"seatd": guest["private_seat"]}, {"seatd": (0,)})
    connector = session["connector"]
    need(matches(connector, r"Virtual-[1-9][0-9]*") and session["monitor_label"] ==
         f"Screen 0 at 0, 0 (1280x800) ({connector})", "Expected the selected 1280×800 Hyprland output")
    surface = row["wayland_surface"]
    need(surface["app_id"] == "asahi629-" + nonce and surface["compositor_pid"] == groups["compositor"]["pid"]
         and positive(surface["client_pid"]) and positive(surface["frame_callbacks"])
         and surface["group_absent_twice"] is True, "Ordinary-user Wayland surface or frame evidence differs")
    picker = session["picker"]
    first = re.fullmatch(r"QT629_PICKER ([1-9][0-9]*) frame push-button check-box unfocused inspect", picker[0])
    need(first and picker == [f"QT629_PICKER {first[1]} frame push-button check-box {action}" for action in
                             ("unfocused inspect", "unfocused focus", "focused inspect", "focused select")],
         "ScreenCast picker focus/selection sequence differs")
    frame = run_path(str(HERE.parent / "qt629_portal_probe/session.py"))["frame"]
    need(frame(session["transcript"].encode("ascii"), nonce, groups["portal"]["pid"], 1280, 800) == session["frame"],
         "ScreenCast frame differs from the nonce-bound closed-session transcript")


def verify(bundle, manifest_sha, lock):
    packages = candidate(lock)
    raw = read(bundle / "matrix.json", 16 << 10)
    need(pin(raw)["sha256"] == manifest_sha, "Independent stopped manifest digest differs")
    manifest = decode(raw)
    run = manifest["run"]
    need(manifest["kind"] == "ASAHI629_GLIB_DESKTOP_STOPPED_V1"
         and manifest["natural_exit"] is True and manifest["scope_container_qemu_absent_twice"] is True
         and manifest["protected_entries"] == 362
         and run["machine"] == "aarch64" and run["page_size"] == 16384
         and matches(run["nonce"], r"[0-9a-f]{32}")
         and matches(run["boot_id"], r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
         and matches(run["source_revision"], r"[0-9a-f]{40}")
         and matches(run["sealed_root_sha256"], r"[0-9a-f]{64}"),
         "Missing stopped AArch64/16 KiB run, protected scope or launch binding")
    need(set(manifest["files"]) == set(FILES), "Incomplete or unexpected stopped matrix artifacts")
    data = {}
    for name in FILES:
        data[name] = read(bundle / name, 128 << 10)
        need(pin(data[name]) == manifest["files"][name], f"Evidence digest differs: {name}")
    for name in LOCKS:
        need(data[name] == lock, f"Candidate package inventory differs: {name}")
    for name in PLATFORMS:
        need(pin(data[name]) == PLATFORM, f"Protected platform differs: {name}")
    for check in (networkmanager, pipewire, tiffgt, portal):
        name = check.__name__
        row = decode(data[name + ".json"])
        need(row["run"] == run and row["lock"] == CANDIDATE and row["status"] == "PASS",
             f"{name} does not bind a completed checkpoint to this boot and candidate")
        check(row, run, packages)
    return {"status": "PASS_STOPPED_DESKTOP_EVIDENCE_JOIN", "run": run, "checks": dict.fromkeys(CHECKS, "PASS"),
            "manifest_sha256": manifest_sha, "lock": CANDIDATE, "vendor_qt": VENDOR_QT,
            "project_qt": PROJECT_QT, "project_qt_screencast": "NOT RUN", "physical_m2": "NOT RUN",
            "composition_approval": "UNAPPROVED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-lock", type=Path, required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    ref = modes.add_parser("reference", help="Read the pinned December 1 baseline receipt")
    ref.add_argument("receipt", type=Path)
    for name, label in (("tiff-fixture", "TIFF"), ("pipewire-fixture", "raw S16LE mono samples")):
        fixture = modes.add_parser(name, help=f"Write fresh nonce-bound {label} to a caller-owned directory")
        fixture.add_argument("nonce")
        fixture.add_argument("directory", type=Path)
    check = modes.add_parser("verify", help="Join independently exported stopped evidence")
    check.add_argument("bundle", type=Path)
    check.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        lock = read(args.candidate_lock, CANDIDATE["bytes"])
        packages = candidate(lock)
        if args.mode == "reference":
            result = historical(read(args.receipt, 128 << 10), packages)
        elif args.mode in ("tiff-fixture", "pipewire-fixture"):
            is_tiff = args.mode == "tiff-fixture"
            contents = tiff(args.nonce) if is_tiff else pcm(args.nonce)
            extension = "tiff" if is_tiff else "s16le"
            output = args.directory / f"asahi629-{args.nonce}.{extension}"
            with output.open("xb") as target:
                target.write(contents)
            result = {"fixture": pin(contents), "name": output.name}
            if is_tiff:
                result["samples"] = tiff_samples(args.nonce)
        else:
            result = verify(args.bundle, args.manifest_sha256, lock)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError) as error:
        parser.exit(1, f"Matrix HOLD: {error}\n")
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
