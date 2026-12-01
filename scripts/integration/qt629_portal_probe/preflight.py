# SPDX-License-Identifier: MIT
"""Build signed-target witnesses and bind a selected replacement ScreenCast receipt."""

import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
import shutil
from types import SimpleNamespace


LANE = "scripts/integration/qt629_portal_probe/"
HELP = LANE + "device-help.log"
WITNESSES = {
    "gbm-probe": ("scripts/virtual/gbm_probe.c", ("egl", "gbm", "glesv2", "libdrm")),
    "picker-atspi": (LANE + "picker_atspi.c", ("atspi-2", "gobject-2.0")),
    "screencast": (LANE + "screencast.c", ("gio-unix-2.0", "libpipewire-0.3")),
}
SOURCES = frozenset({
    *(LANE + name for name in ("preflight.py", "capsule.py", "devices.py", "handoff.py", "session.py")),
    "scripts/virtual/common.py", "scripts/integration/qt629_atspi_probe/run.py",
    *(path for path, _ in WITNESSES.values()),
})
SDK = {
    "gcc": "16.1.1+r12+g301eb08fa2c5-1", "pkgconf": "3.0.7-1", "libdrm": "2.4.134-1",
    "libglvnd": "1.7.0-3", "mesa": "1:26.2.4-1", "at-spi2-core": "2.62.1-1",
    "libpipewire": "1:1.6.9-1", "glib2": "2.88.3-1",
}
TARGET = Path("/trial-scratch")
PROFILE = "QT629_R132_SCREENCAST_GBM_SEAT_ONLY_V1"
FULL_PROFILE = "QT629_R132_SCREENCAST_FULL_REQUEST_V1"
LOW_MEMORY_PROFILE = "3072-mib-scratch-cache-none"
CHECKPOINT = "replacement"
PROVIDER = "cachy-asahi-qt612-gui-server-source-reference"
QT = "6.12.0-4"
PREFIX = b"QT629_SCREENCAST_DRM_PREFLIGHT_V1 "
FULL_PREFIX = b"QT629_SCREENCAST_FULL_FRAME_V1 "
PREFIXES = {PROFILE: PREFIX, FULL_PROFILE: FULL_PREFIX}
STATUS = {PROFILE: "PASS_DRM_GBM_PREFLIGHT", FULL_PROFILE: "PASS_SCREENCAST_FRAME_SESSION_CLOSED"}
SESSION_ROLES = {"bus", "registry", "permissions", "pipewire", "wireplumber", "compositor", "backend", "portal", "witness"}
HEX = re.compile(r"[a-f0-9]{64}")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def args(chroot, args):
    return ["/usr/bin/chroot", str(chroot), "/usr/bin/setpriv", "--reuid=65534", "--regid=65534",
            "--clear-groups", "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", *args]


def build(handoff, base, *, cleanup=None):
    A = handoff.ATSPI
    destination = base / "bin"
    destination.mkdir(mode=0o755)
    build_dir = base / "build"
    build_dir.mkdir(mode=0o700)
    os.chown(build_dir, A.USER, A.USER)
    relative = "/" + str(base.relative_to(TARGET))

    def command(argv, seconds):
        options = {"cleanup": cleanup} if cleanup is not None else {}
        step = Path(argv[0]).name
        try:
            result = A.command(args(TARGET, argv), A.ENV | {"TMPDIR": relative + "/build"},
                               seconds=seconds, **options)
        except (OSError, ValueError) as error:
            raise ValueError(step + " helper held: " + str(error)) from error
        need(result.returncode == 0, step + " held: " + result.stderr.decode(errors="replace")[:384])
        return result.stdout

    packages = command(["/usr/bin/pacman", "-Q", "--", *SDK], 10).decode("ascii").splitlines()
    need(sorted(packages) == sorted(f"{name} {version}" for name, version in SDK.items()),
         "Installed ScreenCast witness toolchain differs")
    result = {}
    for name, (source, libraries) in WITNESSES.items():
        flags = command(["/usr/bin/pkg-config", "--cflags", "--libs", *libraries], 12).decode("ascii").split()
        need(0 < len(flags) <= 64, "Unexpected installed pkg-config flags")
        work = build_dir / name
        command(["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", relative + "/" + source,
                 "-o", relative + "/build/" + name, *flags], 90)
        original = A.executable(work)
        with work.open("rb") as stream:
            elf = stream.read(64)
        need(elf[:7] == b"\x7fELF\x02\x01\x01" and elf[18:20] == b"\xb7\x00", "Witness is not little-endian AArch64 ELF")
        moved = destination / name
        work.rename(moved)
        os.chown(moved, 0, 0, follow_symlinks=False)
        moved.chmod(0o555)
        need(A.executable(moved) == original, "Compiled witness changed in staging")
        result[name] = original
    return result


def guest(T, G, selected, code, nonce, checkpoint):
    need(checkpoint == CHECKPOINT and selected["nonce"] == nonce and SOURCES <= selected["code"].keys(),
         "Expected only the selected Qt replacement ScreenCast preflight")
    h = G.pinned_module(code / (LANE + "handoff.py"), selected["code"][LANE + "handoff.py"])
    weston_socket = selected["qt_replacement"]["wayland_socket"]
    need(weston_socket == h.WESTON_SOCKET, "Expected the retained Qt replacement fixture socket")
    full_request = h.CAPSULE.request_enabled(Path("/proc/cmdline").read_text())
    kind = FULL_PROFILE if full_request else PROFILE
    h.guest(nonce, *h.CAPSULE.MODE, weston_socket=weston_socket, full_request=full_request)
    suffix = "qt629-screencast-" + nonce
    base = TARGET / "tmp" / suffix
    mask = os.umask(0o022)
    try:
        base.mkdir(mode=0o755)
        try:
            for name in sorted(SOURCES):
                path = base / name
                path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                raw = T.read(code / name, selected["code"][name], cap=128 << 10)
                with path.open("xb") as stream:
                    stream.write(raw)
            binaries = build(h, base)
            proof = h.run(kind=h.CAPSULE.KIND, nonce=nonce, width=h.CAPSULE.MODE[0], height=h.CAPSULE.MODE[1],
                          qt_version=QT, source="/tmp/" + suffix,
                          pins={name: row["sha256"] for name, row in binaries.items()},
                          preflight_only=not full_request, weston_socket=weston_socket)
        finally:
            shutil.rmtree(base)
    finally:
        os.umask(mask)
    row = {"kind": kind, "nonce": nonce, "checkpoint": checkpoint, "source": selected["code"][LANE + "preflight.py"],
           "binaries": binaries, "sdk": SDK, "proof": proof}
    validate(row, nonce, selected["code"][LANE + "preflight.py"], kind=kind)
    print((PREFIXES[kind] + wire(row)).decode("ascii"), flush=True)


def validate_full_session(session, seat_pid):
    width, height = 1280, 800
    label = f"Screen 0 at 0, 0 ({width}x{height}) ({session['connector']})"
    need(session["monitor_label"] == label, "ScreenCast monitor label differs")
    retired = session["retired"]
    need(type(retired) is dict and retired.keys() == SESSION_ROLES
         and all(type(row) is dict and row.keys() == {"pid", "exit", "group_absent_twice"}
                 and type(row["pid"]) is int and row["pid"] > 1 and type(row["exit"]) is int
                 and row["exit"] in (0, -15) and row["group_absent_twice"] is True for row in retired.values())
         and retired["witness"]["exit"] == 0, "Selected ScreenCast services did not retire cleanly")
    pids = {row["pid"] for row in retired.values()}
    need(len(pids) == len(SESSION_ROLES) and seat_pid not in pids, "ScreenCast service identities overlap")
    picker = session["picker"]
    need(type(picker) is list and len(picker) == 4 and all(type(row) is str for row in picker),
         "Expected the ordered ScreenCast picker observations")
    first = re.fullmatch(r"QT629_PICKER ([1-9][0-9]{0,9}) frame push-button check-box unfocused inspect", picker[0])
    need(first and int(first[1]) > 1 and int(first[1]) not in pids | {seat_pid}, "ScreenCast picker identity differs")
    prefix = f"QT629_PICKER {first[1]} frame push-button check-box "
    need(picker == [prefix + action for action in ("unfocused inspect", "unfocused focus", "focused inspect", "focused select")],
         "ScreenCast picker focus and selection differ")
    frame = session["frame"]
    need(type(frame) is dict and frame.keys() == {"portal_pid", "portal_owner", "node", "width", "height", "sha256"}
         and type(frame["portal_pid"]) is int and frame["portal_pid"] == retired["portal"]["pid"]
         and type(frame["portal_owner"]) is str and re.fullmatch(r":[0-9]{1,10}\.[0-9]{1,10}", frame["portal_owner"])
         and type(frame["node"]) is int and 0 < frame["node"] <= (1 << 32) - 1
         and type(frame["width"]) is type(frame["height"]) is int and (frame["width"], frame["height"]) == (width, height)
         and type(frame["sha256"]) is str and HEX.fullmatch(frame["sha256"]), "ScreenCast closed frame evidence differs")


def validate(row, nonce, source, *, kind=PROFILE):
    need(type(row) is dict and row.keys() == {"kind", "nonce", "checkpoint", "source", "binaries", "sdk", "proof"}
         and kind in PREFIXES and row["kind"] == kind and row["nonce"] == nonce and row["checkpoint"] == CHECKPOINT
         and row["source"] == source and row["sdk"] == SDK
         and type(row["binaries"]) is dict and row["binaries"].keys() == WITNESSES.keys(),
         "ScreenCast receipt disagrees with the selected nonce, sources or SDK")
    for candidate in row["binaries"].values():
        need(type(candidate) is dict and candidate.keys() == {"sha256", "bytes"}
             and type(candidate["sha256"]) is str and HEX.fullmatch(candidate["sha256"])
             and type(candidate["bytes"]) is int and 64 <= candidate["bytes"] <= 2 << 20,
             "ScreenCast witness pin is malformed")
    proof = row["proof"]
    need(type(proof) is dict and proof.keys() == {"kind", "connector", "private_seat", "session", "devices"}
         and proof["kind"] == "qt629-r132-mmio-screencast-v1" and proof["connector"] == "Virtual-1"
         and type(proof["devices"]) is list
         and len(proof["devices"]) in ((3,) if kind == FULL_PROFILE else (2, 3))
         and all(type(value) is str for value in proof["devices"]),
         "Unexpected ScreenCast device handoff")
    devices = proof["devices"]
    need(re.fullmatch(r"dri/card[0-9]+=226:(?:[0-9]|[1-5][0-9]|6[0-3])", devices[0])
         and re.fullmatch(r"input/event[0-9]+=13:(?:6[4-9]|[78][0-9]|9[0-5])", devices[-1])
         and (len(devices) == 2 or re.fullmatch(r"dri/renderD[0-9]+=226:(?:12[89]|1[3-8][0-9]|19[01])", devices[1])),
         "Unexpected selected DRM or evdev device numbers")
    seat = proof["private_seat"]
    need(type(seat) is dict and seat.keys() == {"pid", "exit", "group_absent_twice"} and type(seat["pid"]) is int and seat["pid"] > 1
         and type(seat["exit"]) is int and seat["exit"] in (0, -15) and seat["group_absent_twice"] is True,
         "Exact owned seatd retirement required")
    session = proof["session"]
    common = {"status", "nonce", "packages", "connector", "allocator", "physical_m2"}
    if kind == FULL_PROFILE:
        need(type(session) is dict and session.keys() == common | {"monitor_label", "picker", "frame", "retired"}
             and session["status"] == "PASS", "Expected a completed full ScreenCast session")
        validate_full_session(session, seat["pid"])
    else:
        need(type(session) is dict and session.keys() == common | {"screencast"}
             and session["status"] == STATUS[PROFILE] and session["screencast"] == "NOT RUN",
             "Expected only a completed DRM/GBM preflight")
    need(session["nonce"] == nonce and session["connector"] == proof["connector"] and type(session["packages"]) is dict
         and session["packages"].get(PROVIDER) == QT and "qt6-base" not in session["packages"]
         and session["physical_m2"] == "NOT RUN", "Unexpected selected Qt replacement observation")
    gbm = session["allocator"]
    need(type(gbm) is dict and gbm.keys() == {"renderer", "prime_caps", "modifier", "verified_pixels"}
         and type(gbm["renderer"]) is str and gbm["renderer"].startswith(("llvmpipe", "softpipe")) and type(gbm["prime_caps"]) is int
         and gbm["prime_caps"] & 3 == 3 and type(gbm["modifier"]) is int and gbm["modifier"] == 0
         and type(gbm["verified_pixels"]) is int and gbm["verified_pixels"] == 4096, "GBM pixel evidence differs")
    return row


def from_uart(raw, nonce, source, *, kind=PROFILE):
    selected = PREFIXES[kind]
    frames = [line for line in raw.splitlines() if line.startswith(tuple(PREFIXES.values()))]
    need(len(frames) == 1 and frames[0].startswith(selected) and len(selected) < len(frames[0]) <= len(selected) + 8192,
         "Expected one bounded selected ScreenCast replacement frame")
    body = frames[0][len(selected):]
    row = json.loads(body)
    need(wire(row) == body, "Noncanonical ScreenCast UART frame")
    return validate(row, nonce, source, kind=kind)


def low_memory(choice):
    selected = "resource_profile" in choice
    need(not selected or choice["kind"] == FULL_PROFILE and choice["resource_profile"] == LOW_MEMORY_PROFILE,
         "Exact full ScreenCast resource profile required")
    return selected


def profile(packet, capsule):
    choice = packet["screencast"]
    size, digest = capsule["PINS"]["device_help"]
    need(choice.keys() - {"resource_profile"} == {"kind", "nonce", "base_argv_sha256", "device_help"}
         and choice["kind"] in PREFIXES and choice["nonce"] == packet["nonce"]
         and HEX.fullmatch(choice["base_argv_sha256"]) and choice["device_help"] == {"bytes": size, "sha256": digest}
         and packet["parity_profile"]["project_version"] == QT and SOURCES <= packet["qt_source"].keys(),
         "Exact unissued ScreenCast profile and source closure required")
    low_memory(choice)
    return choice


def argv(base, choice, capsule):
    need(choice["kind"] in PREFIXES, "Expected a selected ScreenCast execution profile")
    return capsule["derive"](base, kind=capsule["KIND"], nonce=choice["nonce"], width=capsule["MODE"][0],
                             height=capsule["MODE"][1], base_sha256=choice["base_argv_sha256"],
                             actor_image=capsule["ACTOR_IMAGE"], pins=capsule["PINS"],
                             full_request=choice["kind"] == FULL_PROFILE, low_memory=low_memory(choice))


def stopped(C, out, nonce, packet, inner, expected_argv, exported):
    """Called only after the retained owner validates stopped process and disk custody."""
    need(exported["nonce"] == nonce and exported["result_disk"] == inner["result_disk"],
         "Selected Qt stopped disk or nonce differs")
    actor = out / "actor/qt629"
    raw, qemu_pin = C.read(actor / "qemu.json", 128 << 10, inner["qemu"])
    qemu = C.json_body(raw, canonical=True)
    need(qemu["argv"] == expected_argv and qemu["output_complete"] is True and qemu["reaped"] is True
         and type(qemu["exit"]) is int and qemu["exit"] == 0,
         "Stopped ScreenCast argv or output custody differs")
    raw, serial_pin = C.read(actor / "qemu.stdout", 1 << 20, inner["serial"])
    kind = packet["screencast"]["kind"]
    lines = raw.splitlines()
    terminals = [i for i, line in enumerate(lines) if line.startswith(b"OVERLAY583 ")]
    frames = [i for i, line in enumerate(lines) if line.startswith(tuple(PREFIXES.values()))]
    need(len(terminals) == len(frames) == 1 and frames[0] < terminals[0]
         and lines[terminals[0]] == f"OVERLAY583 {nonce} PASS 16384".encode("ascii"), "Exact retired guest terminal required")
    receipt = from_uart(raw, nonce, packet["qt_source"][LANE + "preflight.py"], kind=kind)
    return {"status": STATUS[kind], "plan": packet["staged"]["plan"], "qemu": qemu_pin,
            "serial": serial_pin, "qt_receipt": exported["receipt"], "stopped_observation": exported["stopped_observation"],
            "result_disk": exported["result_disk"], "receipt": receipt}
