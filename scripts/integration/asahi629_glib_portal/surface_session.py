# SPDX-License-Identifier: MIT
"""Join native output, frame and close-sync evidence from the owned Wayland client."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import select
import subprocess
import time

PREFIX = "ASAHI629_GLIB_WAYLAND_V2"
MARKER_LIMIT = 224
TITLE = "Cachy-Asahi-"
APP = "asahi629-"
PROTOCOL = "wl_output-v4/wl_surface.enter/wl_surface.frame/wl_display.sync"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def marker(raw, nonce, client, compositor, phase):
    need(phase in ("FRAME", "CLOSE_SYNC") and re.fullmatch(r"[0-9a-f]{32}", nonce)
         and 0 < len(raw) <= MARKER_LIMIT, "Unexpected native Wayland marker bounds")
    title, app = TITLE + nonce, APP + nonce
    prefix = f"{PREFIX} {phase} {title} {app} {client} {compositor} "
    matched = re.fullmatch(re.escape(prefix) + r"([1-9][0-9]{0,9}) ([0-9]{1,10}) Virtual-1 1280x800 1\n",
                           raw.decode("ascii"))
    need(matched is not None, "Wayland marker came from a different phase, surface, peer, or output")
    serial, timestamp = map(int, matched.groups())
    need(serial < 1 << 32 and timestamp < 1 << 32, "Wayland callback values exceed uint32")
    return {"title": title, "app_id": app, "client_pid": client, "compositor_pid": compositor,
            "configure_serial": serial, "frame_time_ms": timestamp, "frame_callbacks": 1,
            "output": "Virtual-1", "mode": [1280, 800], "surface_enters": 1, "mapping_protocol": PROTOCOL}


def read_marker(pipe, deadline):
    raw = b""
    while not raw.endswith(b"\n"):
        remaining = deadline - time.monotonic()
        need(remaining > 0 and select.select((pipe,), (), (), remaining)[0], "Owned Wayland marker timed out")
        block = os.read(pipe.fileno(), MARKER_LIMIT + 1 - len(raw))
        raw += block
        need(block and len(raw) <= MARKER_LIMIT, "Wayland marker ended early or grew unexpectedly")
    return raw


def owned_marker(client, compositor, nonce, phase):
    label, timeout = ("before ScreenCast", 12) if phase == "FRAME" else ("after session closure", 8)
    try:
        raw = read_marker(client.stdout, time.monotonic() + timeout)
        return marker(raw, nonce, client.pid, compositor.pid, phase), raw.decode("ascii")
    except (ValueError, OSError) as error:
        tail = client.stderr.read(256) if client.poll() is not None else b""
        detail = " ".join(tail.decode("ascii", "replace").split()) or str(error)
        raise ValueError(f"Native Wayland {label} held: {detail[:256]}") from error


@contextmanager
def owned_surface(ats, binary, nonce, env, runtime, compositor, cleanup):
    wayland = env["WAYLAND_DISPLAY"]
    need(re.fullmatch(r"wayland-[0-9]{1,4}", wayland), "Expected a selected private Wayland socket")
    socket_path = Path(runtime) / wayland
    peer = ats.peer(socket_path, compositor.pid)
    retired = {}
    argv = [str(binary), nonce, str(compositor.pid)]
    with ats.owned(argv, env, retired, "wayland-surface", stdin=subprocess.PIPE, output=subprocess.PIPE,
                   cleanup=cleanup) as client:
        before, frame = owned_marker(client, compositor, nonce, "FRAME")
        need(client.poll() is None and compositor.poll() is None, "The native Wayland owner exited before ScreenCast")
        proof = before | {"peer": peer, "frame_transcript": frame}
        yield proof
        need(client.poll() is None and compositor.poll() is None and ats.peer(socket_path, compositor.pid) == peer,
             "The native Wayland owner changed while ScreenCast was active")
        client.stdin.write(b"R")
        client.stdin.flush()
        after, sync = owned_marker(client, compositor, nonce, "CLOSE_SYNC")
        need(after == before and compositor.poll() is None and ats.peer(socket_path, compositor.pid) == peer,
             "The after-close sync did not join the same mapped Wayland surface and peer")
        proof["close_sync_transcript"] = sync
        need(client.wait(timeout=4) == 0 and client.stdout.read(1) == b"" and client.stderr.read(1) == b"",
             "Wayland witness did not exit cleanly after session closure")
    proof["retirement"] = retired["wayland-surface"]


def validate(proof, nonce, compositor):
    need(type(proof) is dict and type(proof.get("client_pid")) is int and 1 < proof["client_pid"] < 1 << 31
         and proof["client_pid"] != compositor and proof.get("compositor_pid") == compositor,
         "Unexpected ordinary Wayland surface evidence")
    client = proof["client_pid"]
    phases = (("FRAME", "frame_transcript"), ("CLOSE_SYNC", "close_sync_transcript"))
    for phase, key in phases:
        need(type(proof.get(key)) is str and proof[key].isascii(), "Expected bounded ASCII Wayland wire evidence")
        parsed = marker(proof[key].encode("ascii"), nonce, client, compositor, phase)
        need(all(proof.get(field) == data and type(proof.get(field)) is type(data) for field, data in parsed.items()),
             "Stored Wayland callback or close sync differs from the raw transcript")
    need(proof.keys() == parsed.keys() | {"peer", "frame_transcript", "close_sync_transcript", "retirement"},
         "Unexpected native Wayland evidence fields")
    peer = proof["peer"]
    need(type(peer) is dict and peer.keys() == {"pid", "uid", "gid", "device", "inode"}
         and peer["pid"] == compositor and peer["uid"] == peer["gid"] == 65534
         and all(type(value) is int and value > 0 for value in peer.values()), "Wrong Wayland socket peer")
    retirement = proof["retirement"]
    need(type(retirement) is dict and retirement.keys() == {"pid", "exit", "group_absent_twice"}
         and type(retirement["exit"]) is int and retirement["exit"] == 0 and retirement["pid"] == client
         and retirement["group_absent_twice"] is True, "The ordinary Wayland witness did not retire")
    return proof
