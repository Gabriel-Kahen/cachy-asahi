#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Join one Qt XCB result to the Weston window, surface and frame callback."""

import argparse
import json
from pathlib import Path
import re
from runpy import run_path


BASE = run_path(str(Path(__file__).resolve().parents[1] / "qt612_r132_replacement/weston_run.py"))
need, PROTO = BASE["need"], BASE["PROTO"]
HEX = rb"0x[0-9a-f]+"
XWM = rb"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}\]\[xwm-wm-x11\] "
MAP = XWM + rb"XCB_MAP_REQUEST \(window %d, " + HEX + rb", frame ([1-9][0-9]*), [^\n]*\)"
SERIAL = XWM + rb"XCB_CLIENT_MESSAGE \(WL_SURFACE_SERIAL (\d+) (\d+) 0 0 0 win %d\)"
TITLE = XWM + rb'XCB_PROPERTY_NOTIFY: window %d, _NET_WM_NAME: UTF8_STRING/8, length %d \(value_len %d\): "%s"'
MAP_SHELL = XWM + rb"XWM: map shell surface, win %d, weston_surface " + HEX + rb", xwayland surface " + HEX


def unique(lines, expression, label):
    matches = [(index, item) for index, line in enumerate(lines, 1) if (item := re.fullmatch(expression, line))]
    need(len(matches) == 1, "Expected one Weston " + label)
    return matches[0]


def event_number(value, expression):
    match = re.fullmatch(expression, value)
    return int(match[1]) if match else None


def callback_proof(events, surface, start):
    buffer = callback = None
    enter = False
    outstanding = {}
    for index, direction, iface, obj, action, args in events:
        if index <= start:
            continue
        action_key = direction, iface, action
        if obj == surface and iface == b"wl_surface":
            if action_key == (b"rq", b"wl_surface", b"attach"):
                buffer = event_number(args, rb"wl_buffer@(\d+), 0, 0")
            elif action_key == (b"rq", b"wl_surface", b"frame"):
                callback = event_number(args, rb"new id wl_callback@(\d+)")
            elif action_key == (b"rq", b"wl_surface", b"commit"):
                if buffer and callback:
                    need(callback not in outstanding, "Ambiguous outstanding XWayland frame callback")
                    outstanding[callback] = dict(commit_line=index, buffer=buffer)
                buffer = callback = None
            elif action_key == (b"ev", b"wl_surface", b"enter"):
                enter = event_number(args, rb"wl_output@(\d+)")
            elif action_key == (b"rq", b"wl_surface", b"destroy"):
                break
        elif action_key == (b"ev", b"wl_callback", b"done") and obj in outstanding:
            proof = outstanding.pop(obj)
            if enter and re.fullmatch(rb"\d+", args):
                return dict(output=enter, frame_callback=obj, callback_line=index, **proof)
    raise ValueError("XWayland surface lacks its own committed frame and Weston callback")


def witness(trace, client, nonce, mode, display, weston_pid, *, qt_version="6.12.0"):
    need(re.fullmatch(r"[0-9a-f]{32}", nonce) and mode in ("egl", "auto")
         and re.fullmatch(r":[0-9]{1,5}", display) and type(weston_pid) is int and weston_pid > 0
         and 0 < len(trace) < BASE["LOG_CAP"] and trace.endswith(b"\n"), "Incomplete selected XWayland trace")
    expected = dict(kind="QT629_XWAYLAND_CLIENT_FRAME_V1", status="PASS_CLIENT_FRAME", nonce=nonce, mode=mode,
                    display=display, qt=qt_version, uid=65534, gid=65534, frame_swapped=True,
                    backend="EGL" if mode == "egl" else "GLX", pixel=dict(red=37, green=93, blue=151))
    need(type(client) is dict and client.keys() == expected.keys() | {"xcb_window", "renderer", "glx_server_version"}
         and all(type(client[name]) is type(value) and client[name] == value for name, value in expected.items())
         and type(client["renderer"]) is str
         and (client["renderer"] == "softpipe" or re.fullmatch(r"llvmpipe \([^\n]{1,120}\)", client["renderer"])),
         "Client frame differs from selected Qt probe")
    version = client["glx_server_version"]
    need(type(version) is str and (version == "" if mode == "egl" else re.fullmatch(r"[1-9]\d*\.\d+", version))
         and type(client["xcb_window"]) is str and re.fullmatch(r"[1-9]\d{0,9}", client["xcb_window"]),
         "Invalid XWayland frame identity")
    window = int(client["xcb_window"])
    lines = trace.splitlines()
    title = f"{mode} {nonce}".encode()
    title_line, _ = unique(lines, TITLE % (window, len(title), len(title), title), "selected X11 window title")
    map_line, mapping = unique(lines, MAP % window, "X11 window map")
    frame = int(mapping[1])
    serial_line, serial = unique(lines, SERIAL % frame, "X11 frame serial")
    shell_line, _ = unique(lines, MAP_SHELL % window, "X11 shell pairing")
    need(title_line < map_line < serial_line <= shell_line and int(serial[1]) + int(serial[2]) > 0,
         "Out of order X11 title, map, serial or shell pairing")

    connections = {}
    for index, line in enumerate(lines, 1):
        item = PROTO.fullmatch(line)
        if item and int(item[2]) == weston_pid:
            client_id, _, direction, iface, obj, action, args = item.groups()
            connections.setdefault(client_id, []).append((index, direction, iface, int(obj), action, args))
    serial_args = serial[1] + b", " + serial[2]
    pairs = []
    for client_id, events in connections.items():
        for index, direction, iface, obj, action, args in events:
            if direction != b"rq" or iface != b"xwayland_shell_v1" or action != b"get_xwayland_surface":
                continue
            ids = re.fullmatch(rb"new id xwayland_surface_v1@(\d+), wl_surface@(\d+)", args)
            if not ids or index <= map_line:
                continue
            for entry in events:
                if index < entry[0] <= shell_line and entry[1:] == (
                        b"rq", b"xwayland_surface_v1", int(ids[1]), b"set_serial", serial_args):
                    pairs.append((client_id, events, int(ids[2]), entry[0]))
    need(len(pairs) == 1, "Expected one privileged XWayland connection for the selected serial")
    connection, events, surface, start = pairs[0]
    return dict(kind="QT629_XWAYLAND_WESTON_PRESENTATION_V1", status="PASS_WESTON_PRESENTATION", nonce=nonce,
                mode=mode, display=display, qt=qt_version, xcb_window=window, xcb_frame=frame, surface=surface, backend=client["backend"],
                weston_pid=weston_pid, wayland_connection=connection.decode(), serial=[int(serial[1]), int(serial[2])],
                title_line=title_line, map_line=map_line, serial_line=serial_line, shell_line=shell_line,
                **callback_proof(events, surface, start))


def read(path, cap):
    with path.open("rb") as stream:
        data = stream.read(cap)
    need(0 < len(data) < cap, "Expected bounded diagnostic evidence")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", type=Path, required=True)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--mode", choices=("egl", "auto"), required=True)
    parser.add_argument("--display", required=True)
    parser.add_argument("--weston-pid", type=int, required=True)
    args = parser.parse_args()
    try:
        report = witness(read(args.trace, BASE["LOG_CAP"]), json.loads(read(args.client, 4096)), args.nonce,
                         args.mode, args.display, args.weston_pid)
        print(json.dumps(report, sort_keys=True))
    except (ValueError, OSError) as error:
        parser.exit(1, f"XWayland witness refused: {error}\n")


if __name__ == "__main__":
    main()
