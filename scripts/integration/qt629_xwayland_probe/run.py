#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run both Qt XCB routes against one owned headless Weston/XWayland fixture."""

import argparse
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
from runpy import run_path
import select
import signal
import socket
import stat
import subprocess
import tempfile
import time
import zlib


HERE = Path(__file__).resolve().parent
ACCESS = run_path(str(HERE.parent / "qt629_atspi_probe/run.py"))
SCOPE = run_path(str(HERE / "witness.py"))
BASE, need = SCOPE["BASE"], SCOPE["need"]
X11 = Path("/tmp/.X11-unix")
XWAYLAND = Path("/usr/bin/Xwayland")
USER = 65534
PROC_TASK_CAP = 1024
HOLD_TRACE_CAP = 128 << 10
HOLD_REPORT_CAP = 96 << 10
FRAME_TIMEOUT = 12
WITNESS_TIMEOUT = 4
RETIRE_TIMEOUT = 2


def directory_identity(path):
    info = path.lstat()
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid


@contextmanager
def x11_namespace(directory):
    def no_locks():
        return not any(directory.parent.glob(".X[0-9]*-lock"))

    need(no_locks(), "XWayland needs an unused guest X11 namespace")
    created = BASE["path_absent"](directory)
    if created:
        directory.mkdir(mode=0o700)
    identity = directory_identity(directory)
    mode, uid, gid = identity[2:]
    expected = (0o700, os.geteuid(), os.getegid()) if created else (0o1777, 0, 0)
    need(stat.S_ISDIR(mode) and (stat.S_IMODE(mode), uid, gid) == expected and not any(directory.iterdir()),
         "XWayland needs an empty standard X11 socket directory or its own private directory")
    try:
        yield
    finally:
        need(directory_identity(directory) == identity and not any(directory.iterdir()) and no_locks(),
             "X11 socket directory changed or retained display entries")
        if created:
            directory.rmdir()


def ordinary_socket(path):
    info = path.lstat()
    need(stat.S_ISSOCK(info.st_mode) and info.st_uid == USER and info.st_nlink == 1,
         f"Unexpected private XWayland socket: {path}")
    return info.st_dev, info.st_ino


def read_trace(file):
    size = os.fstat(file.fileno()).st_size
    need(size < BASE["LOG_CAP"], "Weston log reached its byte limit")
    body = os.pread(file.fileno(), size, 0)
    need(len(body) == size, "Weston log changed during capture")
    return body[:body.rfind(b"\n") + 1]


def process_identity(folder):
    with (folder / "stat").open("rb") as stream:
        body = stream.read(4097)
    header, boundary, fields = body.rpartition(b")")
    values = fields.split()
    need(0 < len(body) <= 4096 and boundary and header.startswith(folder.name.encode() + b" (")
         and len(values) >= 20, "Unexpected proc stat for owned XWayland discovery")
    return int(values[1]), int(values[19])


def direct_children(proc, parent):
    children = []
    # The R132 kernel exposes stat without the optional per-task children file.
    for count, folder in enumerate((item for item in proc.iterdir() if item.name.isdecimal()), 1):
        need(count <= PROC_TASK_CAP, "Too many processes for the owned XWayland census")
        try:
            ppid, started = process_identity(folder)
        except (FileNotFoundError, ProcessLookupError):
            continue
        if ppid == parent:
            children.append((folder, started))
    return children


def xwayland_process(process, display, proc=Path("/proc")):
    children = direct_children(proc, process.pid)
    if not children:
        return None
    need(len(children) == 1, "Unexpected Weston process children")
    folder, started = children[0]
    pid = int(folder.name)
    command = (folder / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    if command[0] != os.fsencode(XWAYLAND):
        return None  # The owned child can still be before exec.
    need((folder / "exe").resolve(strict=True) == XWAYLAND.resolve(strict=True)
         and len(command) == 12 and command[1:3] == [display.encode(), b"-rootless"]
         and command[3:10:2] in ([b"-listenfd", b"-listenfd", b"-displayfd", b"-wm"],
                                 [b"-listen", b"-listen", b"-displayfd", b"-wm"])
         and all(re.fullmatch(rb"[1-9][0-9]*", fd) for fd in command[4:11:2])
         and command[-1] == b"-terminate", "Weston launched an unexpected XWayland child")
    port = 6000 + int(display[1:])
    for table in (proc / "net/tcp", proc / "net/tcp6"):
        if table.exists():
            listeners = {row.split()[1] for row in table.read_text().splitlines()[1:] if row.split()[3] == "0A"}
            need(not any(int(address.rsplit(":", 1)[1], 16) == port for address in listeners),
                 "Selected XWayland display acquired an unexpected TCP listener")
    expected_ids = ("Uid:\t65534\t65534\t65534\t65534", "Gid:\t65534\t65534\t65534\t65534")
    ids = (folder / "status").read_text().splitlines()
    need(started > 0 and process_identity(folder) == (process.pid, started) and all(value in ids for value in expected_ids),
         "XWayland child identity changed")
    return dict(pid=pid, start_ticks=started)


def x11_endpoint(process, trace, wayland):
    display = None
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline and process.poll() is None:
        lines = re.findall(rb"(?m)^\[[^\n]+\] xserver listening on display (:[0-9]{1,5})$", read_trace(trace))
        need(len(lines) <= 1, "Unexpected XWayland display rebind")
        if lines and wayland.exists():
            display = lines[0].decode()
            break
        time.sleep(0.05)
    need(display is not None, "Owned Weston did not publish its XWayland display")
    wl_peer = ACCESS["peer"](wayland, process.pid)
    number = display[1:]
    path, lock = X11 / ("X" + number), Path(f"/tmp/.X{number}-lock")
    identity = ordinary_socket(path)
    need(stat.S_ISREG(lock.lstat().st_mode) and lock.lstat().st_uid == USER
         and lock.read_text().strip() == str(process.pid), "X11 display lock differs from the owned Weston PID")
    # The first client triggers Weston's XWayland child.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(1.0)
        connection.connect(str(path))
    while time.monotonic() < deadline and process.poll() is None:
        if (child := xwayland_process(process, display)) is not None:
            return display, path, lock, identity, wl_peer, child
        time.sleep(0.05)
    raise ValueError("Owned XWayland child did not start")


def compositor_command(root, socket_name, runtime):
    lib = root / "usr/lib"
    modules = {"headless-backend.so": lib / "libweston-15/headless-backend.so",
               "kiosk-shell.so": lib / "weston/kiosk-shell.so", "xwayland.so": lib / "libweston-15/xwayland.so",
               "gl-renderer.so": lib / "libweston-15/gl-renderer.so"}
    env = software_env(runtime) | {
        "LD_LIBRARY_PATH": f"{lib}:{lib}/weston",
        "WESTON_MODULE_MAP": ";".join(f"{name}={path}" for name, path in modules.items()),
    }
    command = ["/usr/bin/prlimit", f"--fsize={BASE['LOG_CAP']}:{BASE['LOG_CAP']}", "--core=0:0", "--",
               str(root / "usr/bin/weston"), "-B", "headless", "--renderer=gl", "--shell=kiosk",
               f"--socket={socket_name}", "--width=256", "--height=256", "--idle-time=0", "--no-config",
               "--xwayland", "--no-xwm-decorations", "--logger-scopes=log,proto,xwm-wm-x11"]
    return command, env


def software_env(runtime):
    return ACCESS["ENV"] | {"HOME": str(runtime), "TMPDIR": str(runtime), "XDG_RUNTIME_DIR": str(runtime),
                             "LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe", "LP_NUM_THREADS": "2",
                             "MESA_SHADER_CACHE_DISABLE": "true",
                             "__EGL_VENDOR_LIBRARY_FILENAMES": "/usr/share/glvnd/egl_vendor.d/50_mesa.json",
                             "__GLX_VENDOR_LIBRARY_NAME": "mesa"}


def retain_witness_hold(output, body, client, mode, display, weston_pid, error):
    if not 0 < len(body) <= HOLD_TRACE_CAP:
        return
    report = dict(mode=mode, display=display, weston_pid=weston_pid, client=client, error=str(error),
                  trace=BASE["pin"](body), zlib_base64_trace=base64.b64encode(zlib.compress(body, 9)).decode())
    payload = json.dumps(report, sort_keys=True).encode()
    if len(payload) < HOLD_REPORT_CAP:
        with (output / "witness-hold.json").open("xb") as stream:
            stream.write(payload)


def read_client_frame(pipe):
    output = bytearray()
    deadline = time.monotonic() + FRAME_TIMEOUT
    while b"\n" not in output:
        remaining = deadline - time.monotonic()
        need(remaining > 0 and select.select([pipe], [], [], remaining)[0], "Qt client frame deadline expired")
        body = os.read(pipe.fileno(), 4097 - len(output))
        output.extend(body)
        need(body and len(output) <= 4096, "Expected one bounded Qt client frame")
    need(output.count(b"\n") == 1 and output.endswith(b"\n"), "Expected one complete Qt client frame")
    report = json.loads(output, object_pairs_hook=ACCESS["unique"])
    need(type(report) is dict and report.get("kind") == SCOPE["CLIENT_V2"],
         "Live Qt client must report a mapped title")
    return report


def await_witness(trace, start, report, nonce, mode, display, process, client, output):
    deadline = time.monotonic() + WITNESS_TIMEOUT
    while True:
        body = read_trace(trace)[start:]
        live = client.poll() is None and process.poll() is None
        try:
            proof = SCOPE["witness"](body, report, nonce, mode, display, process.pid)
        except ValueError as error:
            if not live or time.monotonic() >= deadline:
                retain_witness_hold(output, body, report, mode, display, process.pid, error)
                raise ValueError(f"Qt XWayland {mode} compositor witness: {error}") from error
        else:
            need(live and client.poll() is None and process.poll() is None and time.monotonic() <= deadline,
                 "Qt or Weston retired before a timely compositor witness")
            return proof, body
        time.sleep(0.05)


def one_mode(probe, nonce, mode, display, process, trace, runtime, output):
    start = len(read_trace(trace))
    cfg = software_env(runtime) | {"DISPLAY": display, "QT_QPA_PLATFORM": "xcb", "QT629_WAIT_FOR_WITNESS": "1"}
    if mode == "egl":
        cfg["QT_XCB_GL_INTEGRATION"] = "xcb_egl"
    argv = ["/usr/bin/prlimit", "--fsize=8192:8192", "--core=0:0", "--", str(probe), mode, display, nonce]
    with tempfile.TemporaryFile() as log, subprocess.Popen(
            argv, env=cfg, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, start_new_session=True) as client:
        try:
            try:
                report = read_client_frame(client.stdout)
            except ValueError as error:
                detail = os.pread(log.fileno(), 256, 0).decode(errors="replace")
                raise ValueError(f"Qt XWayland {mode} client frame: {error}: {detail}") from error
            proof, body = await_witness(trace, start, report, nonce, mode, display, process, client, output)
            client.stdin.write(b"A")
            client.stdin.flush()
            need(client.wait(timeout=3) == 0, "Qt XWayland client did not acknowledge compositor proof")
        finally:
            ACCESS["retire"](client, "Qt XWayland " + mode)
        need(not client.stdout.read(1), "Qt XWayland client emitted more than one frame")
    return report, proof, body


def display_retired(process, sockets):
    deadline = time.monotonic() + RETIRE_TIMEOUT
    observations = 0
    while time.monotonic() < deadline:
        absent = BASE["group_absent"](process.pid) and all(BASE["path_absent"](path) for path in sockets)
        observations = observations + 1 if absent else 0
        if observations == 2:
            return True
        time.sleep(0.05)
    return False


def run(args):
    ACCESS["guest"](args.guest_nonce)
    fixture = run_path(str(HERE / "weston_fixture.py"))["FIXTURE"]
    root, probe, output = args.weston_root, args.probe, args.output
    need(root.is_absolute() and root.resolve(strict=True) == root and root.stat().st_uid == 0
         and root.stat().st_mode & 0o022 == 0, "Expected a root-owned staged Weston fixture")
    for member, expected in fixture["FILES"].items():
        fixture["A"]["verify"](root / member, expected)
    for member, target in fixture["LINKS"].items():
        need(os.readlink(root / member) == target, "Weston SONAME link differs")
    probe_pin = ACCESS["executable"](probe)
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
         "Expected a fresh canonical XWayland evidence directory")
    output.mkdir(mode=0o700)

    with x11_namespace(X11):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="qt629-x11-") as folder, tempfile.TemporaryFile() as trace:
            runtime = Path(folder)
            wayland = runtime / "wayland-qt629"
            command, env = compositor_command(root, wayland.name, runtime)
            process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=trace, stderr=trace,
                                       start_new_session=True)
            sockets = (wayland, Path(str(wayland) + ".lock"))
            try:
                display, path, lock, identity, wl_peer, child = x11_endpoint(process, trace, wayland)
                sockets += (path, lock)
                reports = {}
                for mode in ("egl", "auto"):
                    client, compositor, raw = one_mode(probe, args.guest_nonce, mode, display, process, trace, runtime, output)
                    need(ordinary_socket(path) == identity and xwayland_process(process, display) == child
                         and ACCESS["peer"](wayland, process.pid) == wl_peer, "XWayland changed during the client probes")
                    (output / f"weston-{mode}.log").write_bytes(raw)
                    reports[mode] = dict(client=client, compositor=compositor, trace=BASE["pin"](raw))
            finally:
                retirement = BASE["retire"](process)
                trace.flush()
                (output / "weston.log").write_bytes(read_trace(trace))
                retirement["group_absent"] = display_retired(process, sockets)
                need(retirement == dict(signals=["SIGTERM"], forced=False, exit=0, reaped=True, group_absent=True),
                     "Weston or XWayland session did not retire normally")

    need(ACCESS["executable"](probe) == probe_pin, "Qt XWayland probe executable changed")
    return dict(kind="QT629_XWAYLAND_DIAGNOSTIC_V1", status="PASS_XWAYLAND_SOFTWARE",
                nonce=args.guest_nonce, weston=wl_peer, xwayland=child, reports=reports,
                probe=probe_pin, retirement=retirement)


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-nonce", required=True)
    for name in ("weston-root", "probe", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        print(json.dumps(run(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Qt XWayland diagnostic refused: {error}\n")
    except KeyboardInterrupt:
        parser.exit(1, "Qt XWayland diagnostic interrupted\n")
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    main()
