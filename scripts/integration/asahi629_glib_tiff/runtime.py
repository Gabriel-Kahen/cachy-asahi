#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run one TIFF viewer witness in a separately selected ordinary-user guest."""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import resource
from runpy import run_path
import select
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
C = run_path(str(HERE.with_name("asahi629_glib_desktop_matrix") / "checkpoint.py"))
need, pin = C["need"], C["pin"]
BINDING_KIND = "ASAHI629_TIFF_XWAYLAND_BINDING_V1"
TOKEN = "cachy_asahi_glib_tiff_binding"
SEALED = "37b49fac9a24d74bb141cdebce2c38ba19a2b84e64b9ad430d1c18a981cfad4a"
TOOLS = {"/usr/bin/tiffgt": C["TIFFGT"],
         "/usr/bin/Xwayland": {"bytes": 2586976, "sha256": "d226f7f2396eec6751a1ac16260e34bb0a4bd3aab98a75d860f518b07563cf21"},
         "/usr/bin/pacman": {"bytes": 198816, "sha256": "dd3a8cbecc7f31a2e0f4f718e63aec1c66838b1ea30491ab1a10b8225d79a884"}}
PACKAGES = ("glib2", "libtiff", "xorg-xwayland")
X11 = Path("/tmp/.X11-unix")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe",
       "MESA_SHADER_CACHE_DISABLE": "true", "__GLX_VENDOR_LIBRARY_NAME": "mesa", "LP_NUM_THREADS": "2"}


def read(path, maximum, expected=None):
    need(path.is_absolute() and path.resolve(strict=True) == path, f"Noncanonical file: {path.name}")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as source:
        before = os.fstat(source.fileno())
        data = source.read(maximum + 1)
    def identity(info):
        return info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_gid, info.st_mtime_ns, info.st_ctime_ns
    need(stat.S_ISREG(before.st_mode) and 0 < len(data) == before.st_size <= maximum and before.st_nlink == 1
         and identity(before) == identity(path.lstat()) and (expected is None or pin(data) == expected),
         f"Wrong bounded file or pin: {path.name}")
    return data


def selected(raw, words):
    binding = C["decode"](raw)
    need(set(binding) == {"kind", "nonce", "sealed_root_sha256", "candidate_lock", "fixture", "tools", "witness_source", "sdk"}
         and binding["kind"] == BINDING_KIND and binding["sealed_root_sha256"] == SEALED
         and binding["tools"] == TOOLS and binding["candidate_lock"] == C["CANDIDATE"]
         and isinstance(binding["nonce"], str) and re.fullmatch(r"[0-9a-f]{32}", binding["nonce"])
         and binding["fixture"] == pin(C["tiff"](binding["nonce"]))
         and all(C["executable_pin"](binding[key]) for key in ("witness_source", "sdk")),
         "Wrong exact candidate TIFF binding")
    need([word for word in words if word.split("=", 1)[0] == TOKEN] == [TOKEN + "=" + pin(raw)["sha256"]],
         "Kernel command line did not select this exact TIFF binding")
    return binding


def ordinary():
    statuses = dict(row.split(":", 1) for row in Path("/proc/self/status").read_text().splitlines() if ":" in row)
    need((os.getuid(), os.geteuid(), os.getgid(), os.getegid()) == (65534,) * 4 and os.getgroups() == []
         and all(int(statuses[name], 16) == 0 for name in C["PW_CAPS"]) and statuses["NoNewPrivs"].strip() == "1"
         and os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
         and {path.name for path in Path("/sys/class/net").iterdir()} == {"lo"}, "Expected capability-free offline guest UID/GID 65534")


def approved_tools(witness, witness_pin):
    for path, expected in TOOLS.items():
        binary = Path(path)
        buf = read(binary, 8 << 20, expected)
        node = binary.stat()
        need(buf.startswith(b"\x7fELF") and buf[4:6] == b"\x02\x01" and buf[18:20] == b"\xb7\x00"
             and (node.st_uid, node.st_gid) == (0, 0) and stat.S_IMODE(node.st_mode) == 0o755,
             f"Wrong installed AArch64 executable: {path}")
    raw = read(witness, 64 << 10, witness_pin)
    node = witness.stat()
    need(raw.startswith(b"\x7fELF") and raw[4:6] == b"\x02\x01" and raw[18:20] == b"\xb7\x00"
         and (node.st_uid, node.st_gid) == (0, 0) and stat.S_IMODE(node.st_mode) == 0o555,
         "Wrong selected AArch64 witness")


def check_peer(path, expected):
    initial = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISSOCK(initial.st_mode)
         and initial.st_uid == os.geteuid(), "Expected an owned private socket")
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(1)
        conn.connect(str(path))
        identity = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    final = path.lstat()
    need(identity == (expected, os.geteuid(), os.getegid())
         and (initial.st_dev, initial.st_ino) == (final.st_dev, final.st_ino), "Private socket peer changed")
    return (initial.st_dev, initial.st_ino)


def cookie(path):
    fields = (b"", b"", b"MIT-MAGIC-COOKIE-1", os.urandom(16))
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        # Xauthority FamilyWild with no address or display, inside the private runtime only.
        stream.write(struct.pack("!H", 65535) + b"".join(struct.pack("!H", len(value)) + value for value in fields))


def bounded(argv, env, *, directory, timeout=3):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        result = subprocess.run(argv, env=env, cwd=directory, stdout=out, stderr=err, stdin=subprocess.DEVNULL,
                                timeout=timeout, check=False)
        need(out.tell() <= 32 << 10 and err.tell() <= 8192, "Bounded local command overflow")
        return result.returncode, os.pread(out.fileno(), 32 << 10, 0), os.pread(err.fileno(), 8192, 0)


def group_absent(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    return False


@contextmanager
def process(argv, env, directory, retired, label, pass_fds=()):
    with tempfile.TemporaryFile() as output:
        child = subprocess.Popen(argv, env=env, cwd=directory, stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                                 start_new_session=True, pass_fds=pass_fds)
        try:
            yield child, output
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=2)
                    raise ValueError(f"Forced {label} retirement")
            for _ in range(2):
                need(group_absent(child.pid), f"Owned {label} group survived")
                time.sleep(.05)
            retired[label] = {"pid": child.pid, "exit": child.returncode, "group_absent_twice": True}


def display_fd(fd):
    deadline, raw = time.monotonic() + 8, bytearray()
    while b"\n" not in raw:
        remaining = deadline - time.monotonic()
        need(remaining > 0 and select.select([fd], [], [], remaining)[0], "Display readiness deadline")
        chunk = os.read(fd, 8 - len(raw))
        need(chunk and len(raw) + len(chunk) < 8, "Wrong selected display readiness framing")
        raw.extend(chunk)
    need(re.fullmatch(rb"[0-9]{1,5}\n", raw) and int(raw[:-1]) <= 65535, "Invalid local display number")
    return raw[:-1].decode()


def witness_argv(witness, display, server, viewer, nonce, action, *, values=None):
    color = values if values is not None else [value for row in C["tiff_samples"](nonce) for value in row[2:]]
    return [str(witness), display, str(server), str(viewer), nonce, action, *map(str, color)]


def observe(launcher, viewer, witness, directory, nonce, env, *, controls=None, server_role="xwayland"):
    """Native Xvfb controls call this directly. The CLI selects only exact Xwayland."""
    retired = {}
    fixture_name = f"asahi629-{nonce}.tiff"
    fixture = directory / fixture_name
    fixture.write_bytes(C["tiff"](nonce))
    auth = directory / "xauthority"
    cookie(auth)
    env = env | {"HOME": str(directory), "TMPDIR": str(directory), "XAUTHORITY": str(auth)}
    reader, writer = os.pipe2(os.O_CLOEXEC)
    with ExitStack() as stack:
        response = stack.enter_context(os.fdopen(reader, "rb", buffering=0))
        channel = stack.enter_context(os.fdopen(writer, "wb", buffering=0))
        server_args = launcher + ["-displayfd", str(channel.fileno()), "-nolisten", "tcp", "-noreset", "-auth", str(auth)]
        server, server_log = stack.enter_context(process(server_args, env, directory, retired, server_role, (channel.fileno(),)))
        channel.close()
        display = ":" + display_fd(response.fileno())
        sock, lock = X11 / ("X" + display[1:]), X11.parent / (".X" + display[1:] + "-lock")
        owner = check_peer(sock, server.pid)
        env = env | {"DISPLAY": display}
        init = witness_argv(witness, display, server.pid, os.getpid(), nonce, "prime")
        code, _, err = bounded(init, env, directory=directory)
        need(code == 0, f"Could not prime title hint on the owned server: {err!r}")
        with process([str(viewer), "-e", "-w", "-s", fixture_name], env, directory, retired, "viewer") as (app, app_log):
            probe = witness_argv(witness, display, server.pid, app.pid, nonce, "observe")
            deadline = time.monotonic() + 10
            while True:
                code, output, diagnostic = bounded(probe, env, directory=directory)
                if code == 0:
                    break
                details = os.pread(app_log.fileno(), 1024, 0)
                need(code == 75 and app.poll() is None and server.poll() is None and time.monotonic() < deadline,
                     f"Viewer witness held rc={code} observer={diagnostic!r} viewer={details!r}")
                time.sleep(.05)
            row = C["decode"](output)
            need(set(row) == {"xid", "pid", "viewable", "samples"} and row["pid"] == app.pid
                 and row["samples"] == C["tiff_samples"](nonce) and row["viewable"] is True
                 and C["positive"](row["xid"]) and check_peer(sock, server.pid) == owner, "Viewer frame or server peer differs")
            if controls is not None:
                controls(probe, env, directory)
            end = witness_argv(witness, display, server.pid, app.pid, nonce, "quit")
            code, output, _ = bounded(end, env, directory=directory)
            need(code == 0 and C["decode"](output) == row and app.wait(timeout=3) == 0, "No clean exit after exact window witness")
            need(check_peer(sock, server.pid) == owner, "Owned X server changed")
        need(server.poll() is None and server_log.tell() < 64 << 10, "X server exited or exceeded its envelope")
    for _ in range(2):
        need(not os.path.lexists(sock) and not os.path.lexists(lock), "Owned X11 directory entry survived")
        time.sleep(.05)
    return {"window": row, "display_peer_pid": retired[server_role]["pid"], "display_is_private": True,
            "display_socket_removed": True, "retired": retired}


def run(args):
    ordinary()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # XWayland and its software renderer use memfd-backed image buffers.
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    raw = read(args.binding, 4096)
    binding = selected(raw, Path("/proc/cmdline").read_text().split())
    candidate = read(args.candidate, 16 << 10, binding["candidate_lock"])
    packages = C["candidate"](candidate)
    witness_pin = {"bytes": args.witness_bytes, "sha256": args.witness_sha256}
    need(C["executable_pin"](witness_pin), "Expected exact native witness output pin")
    approved_tools(args.witness, witness_pin)
    runtime_path = args.wayland_socket.parent
    need(runtime_path.stat().st_uid == 65534 and stat.S_IMODE(runtime_path.stat().st_mode) == 0o700,
         "Expected independently owned ordinary-user private Wayland runtime")
    compositor = check_peer(args.wayland_socket, args.compositor_pid)
    need(X11.is_dir() and X11.resolve() == X11 and not any(X11.iterdir())
         and not any(X11.parent.glob(".X[0-9]*-lock")), "The candidate display needs a fresh X11 socket namespace")
    with tempfile.TemporaryDirectory(prefix="asahi629-tiff-") as temp:
        path = Path(temp)
        # Use the installed, pinned package query only. No package operation applies.
        query = ["/usr/bin/pacman", "--config", "/dev/null", "-Q"]
        need(bounded(query, ENV, directory=path)[:2] == (0, candidate), "Wrong live candidate inventory")
        code, owner, _ = bounded(["/usr/bin/pacman", "--config", "/dev/null", "-Qoq", "/usr/bin/tiffgt"], ENV, directory=path)
        need(code == 0 and owner == b"libtiff\n", "Wrong installed vendor viewer ownership")
        loader, helptext, _ = bounded(["/usr/bin/tiffgt", "-h"], ENV, directory=path)
        need(loader == 0 and b"LIBTIFF, Version 4.7.2" in helptext, "Installed vendor viewer could not load")
        env = ENV | {"XDG_RUNTIME_DIR": str(runtime_path), "WAYLAND_DISPLAY": args.wayland_socket.name}
        row = observe(["/usr/bin/Xwayland", "-geometry", "640x480"], "/usr/bin/tiffgt", args.witness, path,
                      binding["nonce"], env)
        need(bounded(query, ENV, directory=path)[:2] == (0, candidate)
             and check_peer(args.wayland_socket, args.compositor_pid) == compositor, "Installed lock or Wayland owner changed")
    row.update(uid=os.geteuid(), gid=os.getegid(), packages={name: packages[name] for name in PACKAGES}, owner="libtiff",
               executable=TOOLS["/usr/bin/tiffgt"], loader_exit=loader, fixture_name=f"asahi629-{binding['nonce']}.tiff",
               fixture=binding["fixture"], nonce=binding["nonce"], binding=pin(raw), witness=witness_pin, status="PASS")
    C["tiffgt"](row, binding, packages)
    print(json.dumps(row, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("binding", "candidate", "witness", "wayland-socket"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--compositor-pid", type=int, required=True)
    parser.add_argument("--witness-bytes", type=int, required=True)
    parser.add_argument("--witness-sha256", required=True)
    try:
        run(parser.parse_args())
    except (OSError, ValueError, KeyError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"TIFF display HOLD: {error}\n")
