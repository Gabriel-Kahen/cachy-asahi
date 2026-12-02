# SPDX-License-Identifier: MIT
"""Observe Qt 6.12.0 accessibility in a caller-owned AArch64 16 KiB guest session."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import selectors
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time


USER = 65534
NONCE = re.compile(r"[0-9a-f]{32}")
BUS_NAME = re.compile(r":[0-9]{1,10}\.[0-9]{1,10}")
OBJECT = re.compile(r"(?:/[A-Za-z0-9_]+)+")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
REGISTRY = "org.a11y.atspi.Registry"
BUS_CONFIG = """<busconfig>
  <type>session</type>
  <listen>unix:path={socket}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
"""


def need(condition, message):
    if not condition:
        raise ValueError(message)


def guest(nonce):
    cmdline = Path("/proc/cmdline").read_text().split()
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    need(NONCE.fullmatch(nonce) and [arg for arg in cmdline if arg.startswith("cachy_overlay583_nonce=")]
         == ["cachy_overlay583_nonce=" + nonce] and platform.machine() == "aarch64"
         and os.sysconf("SC_PAGE_SIZE") == 16384 and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}
         and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == USER and os.getgroups() == []
         and status["NoNewPrivs"].strip() == "1"
         and all(int(status[field], 16) == 0 for field in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")),
         "Expected the selected offline 16 KiB Asahi guest and ordinary UID/GID 65534")


def peer(path, pid):
    need(path.is_absolute() and path.resolve(strict=True) == path,
         "Expected a canonical session socket")
    info = path.lstat()
    need(stat.S_ISSOCK(info.st_mode) and info.st_uid == USER, "Expected an owned ordinary-user socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(1)
        channel.connect(str(path))
        actual = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    after = path.lstat()
    need(actual == (pid, USER, USER) and (info.st_dev, info.st_ino) == (after.st_dev, after.st_ino),
         "Session socket peer or inode differs")
    return {"pid": pid, "uid": USER, "gid": USER, "device": info.st_dev, "inode": info.st_ino}


def executable(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, "Expected a canonical fixture binary")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as stream:
        info = os.fstat(stream.fileno())
        mode = stat.S_IMODE(info.st_mode)
        need(stat.S_ISREG(info.st_mode) and info.st_uid in (0, USER) and info.st_nlink == 1
             and mode & 0o111 and not mode & 0o6022 and 0 < info.st_size <= 2 << 20,
             "Expected a finite non-privileged single-link fixture binary")
        raw = stream.read(info.st_size + 1)
        need(len(raw) == info.st_size and raw[:4] == b"\x7fELF"
             and identity(info) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
             "Fixture binary changed or is not ELF")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def unique(pairs):
    result = {}
    for name, value in pairs:
        need(name not in result, "Duplicate observer field")
        result[name] = value
    return result


def snapshot(raw, pid, token, phase):
    need(0 < len(raw) <= 4096, "Observer output exceeds its envelope")
    row = json.loads(raw, object_pairs_hook=unique)
    need(type(row) is dict and row.keys() == {"pid", "bus", "phase", "window", "initial", "target"}
         and type(row["pid"]) is int and row["pid"] == pid and row["phase"] == phase
         and isinstance(row["bus"], str) and BUS_NAME.fullmatch(row["bus"]), "Wrong observer identity or phase")
    paths = set()
    for key, label, role in (("window", "Qt bridge", "dialog"), ("initial", "Initial", "push-button"),
                             ("target", "Target", "push-button")):
        node = row[key]
        fields = {"name", "role", "path"} if key == "window" else {"name", "role", "path", "focused"}
        need(type(node) is dict and node.keys() == fields and node["name"] == label + " " + token
             and node["role"] == role and isinstance(node["path"], str) and len(node["path"]) <= 256
             and OBJECT.fullmatch(node["path"]) and node["path"] not in paths, "Wrong or ambiguous accessible object")
        paths.add(node["path"])
    need(row["initial"]["focused"] is (phase == "before") and row["target"]["focused"] is (phase == "after"),
         "Focus did not move from the initial button to the target")
    return row


def transition(before, after):
    need(before["bus"] == after["bus"] and before["pid"] == after["pid"]
         and all(before[key]["path"] == after[key]["path"] for key in ("window", "initial", "target")),
         "The accessible application, dialog or controls changed between observations")


def command(argv, env, *, seconds=5, limit=4096, cleanup=None):
    need(type(limit) is int and 1 <= limit <= 16 << 10, "Unexpected helper output limit")
    stdout, stderr = bytearray(), bytearray()
    deadline = time.monotonic() + seconds
    options = {"cleanup": cleanup} if cleanup is not None else {}
    with owned(argv, env, {}, "probe helper", output=subprocess.PIPE, **options) as process, selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ, stdout)
        ready.register(process.stderr, selectors.EVENT_READ, stderr)
        while ready.get_map():
            remaining = deadline - time.monotonic()
            need(remaining > 0, "Probe helper timed out")
            for key, _ in ready.select(remaining):
                body = key.data
                chunk = os.read(key.fd, limit + 1 - len(body))
                if chunk:
                    body.extend(chunk)
                    need(len(body) <= limit, "Unexpected helper output")
                else:
                    ready.unregister(key.fd)
        result = process.wait(timeout=max(0.001, deadline - time.monotonic()))
    return subprocess.CompletedProcess(argv, result, bytes(stdout), bytes(stderr))


def bus_pid(address, name, env):
    result = command(["/usr/bin/busctl", "--address=" + address, "--auto-start=no", "--timeout=2s", "call",
                      "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                      "GetConnectionUnixProcessID", "s", name], env)
    if result.returncode:
        return None
    match = re.fullmatch(rb"u ([1-9][0-9]{0,9})\n", result.stdout)
    need(match, "Unexpected private bus peer PID reply")
    return int(match[1])


def wait(check, processes, seconds, stage):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        need(all(process.poll() is None for process in processes), "Owned helper exited during " + stage)
        value = check()
        if value is not None:
            need(time.monotonic() <= end, "Timed out waiting for " + stage)
            return value
        time.sleep(0.25)
    raise ValueError("Timed out waiting for " + stage)


def group_signal(pid, number):
    try:
        os.killpg(pid, number)
    except ProcessLookupError:
        return False
    return True


def poll_owned(process, cleanup):
    # Popen owns and records the leader's status before another waiter can
    # collect any identified adopted group member.
    if process.poll() is not None and cleanup is not None:
        cleanup(process.pid)


def group_absent(process, seconds, *, cleanup=None):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        poll_owned(process, cleanup)
        if not group_signal(process.pid, 0):
            return True
        time.sleep(0.05)
    return False


def retire(process, key, *, cleanup=None):
    poll_owned(process, cleanup)
    forced = False
    if group_signal(process.pid, signal.SIGTERM) and not group_absent(process, 2, cleanup=cleanup):
        forced = True
        group_signal(process.pid, signal.SIGKILL)
        need(group_absent(process, 2, cleanup=cleanup), "Owned process group survived forced retirement: " + key)
    for _ in range(2):
        poll_owned(process, cleanup)
        need(process.returncode is not None and not group_signal(process.pid, 0),
             "Owned process group did not retire: " + key)
        time.sleep(0.05)
    need(not forced, "Owned process needed forced termination: " + key)
    return {"pid": process.pid, "exit": process.returncode, "group_absent_twice": True}


@contextmanager
def owned(argv, env, retired, key, *, stdin=subprocess.DEVNULL, output=subprocess.DEVNULL, cleanup=None):
    process = subprocess.Popen(argv, env=env, stdin=stdin, stdout=output, stderr=output, start_new_session=True)
    try:
        yield process
    finally:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()
        retired[key] = retire(process, key, cleanup=cleanup)


def run(args):
    guest(args.guest_nonce)
    compositor = peer(args.wayland_socket, args.compositor_pid)
    bins = {name: executable(path) for name, path in (("widget", args.widget), ("observer", args.observer))}
    token = secrets.token_hex(16)
    retired = {}
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="qt629-atspi-") as work:
        runtime = Path(work)
        bus = runtime / "bus"
        address = "unix:path=" + str(bus)
        conf = runtime / "bus.conf"
        conf.write_text(BUS_CONFIG.format(socket=bus))
        env = ENV | {"HOME": work, "XDG_RUNTIME_DIR": work, "XDG_CACHE_HOME": work, "TMPDIR": work,
                     "DBUS_SESSION_BUS_ADDRESS": address, "AT_SPI_BUS_ADDRESS": address,
                     "WAYLAND_DISPLAY": str(args.wayland_socket), "QT_QPA_PLATFORM": "wayland"}
        with owned(["/usr/bin/dbus-daemon", "--nofork", "--nopidfile", "--config-file=" + str(conf)],
                   env, retired, "bus") as daemon:
            before_peer = wait(lambda: peer(bus, daemon.pid) if bus.exists() else None, (daemon,), 5, "private bus")
            with owned(["/usr/lib/at-spi2-registryd"], env, retired, "registry") as registry:
                def registry_ready():
                    owner = bus_pid(address, REGISTRY, env)
                    need(owner is None or owner == registry.pid, "AT-SPI registry is not the owned process")
                    return owner

                wait(registry_ready, (daemon, registry), 5, "owned AT-SPI registry")
                with owned([str(args.widget), token], env, retired, "widget", stdin=subprocess.PIPE) as client:
                    def observe(phase):
                        result = command([str(args.observer), str(client.pid), token, phase], env)
                        if result.returncode == 75 and not result.stdout:
                            return None
                        need(result.returncode == 0,
                             "AT-SPI observer failed: " + result.stderr[:256].decode("utf-8", "replace").strip())
                        row = snapshot(result.stdout, client.pid, token, phase)
                        need(bus_pid(address, row["bus"], env) == client.pid, "D-Bus owner PID differs from observed Qt client")
                        return row

                    live = (daemon, registry, client)
                    before = wait(lambda: observe("before"), live, 12, "initial focus")
                    before_ns = time.monotonic_ns()
                    client.stdin.write(b"T")
                    client.stdin.flush()
                    action_ns = time.monotonic_ns()
                    after = wait(lambda: observe("after"), live, 12, "target focus")
                    after_ns = time.monotonic_ns()
                    transition(before, after)
                    need(peer(bus, daemon.pid) == before_peer and registry_ready() == registry.pid
                         and peer(args.wayland_socket, args.compositor_pid) == compositor,
                         "Owned session identity changed")
                    client.stdin.write(b"Q")
                    client.stdin.flush()
                    need(client.wait(timeout=3) == 0 and daemon.poll() is None and registry.poll() is None,
                         "Qt widget or its owned bus did not reach the expected terminal state")
    need(not runtime.exists(), "Private session directory survived retirement")
    need(bins == {name: executable(path) for name, path in (("widget", args.widget), ("observer", args.observer))},
         "Fixture bytes changed during the diagnostic")
    return {"kind": "QT629_ATSPI_BRIDGE_DIAGNOSTIC_V1", "status": "PASS_ATSPI_BRIDGE_ONLY",
            "guest_nonce": args.guest_nonce, "token": token, "uid": USER, "qt_version": "6.12.0",
            "compositor": compositor, "private_bus": before_peer, "binaries": bins,
            "before": before, "after": after, "focus_action": "widget-stdin-T",
            "monotonic_ns": [before_ns, action_ns, after_ns], "retired": retired}


def cancelled(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-nonce", required=True)
    parser.add_argument("--compositor-pid", type=int, required=True)
    for name in ("wayland-socket", "widget", "observer"):
        parser.add_argument("--" + name, type=Path, required=True)
    previous = signal.signal(signal.SIGTERM, cancelled)
    try:
        print(json.dumps(run(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Qt AT-SPI diagnostic refused: {error}\n")
    except KeyboardInterrupt:
        parser.exit(1, "Qt AT-SPI diagnostic interrupted\n")
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    main()
