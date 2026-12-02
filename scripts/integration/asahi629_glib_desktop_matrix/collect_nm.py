#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Collect one owned NetworkManager checkpoint in a selected installed guest."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import resource
from runpy import run_path
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
C = SimpleNamespace(**run_path(str(HERE / "checkpoint.py")))
A = SimpleNamespace(**run_path(str(HERE.parent / "qt629_atspi_probe/run.py")))
V = SimpleNamespace(**run_path(str(HERE.parents[1] / "virtual/common.py")))
PROC = Path("/proc")
KIND = "ASAHI629_NM_COLLECTOR_V1"
BOOT_SWITCH = "cachy_asahi_glib_desktop"
BIND_SWITCH = "cachy_asahi_glib_desktop_binding"
HELPERS = C.NM_HELPERS
MOUNTS = ("/run", "/etc/NetworkManager", "/var/lib/NetworkManager")
DBUS = "org.freedesktop.DBus"
NM = "org.freedesktop.NetworkManager"
NM_PATH = "/org/freedesktop/NetworkManager"
MAX_LOG = 32 << 10
CONFIG = """[main]
plugins=keyfile
no-auto-default=*
dns=none
rc-manager=unmanaged
hostname-mode=none

[device-all]
match-device=*
managed=0

[connectivity]
enabled=false
"""


def binding(raw, cmdline):
    row = C.decode(raw)
    C.need(set(row) == {"kind", "nonce", "source_revision", "sealed_root_sha256", "helpers"}
           and row["kind"] == KIND and C.matches(row["nonce"], r"[0-9a-f]{32}")
           and C.matches(row["source_revision"], r"[0-9a-f]{40}")
           and C.matches(row["sealed_root_sha256"], r"[0-9a-f]{64}")
           and set(row["helpers"]) == HELPERS, "Invalid selected NetworkManager binding")
    C.need(all(C.executable_pin(expected) for expected in row["helpers"].values()),
           "Invalid executable pin in NetworkManager binding")
    for key, value in ((BOOT_SWITCH, row["nonce"]), (BIND_SWITCH, C.pin(raw)["sha256"])):
        C.need([arg for arg in cmdline.split() if arg.split("=", 1)[0] == key] == [key + "=" + value],
               "Kernel command line does not select the NetworkManager binding")
    return row


def guest(raw):
    C.need(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
           and os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
           and (PROC / "1/exe").resolve(strict=True) == Path("/usr/lib/systemd/systemd"),
           "Expected root in the selected installed AArch64/16 KiB guest")
    selected = binding(raw, (PROC / "cmdline").read_text())
    boot_id = (PROC / "sys/kernel/random/boot_id").read_text().strip()
    C.need(C.matches(boot_id, r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"), "Invalid live boot ID")
    for namespace in ("mnt", "net"):
        C.need(os.readlink(PROC / "self/ns" / namespace) != os.readlink(PROC / "1/ns" / namespace),
               "Expected a private mount and network namespace separate from installed PID 1")
    C.need(kernel_interfaces() == ["lo"], "Expected only loopback in the private network namespace")
    run = {key: selected[key] for key in ("nonce", "source_revision", "sealed_root_sha256")}
    return run | {"machine": "aarch64", "page_size": 16384, "boot_id": boot_id}, selected["helpers"]


def kernel_interfaces():
    return sorted(name for _, name in socket.if_nameindex())


def executable(path, expected):
    C.need(path.resolve(strict=True) == path, f"Noncanonical executable: {path}")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as stream:
        info = os.fstat(stream.fileno())
        mode = stat.S_IMODE(info.st_mode)
        allowed_setuid = 0o4000 if path == Path("/usr/bin/mount") else 0
        C.need(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
               and mode & 0o111 and not mode & (0o6022 ^ allowed_setuid) and info.st_size == expected["bytes"],
               f"Unusable pinned executable: {path}")
        data = stream.read(info.st_size + 1)
        actual = C.pin(data)
        C.need(data[:4] == b"\x7fELF" and actual == expected
               and A.identity(info) == A.identity(os.fstat(stream.fileno())) == A.identity(path.lstat()),
               f"Executable digest differs: {path}")
    return actual


def command(argv, env=A.ENV, *, limit=4096):
    result = V.bounded(argv, env=env, timeout=5, limit=limit)
    C.need(result["error"] is None and result["returncode"] == 0,
           f"Command held: {Path(argv[0]).name} {argv[-1]}: {result['stderr'][:256]}")
    return result["stdout"]


def inventory(expected):
    stdout = command(["/usr/bin/pacman", "--config", "/dev/null", "-Q"], limit=16 << 10)
    actual = stdout.encode("ascii")
    C.need(actual == expected, "Installed full inventory differs from the 629-row candidate lock")
    return C.pin(actual)


def private_mounts():
    raw = (PROC / "self/mountinfo").read_text()
    for line in raw.splitlines():
        optional = line.split(" - ", 1)[0].split()[6:]
        C.need(not any(tag.startswith(("shared:", "master:", "propagate_from:")) for tag in optional),
               "Mount propagation must be private")
    mounts = V.mounts(raw)
    C.need(mounts["/"]["type"] == "ext4" and
           not any(path.startswith(("/usr/", "/etc/", "/var/")) or path in ("/usr", "/etc", "/var")
                   for path in mounts), "Expected an installed ext4 root without system submounts")
    for name in MOUNTS:
        path = Path(name)
        C.need(path.is_dir() and path.resolve(strict=True) == path, f"Missing installed mount target: {name}")

    mount = ["/usr/bin/mount", "--internal-only", "--no-mtab"]
    command([*mount, "-o", "remount,bind,ro", "/"])
    for name in MOUNTS:
        command([*mount, "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev,noexec,size=4m", "tmpfs", name])
    current = V.mounts((PROC / "self/mountinfo").read_text())
    C.need("ro" in current["/"]["flags"] and
           all(current[name]["type"] == "tmpfs"
               and {"rw", "nosuid", "nodev", "noexec"} <= set(current[name]["flags"]) for name in MOUNTS),
           "Private state mounts or read-only installed root differ")


def peer(path, pid):
    info = path.lstat()
    C.need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid(), "Private D-Bus socket owner differs")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(1)
        channel.connect(str(path))
        actual = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    C.need(actual == (pid, os.geteuid(), os.getegid()) and A.identity(info) == A.identity(path.lstat()),
           "Private D-Bus socket peer or inode differs")
    return pid


def bus_value(raw, signature, *, scalar=False):
    row = C.decode(raw)
    expected = f"Unexpected D-Bus {signature} reply"
    C.need(type(row) is dict and set(row) == {"type", "data"} and row["type"] == signature, expected)
    data = row["data"]
    if scalar:
        C.need(signature == "s" and isinstance(data, str), expected)
        return data
    C.need(type(data) is list and len(data) == 1, expected)
    return data[0]


def bus_config(path):
    return A.BUS_CONFIG.replace("<type>session</type>", "<type>system</type>").format(socket=path)


def wait(check, processes, seconds, stage):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        C.need(all(V.terminal(process) is None for process in processes), "Owned service exited during " + stage)
        value = check()
        if value is not None and time.monotonic() <= deadline:
            return value
        time.sleep(0.1)
    raise ValueError("Timed out waiting for " + stage)


@contextmanager
def service(argv, env, retired, role, log, *, stdin=subprocess.DEVNULL, stdout=None, after_term=None):
    process = None
    try:
        with V.registered_spawn():
            process = subprocess.Popen(argv, env=env, stdin=stdin, stdout=log if stdout is None else stdout, stderr=log,
                                       start_new_session=True)
        yield process
    finally:
        if process is not None:
            with V.registered_spawn():
                # Keep the leader unreaped through the last mutating group signal.
                requested = V.terminal(process) is None and A.group_signal(process.pid, signal.SIGTERM)
                try:
                    if after_term is not None:
                        after_term()
                finally:
                    try:
                        V.await_terminal(process, time.monotonic() + 3)
                    except V.Refused:
                        V.reap(process, verify_absence=True)
                        raise ValueError("Owned service required forced retirement: " + role) from None
                    process.wait()
                    for _ in range(2):
                        C.need(not A.group_signal(process.pid, 0), "Owned service group survived: " + role)
                        time.sleep(0.05)
                retired[role] = {"pid": process.pid, "exit": process.returncode, "group_absent_twice": True,
                                 "term_requested": requested}


def observe(work, row):
    path = work / "bus"
    address = "unix:path=" + str(path)
    env = A.ENV | {"HOME": str(work), "XDG_CONFIG_HOME": str(work),
                   "XDG_RUNTIME_DIR": str(work), "DBUS_SYSTEM_BUS_ADDRESS": address}
    busconf, nmconf, empty = (work / name for name in ("bus.conf", "nm.conf", "empty"))
    busconf.write_text(bus_config(path))
    nmconf.write_text(CONFIG)
    empty.mkdir()
    retired = row["retired"] = {}
    transcript = row["commands"] = []
    logs = row["service_logs"] = {}

    def record(argv):
        text = command(argv, env)
        transcript.append({"argv": argv, "stdout": text})
        return text

    def query(operation, signature, *args):
        raw = record(["/usr/bin/busctl", "--address=" + address, "--json=short", "--auto-start=no",
                      "--timeout=2s", operation, *args])
        return bus_value(raw, signature, scalar=operation == "get-property")

    def dbus(method, signature, name):
        return query("call", signature, DBUS, "/org/freedesktop/DBus", DBUS, method, "s", name)

    def device_path():
        devices = query("call", "ao", NM, NM_PATH, NM, "GetDevices")
        if devices == []:
            return None
        C.need(type(devices) is list and len(devices) == 1
               and C.matches(devices[0], NM_PATH + r"/Devices/[1-9][0-9]*"), "Expected one NM device path")
        return devices[0]

    def owner():
        name = dbus("GetNameOwner", "s", NM)
        C.need(C.matches(name, r":[0-9]+\.[0-9]+"), "NetworkManager bus owner is not a unique name")
        return {"unique_name": name, "pid": dbus("GetConnectionUnixProcessID", "u", name)}

    with (work / "dbus.log").open("xb") as bus_log, (work / "nm.log").open("xb") as nm_log:
        try:
            with ExitStack() as stack:
                bus = stack.enter_context(service(["/usr/bin/dbus-daemon", "--nofork", "--nopidfile",
                                                    "--config-file=" + str(busconf)],
                                                   env, retired, "dbus", bus_log))
                row["bus_peer_pid"] = wait(lambda: peer(path, bus.pid) if path.exists() else None,
                                             (bus,), 5, "private SYSTEM bus")
                daemon = stack.enter_context(service(["/usr/bin/NetworkManager", "--debug", "--no-daemon",
                                                       "--config", str(nmconf), "--config-dir", str(empty),
                                                       "--system-config-dir", str(empty),
                                                       "--pid-file", str(work / "nm.pid")],
                                                      env, retired, "daemon", nm_log))
                wait(lambda: True if dbus("NameHasOwner", "b", NM) is True else None,
                       (bus, daemon), 12, "NetworkManager bus name")
                before = row["owner_before"] = owner()
                C.need(before["pid"] == daemon.pid, "NetworkManager is owned by another process")
                version = row["daemon_version"] = query("get-property", "s", NM, NM_PATH, NM, "Version")
                C.need(version == "1.58.1", "Unexpected NetworkManager daemon version")
                device = wait(device_path, (bus, daemon), 8, "NetworkManager loopback object")
                row["dbus_devices"] = {device: query("get-property", "s", NM, device, NM + ".Device", "Interface")}
                nmcli = "/usr/bin/nmcli"
                row.update(
                    nmcli_version=record([nmcli, "--version"]).strip(),
                    nmcli_running=record([nmcli, "-g", "RUNNING", "general"]).strip(),
                    nmcli_devices=record([nmcli, "-t", "-f", "DEVICE,TYPE", "device", "status"]).splitlines(),
                    nmcli_active_devices=record([nmcli, "-t", "-f", "DEVICE", "connection", "show",
                                                "--active"]).splitlines(),
                    kernel_interfaces=kernel_interfaces(),
                    owner_after=owner(),
                )
                peer(path, bus.pid)
                C.need(V.terminal(daemon) is None and V.terminal(bus) is None,
                       "NetworkManager or its private bus exited before observation completed")
        finally:
            for role, log in (("dbus", bus_log), ("daemon", nm_log)):
                with open(log.name, "rb") as capture:
                    logs[role] = capture.read(MAX_LOG).decode("utf-8", "replace")
    row["dbus_socket_removed"] = not path.exists()


def collect(raw, raw_lock, row):
    run, helpers = guest(raw)
    packages = C.candidate(raw_lock)
    expected = C.NM_BINARIES | helpers
    observed = {path: executable(Path(path), pin) for path, pin in expected.items()}
    row.update(run=run, lock=C.CANDIDATE, executables=observed, binding=C.pin(raw),
               packages={name: packages[name] for name in C.NM_PACKAGES}, before=inventory(raw_lock))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_LOG, MAX_LOG))
    private_mounts()
    Path("/run/NetworkManager").mkdir()
    with tempfile.TemporaryDirectory(dir="/run", prefix="glib-nm-") as work:
        observe(Path(work), row)
    row["after"] = inventory(raw_lock)
    C.need(all(executable(Path(path), pin) == pin for path, pin in expected.items())
           and kernel_interfaces() == ["lo"], "Executable or interface scope changed")
    C.networkmanager(row, run, packages)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--candidate-lock", type=Path, required=True)
    args = parser.parse_args()
    row = {"status": "HOLD"}

    def stopped(_sig, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stopped)
    try:
        collect(C.read(args.binding, 4096), C.read(args.candidate_lock, C.CANDIDATE["bytes"]), row)
        row["status"] = "PASS"
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        row["failure"] = str(error)[:512] or type(error).__name__
    print(json.dumps(row, sort_keys=True))
    return 0 if row["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
