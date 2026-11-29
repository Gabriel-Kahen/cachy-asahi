# SPDX-License-Identifier: MIT
"""Observe the FUSE and Documents prerequisites in an explicitly selected guest."""

import argparse
import json
import os
from pathlib import Path
import re
from runpy import run_path
import stat
import subprocess
import sys
from types import SimpleNamespace


ATSPI = SimpleNamespace(**run_path(str(Path(__file__).resolve().parents[1] / "qt629_atspi_probe/run.py")))
need = ATSPI.need
MARKER = "cachy_asahi_qt629_fuse_probe=1"
FUSE = Path("/dev/fuse")
FUSE_SYSFS = Path("/sys/devices/virtual/misc/fuse")
FUSE_DEVICE = (10, 229)
DOCUMENTS = "org.freedesktop.portal.Documents"
DOCUMENTS_PATH = "/org/freedesktop/portal/documents"
DOCUMENTS_EXEC = Path("/usr/lib/xdg-document-portal")
DOCUMENTS_PIN = {"bytes": 396192, "sha256": "294151a7747abadfc90e4df863669569d986f21bb6cf548743a8c456ff7b8ef8"}
RUNTIME = re.compile(r"/tmp/qtc-[a-z0-9_]{8}")


def read(path, cap):
    with path.open("rb") as stream:
        body = stream.read(cap + 1)
    need(0 < len(body) <= cap, "Empty or oversized guest observation")
    return body


def selected_boot(nonce):
    tokens = read(Path("/proc/cmdline"), 4096).decode("ascii").split()
    for expected in (MARKER, "cachy_overlay583_nonce=" + nonce):
        key = expected.partition("=")[0]
        need([word for word in tokens if word.partition("=")[0] == key] == [expected],
             "Expected the exact guest FUSE probe boot selection")
    need(ATSPI.NONCE.fullmatch(nonce) and os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
         and {path.name for path in Path("/sys/class/net").iterdir()} == {"lo"},
         "Expected the selected offline AArch64 16 KiB guest")


def mount_at(raw, target):
    fields = [line.split() for line in raw.decode("ascii").splitlines()]
    selected = [row for row in fields if len(row) > 5 and row[4] == str(target)]
    need(len(selected) == 1, "Expected exactly one mount at the selected path")
    left, right = " ".join(selected[0]).split(" - ", 1)
    mount_id, _, device, root, point, options, *_ = left.split()
    filesystem, source, super_options = right.split()
    need(re.fullmatch("[1-9][0-9]{0,19}", mount_id) and re.fullmatch("[0-9]+:[0-9]+", device),
         "Invalid kernel mount identity")
    return {
        "id": int(mount_id), "device": device, "root": root, "point": point, "filesystem": filesystem,
        "source": source, "options": set(options.split(",")), "super_options": set(super_options.split(",")),
    }


def fuse_device():
    raw = read(Path("/proc/self/mountinfo"), 128 << 10)
    dev, sysfs = (mount_at(raw, path) for path in ("/dev", "/sys"))
    need(dev["filesystem"] == "devtmpfs" and dev["root"] == "/" and "nodev" not in dev["options"]
         and sysfs["filesystem"] == "sysfs" and sysfs["root"] == "/" and "ro" in sysfs["options"],
         "Expected the selected guest device mount and read-only sysfs")
    need(b"nodev\tfuse" in read(Path("/proc/filesystems"), 4096).splitlines(),
         "Guest kernel lacks the FUSE filesystem")
    for link in (Path("/sys/class/misc/fuse"), Path("/sys/dev/char/10:229")):
        need(link.is_symlink() and link.resolve(strict=True) == FUSE_SYSFS, "FUSE sysfs device differs")
    need(read(FUSE_SYSFS / "dev", 64) == b"10:229\n", "Unexpected kernel FUSE device number")

    def matches(info):
        return stat.S_ISCHR(info.st_mode) and (os.major(info.st_rdev), os.minor(info.st_rdev)) == FUSE_DEVICE

    before = FUSE.lstat()
    need(FUSE.resolve(strict=True) == FUSE and matches(before), "Expected the real guest FUSE character node")
    fd = os.open(FUSE, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        need(matches(opened) and ATSPI.identity(before) == ATSPI.identity(opened) == ATSPI.identity(FUSE.lstat()),
             "Guest FUSE node changed when opened")
    finally:
        os.close(fd)
    return {"device": "10:229", "device_filesystem": "devtmpfs", "kernel_filesystem": "fuse"}


def process(pid, supervisor, executable):
    root = Path("/proc") / str(pid)
    raw = read(root / "stat", 4096)
    fields = raw.rpartition(b") ")[2].split()
    need(raw.startswith(f"{pid} (".encode()) and len(fields) > 19 and fields[0] not in (b"Z", b"X", b"x")
         and tuple(map(int, fields[1:4])) == (supervisor, pid, pid) and int(fields[19]) > 0,
         "Documents process does not belong to the selected supervisor and session")
    status = dict(line.split(b":", 1) for line in read(root / "status", 8192).splitlines())
    for key in (b"Uid", b"Gid"):
        need(status.get(key, b"").split() == [str(ATSPI.USER).encode()] * 4,
             "Documents process is not the selected user")
    exe = (root / "exe").stat()
    namespace = (root / "ns/mnt").stat()
    ours = Path("/proc/self/ns/mnt").stat()
    need(ATSPI.identity(exe) == executable and os.path.samestat(namespace, ours),
         "Documents executable or mount namespace differs")
    return {"pid": pid, "supervisor_pid": supervisor, "start_ticks": int(fields[19]), "mount_namespace": namespace.st_ino}


def bus_call(address, destination, path, interface, method, *args):
    result = ATSPI.command(["/usr/bin/busctl", "--address=" + address, "--auto-start=no", "--timeout=2s",
                            "call", destination, path, interface, method, *args], ATSPI.ENV, seconds=4)
    need(result.returncode == 0, "Private bus call did not complete: " + method)
    return result.stdout


def documents_owner(address):
    reply = bus_call(address, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                     "GetNameOwner", "s", DOCUMENTS)
    match = re.fullmatch(rb's "(:[0-9]{1,10}\.[0-9]{1,10})"\n', reply)
    need(match, "Unexpected private Documents owner reply")
    return match[1].decode("ascii")


def mountpoint_reply(reply, point):
    expected = os.fsencode(point) + b"\0"
    encoded = " ".join(("ay", str(len(expected)), *(str(byte) for byte in expected))) + "\n"
    need(reply == encoded.encode("ascii"), "Documents mountpoint differs from the selected private path")


def document_mount(raw, point):
    mounted = mount_at(raw, point)
    super_options = mounted["super_options"]
    owner = str(ATSPI.USER)
    need(mounted["root"] == "/" and mounted["filesystem"] == "fuse.portal" and mounted["source"] == "portal"
         and {"rw", "nosuid", "nodev"} <= mounted["options"] and "allow_other" not in super_options
         and {s for s in super_options if s.startswith(("user_id=", "group_id="))}
         == {"user_id=" + owner, "group_id=" + owner},
         "Expected the private ordinary-user fuse.portal mount")
    return {key: mounted[key] for key in ("id", "device", "point", "filesystem")}


def documents(nonce, runtime, bus_pid, pid, supervisor):
    selected_boot(nonce)
    ATSPI.guest(nonce)
    need(len({bus_pid, pid, supervisor}) == 3 and all(1 < p < 1 << 31 for p in (bus_pid, pid, supervisor)),
         "Expected distinct selected bus, Documents and supervisor process identities")
    need(RUNTIME.fullmatch(str(runtime)) and runtime.resolve(strict=True) == runtime,
         "Expected the exact private ScreenCast runtime directory")
    before = runtime.lstat()
    need(stat.S_ISDIR(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o700
         and before.st_uid == before.st_gid == ATSPI.USER, "Expected an ordinary-user private runtime directory")
    endpoint = runtime / "bus"
    address = "unix:path=" + str(endpoint)
    peer = ATSPI.peer(endpoint, bus_pid)
    executable = ATSPI.identity(DOCUMENTS_EXEC.stat())
    need(ATSPI.executable(DOCUMENTS_EXEC) == DOCUMENTS_PIN, "Selected ALARM Documents executable differs")
    owner = documents_owner(address)
    first = process(pid, supervisor, executable)
    need(ATSPI.bus_pid(address, owner, ATSPI.ENV) == pid, "Private Documents owner PID differs")
    point = runtime / "doc"
    mountpoint_reply(bus_call(address, owner, DOCUMENTS_PATH, DOCUMENTS, "GetMountPoint"), point)
    mounted = document_mount(read(Path("/proc/self/mountinfo"), 128 << 10), point)
    need(process(pid, supervisor, executable) == first and documents_owner(address) == owner
         and ATSPI.peer(endpoint, bus_pid) == peer and os.path.samestat(before, runtime.lstat())
         and ATSPI.identity(DOCUMENTS_EXEC.stat()) == executable
         and document_mount(read(Path("/proc/self/mountinfo"), 128 << 10), point) == mounted,
         "Private Documents process, owner or runtime changed during observation")
    return {"status": "PASS_DOCUMENTS_FUSE_READINESS_ONLY", "nonce": nonce, "documents": first | {"owner": owner},
            "mount": mounted, "retirement": "NOT RUN", "screencast": "NOT RUN", "physical_m2": "NOT RUN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nonce", required=True)
    commands = parser.add_subparsers(dest="check", required=True)
    commands.add_parser("device")
    mounted = commands.add_parser("documents")
    mounted.add_argument("--runtime", type=Path, required=True)
    for name in ("bus-pid", "documents-pid", "supervisor-pid"):
        mounted.add_argument("--" + name, type=int, required=True)
    args = parser.parse_args()
    try:
        if args.check == "documents":
            result = documents(args.nonce, args.runtime, args.bus_pid, args.documents_pid, args.supervisor_pid)
        else:
            selected_boot(args.nonce)
            need(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0,
                 "Device observation requires the selected guest root")
            result = {"status": "PASS_GUEST_FUSE_DEVICE_ONLY", "nonce": args.nonce, "fuse": fuse_device(),
                      "documents": "NOT RUN", "retirement": "NOT RUN", "physical_m2": "NOT RUN"}
    except (OSError, UnicodeError, subprocess.SubprocessError):
        parser.exit(1, "Owned FUSE prerequisite held on guest device, process or bus I/O\n")
    except ValueError as error:
        parser.exit(1, "Owned FUSE prerequisite held: " + str(error) + "\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
