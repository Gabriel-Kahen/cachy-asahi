#!/usr/bin/python3 -I
# SPDX-License-Identifier: MIT
"""Installed disposable guest entry for the NetworkManager and PipeWire service selection."""

from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import resource
from runpy import run_path
import signal
import stat
import subprocess
import tempfile
import time
from types import SimpleNamespace
from uuid import UUID

KIND = "ASAHI629_DESKTOP_SERVICES_V1"
TOKEN = "cachy_asahi_glib_desktop_services"
INPUT = Path("/inputs")
RESULT = Path("/run/asahi629-desktop-result")
CGROUP = "/system.slice/asahi629-glib-desktop-services.service"
LANE = "source/scripts/integration/asahi629_glib_desktop_matrix/"
MASKS = ("asahi629-glib-recovery.service", "NetworkManager.service", "NetworkManager-wait-online.service")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
EARLY = {
    "/usr/bin/mount": (133336, "341d84e5f5a117475a2ff02acd24c968d40037460d5c01ab00f2a960dff1ed46"),
    "/usr/bin/umount": (133336, "b2399e51f6bc27be64ad94476153a53df216eea484bd2fca80ea5a9998b6fe9c"),
}
MAX_OUTPUT = 128 << 10
PW_MAX_FILE = 1 << 20


def need(ok, message):
    if not ok:
        raise ValueError(message)


def serial_marker(message):
    fd = os.open("/dev/console", os.O_WRONLY | os.O_NOCTTY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "wb", buffering=0) as stream:
        node = os.fstat(stream.fileno())
        need(stat.S_ISCHR(node.st_mode) and (os.major(node.st_rdev), os.minor(node.st_rdev)) == (5, 1),
             "Unexpected guest console device")
        wire = b"\n" + message + b"\n"
        need(stream.write(wire) == len(wire), "Incomplete guest console marker")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read(path, cap):
    need(path.resolve(strict=True) == path, f"Noncanonical selected file {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        row = os.fstat(fd)
        need(stat.S_ISREG(row.st_mode) and row.st_nlink == 1 and 0 <= row.st_size <= cap,
             f"Selected file outside envelope {path}")
        raw = stream.read(row.st_size + 1)
        current = path.lstat()
        need(len(raw) == row.st_size and (row.st_ino, row.st_dev, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
             == (current.st_ino, current.st_dev, current.st_size, current.st_mtime_ns, current.st_ctime_ns),
             f"Selected file changed {path}")
    return raw


def boot_values(words):
    fields = {}
    for name, regex in (("cachy_asahi_glib_desktop", r"[0-9a-f]{32}"), (TOKEN, r"[0-9a-f]{64}")):
        found = [word.split("=", 1)[-1] for word in words if word.split("=", 1)[0] == name]
        need(len(found) == 1 and re.fullmatch(regex, found[0]), "Missing or repeated service boot selector")
        fields[name] = found[0]
    required = {"root=/dev/vda", "rootfstype=ext4", "rw", "fstab=no", "init=/usr/lib/systemd/systemd",
                "systemd.unit=multi-user.target"}
    need(all(words.count(value) == 1 for value in required) and "ro" not in words
         and not any(word.startswith("asahi629_glib_nonce=") for word in words)
         and sorted(word for word in words if word.startswith("systemd.mask="))
         == sorted("systemd.mask=" + name for name in MASKS), "Wrong root or recovery mask boot profile")
    return fields["cachy_asahi_glib_desktop"], fields[TOKEN]


def guard():
    need(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0 and os.getppid() == 1
         and os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
         and {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}
         and os.path.samefile("/proc/1/exe", "/usr/lib/systemd/systemd")
         and Path("/proc/self/cgroup").read_text().splitlines() == ["0::" + CGROUP],
         "Expected offline AArch64/16 KiB installed guest and its dedicated systemd unit")
    words = Path("/proc/cmdline").read_text().split()
    nonce, digest = boot_values(words)
    return nonce, digest, words, Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def early_tools():
    for path, (size, sha) in EARLY.items():
        target = Path(path)
        entry = target.lstat()
        need(entry.st_uid == entry.st_gid == 0 and not entry.st_mode & 0o022
             and pin(read(target, size)) == {"bytes": size, "sha256": sha}, "Wrong mount or umount executable")


def uuid_for(nonce, role):
    return str(UUID(bytes=hashlib.sha256(f"{KIND}:{nonce}:{role}".encode()).digest()[:16]))


def ext4_uuid(block):
    need(len(block) == 1024 and block[56:58] == b"\x53\xef", "Wrong selected media filesystem")
    return str(UUID(bytes=block[104:120]))


def block_device(name, size, uuid, readonly):
    sysdev = Path("/sys/class/block") / name
    source = Path("/dev") / name
    info = source.lstat()
    dev = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
    need(stat.S_ISBLK(info.st_mode) and source.resolve(strict=True) == source
         and not (sysdev / "partition").exists() and (sysdev / "dev").read_text().strip() == dev
         and int((sysdev / "size").read_text()) * 512 == size
         and (sysdev / "ro").read_text().strip() == str(int(readonly)), "Wrong selected virtio block identity")
    with source.open("rb", buffering=0) as stream:
        need(os.fstat(stream.fileno()).st_rdev == info.st_rdev
             and ext4_uuid(os.pread(stream.fileno(), 1024, 1024)) == uuid, "Wrong selected media UUID")
    return source, dev


def mount_rows(where):
    return [row for row in (line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines())
            if row[4] == str(where)]


def mounted(where, identity, options):
    source, dev = identity
    rows = mount_rows(where)
    need(len(rows) == 1, f"Expected one mount at {where}")
    row = rows[0]
    fstype, device, _opts = row[row.index("-") + 1:]
    need(row[2:4] == [dev, "/"] and fstype == "ext4"
         and device in ({str(source), "/dev/root"} if where == Path("/") else {str(source)})
         and options <= set(row[5].split(",")), f"Unexpected ext4 source or flags at {where}")


def command(argv, timeout=8, *, cooperative=False):
    with tempfile.TemporaryFile(dir="/run") as output, tempfile.TemporaryFile(dir="/run") as errors:
        process = subprocess.Popen(argv, env=ENV, stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                                   start_new_session=True)
        try:
            process.wait(timeout=timeout)
        except BaseException:
            if process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM if cooperative else signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            raise
        output.seek(0)
        errors.seek(0)
        body, err = output.read(MAX_OUTPUT + 1), errors.read(MAX_OUTPUT + 1)
        need(len(body) < MAX_OUTPUT and len(err) < MAX_OUTPUT, "Guest command exceeded its evidence envelope")
    return process.returncode, body, err


def ok(argv, timeout=8):
    code, body, errors = command(argv, timeout)
    need(code == 0, f"{Path(argv[0]).name} failed: {errors[:192]!r}")
    return body


@contextmanager
def media(where, identity, readonly):
    need(not mount_rows(where) and not os.path.lexists(where) and where.parent.resolve(strict=True) == where.parent,
         "Selected mount point is not fresh")
    where.mkdir(mode=0o755 if readonly else 0o700)
    options = {"ro" if readonly else "rw", "nodev", "nosuid", "noexec"}
    try:
        flags = sorted(options | ({"noload"} if readonly else set()))
        ok(["/usr/bin/mount", "--internal-only", "--no-mtab", "-t", "ext4", "-o", ",".join(flags),
            str(identity[0]), str(where)])
        mounted(where, identity, options)
        node = where.lstat()
        need(node.st_uid == node.st_gid == 0 and not node.st_mode & 0o022
             and (not readonly or node.st_mode & 0o005 == 0o005), "Wrong selected ext4 root permissions")
        yield
    finally:
        if mount_rows(where):
            # The guest never unmounts an unrelated or stacked mount.
            mounted(where, identity, options)
            ok(["/usr/bin/umount", "--internal-only", "--no-mtab", str(where)])
        need(not mount_rows(where), "Selected media did not detach")
        where.rmdir()


def verify_tree(selection):
    files = selection["guest_inputs"]
    need(len(files) == 10 and sum(item["bytes"] for item in files.values()) <= 256 << 10, "Wrong guest capsule size")
    allowed = set(files) | {"service.binding.json", "service-selection.json", LANE + "service_protocol.py"}
    found = set()
    dirs = 0
    for origin, children, leaves in os.walk(INPUT, followlinks=False):
        directory = Path(origin)
        dirs += 1
        need(dirs <= 32 and len(children) + len(leaves) <= 32 and directory.resolve(strict=True) == directory,
             "Unexpected input media directory")
        for child in children:
            path = directory / child
            relative = str(path.relative_to(INPUT))
            need(not path.is_symlink() and
                 (relative == "lost+found" or any(name.startswith(relative + "/") for name in allowed)),
                 "Unexpected input media subdirectory")
        for leaf in leaves:
            relative = str((directory / leaf).relative_to(INPUT))
            need(relative in allowed and relative not in found, "Unexpected input media file")
            found.add(relative)
    need(found == allowed, "Input media is missing a selected file")
    for name, expected in files.items():
        path = Path(name)
        need(not path.is_absolute() and all(part not in ("", ".", "..") for part in name.split("/"))
             and pin(read(INPUT / path, 128 << 10)) == expected, f"Selected staged input differs: {name}")


def launchers(selection):
    rows = selection["launcher_executables"]
    need(set(rows) == {"/usr/bin/unshare", "/usr/bin/setpriv", "/usr/bin/systemctl", "/usr/bin/python3.14"}
         and Path("/usr/bin/python3").is_symlink() and os.readlink("/usr/bin/python3") == "python3.14",
         "Wrong launcher set or Python symlink")
    for path, ref in rows.items():
        node = Path(path).lstat()
        need(node.st_uid == node.st_gid == 0 and node.st_mode & 0o111 and not node.st_mode & 0o6022
             and pin(read(Path(path), 1 << 20)) == ref["pin"], f"Selected launcher executable differs: {path}")


def platform(root, expected, initramfs):
    output, total = {}, 0
    todo = ["boot", "etc/fstab", "etc/crypttab"]
    need((root / "etc").resolve(strict=True) == root / "etc", "Protected configuration parent changed")
    while todo:
        name = todo.pop()
        path = root / name
        need(name in expected and len(output) < 362, "Unexpected protected entry")
        try:
            info = path.lstat()
        except FileNotFoundError:
            output[name] = None
            continue
        attrs = dict(uid=info.st_uid, gid=info.st_gid, links=info.st_nlink, mode=stat.S_IMODE(info.st_mode))
        if stat.S_ISDIR(info.st_mode):
            output[name] = attrs | {"type": "directory"}
            for leaf in path.iterdir():
                need(len(todo) < 362, "Protected directory exceeded the entry bound")
                todo.append(f"{name}/{leaf.name}")
        elif stat.S_ISLNK(info.st_mode):
            output[name] = attrs | {"type": "link", "target": os.readlink(path)}
        else:
            total += info.st_size
            need(stat.S_ISREG(info.st_mode) and total <= 512 << 20, "Protected file exceeded the byte bound")
            content = pin(read(path, 64 << 20))
            output[name] = attrs | {"type": "file", "pin": content}
            if name == "boot/initramfs-linux-asahi.img":
                need(attrs | {"pin": content, "mtime_ns": info.st_mtime_ns} == initramfs
                     and not os.listxattr(path, follow_symlinks=False), "Protected initramfs metadata differs")
    need(output == expected, "Protected platform changed in the installed guest")
    return output


def write(where, body):
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    with os.fdopen(os.open(where, flags, 0o600), "wb") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())


def no_children():
    rows = Path("/sys/fs/cgroup" + CGROUP + "/cgroup.procs").read_text().split()
    need(rows == [str(os.getpid())], "A collector left a process in the dedicated guest cgroup")


def mask_checks(names):
    statuses = {}
    for name in names:
        state = ok(["/usr/bin/systemctl", "show", "--property=LoadState", "--value", name])
        active = ok(["/usr/bin/systemctl", "show", "--property=ActiveState", "--value", name])
        need(state == b"masked\n" and active == b"inactive\n", f"Selected installed unit is not masked and inactive: {name}")
        statuses[name] = {"load": "masked", "active": "inactive"}
    return statuses


def serve():
    nonce, digest, words, boot_id = guard()
    early_tools()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # The PipeWire collector can raise its soft limit for shared-memory files.
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT, PW_MAX_FILE))
    root = block_device("vda", 16 << 30, "725346d2-f127-47bc-b464-9dd46155e8d6", False)
    mounted(Path("/"), root, {"rw"})
    end = time.monotonic() + 15
    while not all(Path(f"/dev/{name}").is_block_device() for name in ("vdb", "vdc")):
        need(time.monotonic() < end, "Guest media did not appear")
        time.sleep(0.1)
    inputs = block_device("vdb", 16 << 20, uuid_for(nonce, "input"), True)
    results = block_device("vdc", 64 << 20, uuid_for(nonce, "result"), False)
    with ExitStack() as stack:
        stack.enter_context(media(INPUT, inputs, True))
        binding_data = read(INPUT / "service.binding.json", 4096)
        need(pin(binding_data)["sha256"] == digest, "Mounted binding does not match the boot selector")
        binding = json.loads(binding_data)
        need(pin(read(Path(__file__), 64 << 10)) == binding["entry"], "Installed guest entry bytes differ")
        selection_data = read(INPUT / "service-selection.json", 32 << 10)
        need(pin(selection_data) == binding["selection"], "Mounted predecessor selection differs")
        selection = json.loads(selection_data)
        verify_tree(selection)
        protocol = INPUT / LANE / "service_protocol.py"
        need(pin(read(protocol, 64 << 10)) == binding["protocol"], "Mounted service protocol differs")
        P = SimpleNamespace(**run_path(str(protocol)))
        P.need(P.canonical(binding_data) == binding and P.canonical(selection_data) == selection
               and P.selected(binding, selection, selection_data) == nonce
               and P.cmdline(selection, binding_data).split() == words, "Mounted binding or exact boot argv differs")
        run = P.run_context(selection, boot_id)
        launchers(selection)
        statuses = mask_checks(MASKS)
        candidate = read(INPUT / "candidate.lock", 16 << 10)
        packages = P.C.candidate(candidate)
        expected = P.canonical(read(INPUT / "platform.lock.json", 128 << 10))
        stack.enter_context(media(RESULT, results, False))
        lost = RESULT / "lost+found"
        need({p.name for p in RESULT.iterdir()} == {"lost+found"} and lost.is_dir()
             and not lost.is_symlink() and not any(lost.iterdir()), "Result media is not fresh")
        pins = {}

        def export(name, data):
            write(RESULT / name, data)
            pins[name] = pin(data)

        def snapshot(phase):
            current = ok(["/usr/bin/pacman", "--config", "/dev/null", "-Q"])
            need(current == candidate, "Installed inventory differs from the sealed candidate")
            export(phase + ".lock", current)
            export(phase + "-platform.json", P.encode(platform(Path("/"), expected, binding["initramfs"])))

        checked_pacman = read(Path("/usr/bin/pacman"), 1 << 20)
        need(pin(checked_pacman) == selection["helper_executables"]["/usr/bin/pacman"], "Installed pacman bytes differ")
        no_children()
        snapshot("before")
        for role in P.ROLE_NAMES:
            spec = P.profile(selection, role)
            code, body, errors = command(spec["argv"], 100, cooperative=True)
            if body:
                export(spec["stdout"], body)
            need(code == 0 and not errors, f"{role} collector held: {errors[:192]!r}")
            P.check_role(role, body, run, selection, packages)
            no_children()
        snapshot("after")
        need(mask_checks(MASKS) == statuses and set(pins) == set(P.RESULT_DATA), "Output or mask changed")
        no_children()
        time.sleep(0.05)
        no_children()
        report = P.encode({"kind": P.KIND, "status": "PASS_SERVICE_COLLECTION", "run": run, "binding": pin(binding_data),
                           "result_uuid": P.media_uuid(nonce, "result"), "input_uuid": P.media_uuid(nonce, "input"),
                           "files": pins, "masked_units": statuses, "cgroup_quiet_twice": True})
        write(RESULT / "guest.json", report)
        parent = os.open(RESULT, os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    need(not mount_rows(INPUT) and not mount_rows(RESULT), "Guest media survived retirement")
    serial_marker(P.marker(run, binding_data, report))
    os.execve("/usr/bin/systemctl", ["/usr/bin/systemctl", "--no-block", "poweroff"], ENV)


def main():
    def stop(_number, _frame):
        raise KeyboardInterrupt
    os.umask(0o022)
    signal.signal(signal.SIGTERM, stop)
    try:
        serve()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        print(f"{KIND} HOLD {str(error)[:400]}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
