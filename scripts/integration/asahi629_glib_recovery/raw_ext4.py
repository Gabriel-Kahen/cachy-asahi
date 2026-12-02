# SPDX-License-Identifier: MIT
"""Build independent, read-only observations of retired Asahi629 raw roots."""

from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import time
from types import SimpleNamespace


ROOT_BYTES = 16 << 30
ROOT_UUID = "725346d2-f127-47bc-b464-9dd46155e8d6"
VERSIONS = {"original": "2.88.3-1", "candidate": "2.90.1-1"}
PKG_COUNTS = (629, 201)
PLATFORM_COUNT = 362
INITRAMFS = "boot/initramfs-linux-asahi.img"
VENDOR_LINKS = {
    "jbigkit": {"libjbig.so": "libjbig.so.2.1", "libjbig85.so": "libjbig85.so.2.1"},
    "libtiff": {"libtiff.so": "libtiff.so.6", "libtiff.so.6": "libtiff.so.6.3.0",
                "libtiffxx.so": "libtiffxx.so.6", "libtiffxx.so.6": "libtiffxx.so.6.3.0"},
    "gtk4": {"libgtk-4.so": "libgtk-4.so.1", "libgtk-4.so.1": "libgtk-4.so.1.2400.1"},
}
CAPTURE = "scripts/integration/jbig_tiff_asahi629/alpm_capture.py"
INPUTS = "scripts/integration/jbig_tiff_asahi629/inputs.py"
DEBUGFS = Path("/usr/bin/debugfs")
E2FSCK = Path("/usr/bin/e2fsck")
PACKET_KIND = "ASAHI629_VENDOR_GLIB2901_COLD_RECOVERY_INPUTS_UNISSUED_V1"
HEX = re.compile(r"[a-f0-9]{64}")
LOCK_NAME = re.compile(r"[A-Za-z0-9_.+@:~-]+")
REGULAR = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
META = re.compile(r"^Inode: ([0-9]+) +Type: ([a-z]+) +Mode: +(0[0-7]{3,4}) +Flags: 0x[0-9a-f]+$", re.M)
IDS = re.compile(r"^User: +([0-9]+) +Group: +([0-9]+)(?: +Project: +[0-9]+)? +Size: ([0-9]+)$", re.M)
LINKS = re.compile(r"^Links: ([0-9]+) +Blockcount: [0-9]+$", re.M)


def need(value, message):
    if not value:
        raise ValueError(message)


def pin(body):
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def absolute(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, f"Noncanonical path: {path}")
    return path


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read(path, expected=None, cap=4 << 20):
    path = absolute(path)
    with os.fdopen(os.open(path, REGULAR), "rb") as source:
        before = os.fstat(source.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= cap,
             f"Unexpected evidence file type, link count or size: {path}")
        body = source.read(before.st_size + 1)
        need(len(body) == before.st_size and same(path, source.fileno(), before)
             and (expected is None or pin(body) == expected), f"Selected evidence file changed: {path}")
        return body


def same(path, fd, before):
    return identity(before) == identity(os.fstat(fd)) == identity(path.lstat())


def module(repository, packet, relative):
    path = repository / relative
    code = read(path, packet["source"]["reference_files"][relative], cap=128 << 10)
    result = {"__file__": str(path), "__name__": "raw_ext4_reference"}
    exec(compile(code, path, "exec"), result)
    return SimpleNamespace(**result)


def lock(raw, count):
    lines = raw.decode("ascii").splitlines()
    fields = [line.split(" ") for line in lines]
    need(len(lines) == count and all(len(row) == 2 and all(map(LOCK_NAME.fullmatch, row)) for row in fields),
         "Unexpected packet inventory rows")
    rows = dict(fields)
    need(len(rows) == count and lock_bytes(rows) == raw, "Packet inventory is not canonical")
    return rows


def lock_bytes(rows):
    return "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode("ascii")


def selection(packet, selected_digest, phase, repository):
    packet = absolute(packet)
    frame = read(packet / "PACKET.UNISSUED.json", cap=128 << 10)
    manifest = json.loads(frame)
    need(pin(frame)["sha256"] == selected_digest and encoded(manifest) == frame
         and manifest["kind"] == PACKET_KIND and manifest["authority"] is None
         and manifest["approval_status"] == "UNAPPROVED" and manifest["execution"] == "NOT RUN",
         "Expected independently selected exact unissued GLib packet")

    def member(name):
        return read(packet / ("evidence/" + name), manifest["files"]["evidence/" + name])

    raw_lock = member(phase + ".lock")
    rows = lock(raw_lock, PKG_COUNTS[0])
    base = json.loads(member("candidate.json"))
    protected_rows = json.loads(member("protected-catalog.json"))["packages"]
    protected = {row["name"]: row["protected_version"] for row in protected_rows}
    if phase == "candidate":
        protected |= {"glib2": VERSIONS[phase]}
        need(protected == lock(member("proposed-protected.lock"), PKG_COUNTS[1]),
             "Proposed protected inventory differs from the exact GLib delta")
    need(len(protected) == len(protected_rows) == PKG_COUNTS[1]
         and all(rows.get(name) == version for name, version in protected.items())
         and rows.get("glib2") == VERSIONS[phase], "Protected package scope or GLib direction differs")
    platform = json.loads(member("platform.lock.json"))
    need(len(platform) == PLATFORM_COUNT and pin(encoded(platform)) == base["installed_evidence"]["platform"],
         "Pinned protected platform scope differs")
    glib = json.loads(member("glib-payloads.json"))
    active = glib[VERSIONS[phase]]
    other = glib[VERSIONS["original" if phase == "candidate" else "candidate"]]
    opposite = sorted(other.keys() - active.keys())
    need(len(active) == 13 and len(opposite) == 6 and sum(row["type"] == "symlink" for row in active.values()) == 6,
         "Expected six exact GLib SONAMEs at both versions")
    inputs = module(repository, manifest, INPUTS)
    vendors = {name: inputs.PROVIDER_FILES[name] for name in ("jbigkit", "libtiff")}
    vendors["gtk4"] = {name: item["pin"] for name, item in inputs.CONSUMERS.items() if item["package"] == "gtk4"}
    for name, package in base["vendor_retained"].items():
        need(rows[name] == package["version"], f"Vendor package selection differs: {name}")
    historical = base["installed_evidence"]["vendor"]["baseline"]["provider_files"]
    need(historical == vendors["jbigkit"] | vendors["libtiff"] and len(vendors["gtk4"]) == 2,
         "Selected vendor runtime payloads differ")
    plan = SimpleNamespace(raw_lock=raw_lock, rows=rows, protected=protected, platform=platform, glib=active,
                           opposite=opposite, vendors=vendors, initramfs=base["inherited_base"]["boot_artifacts"]["baseline"],
                           vendor_links={name: {"usr/lib/" + leaf: target for leaf, target in links.items()}
                                         for name, links in VENDOR_LINKS.items()},
                           reason=manifest["expected"]["glib_install_reason"])
    return plan, module(repository, manifest, CAPTURE)


class Tree:
    def __init__(self, invoke):
        self.invoke = invoke
        self.listed = {}
        self.metadata = {}
        self.root = (2, stat.S_IFDIR | 0o755, 0, 0, None)

    def entries(self, inode, parent):
        if inode in self.listed:
            previous, entries = self.listed[inode]
            need(parent == previous, "Repeated or aliased ext4 directory ancestry")
            return entries
        data = self.invoke(f"ls -p <{inode}>", 2 << 20).decode("utf-8")
        entries = {}
        for line in data.splitlines():
            if not line:
                continue
            row = line.split("/")
            need(len(row) == 8 and row[0] == row[-1] == "" and len(entries) < 16384
                 and all(re.fullmatch(r"[0-9]{1,10}", row[i]) for i in (1, 3, 4))
                 and re.fullmatch(r"[0-7]{6}", row[2]), "Malformed or oversized ext4 directory listing")
            name = row[5]
            number, mode, uid, gid = int(row[1]), int(row[2], 8), int(row[3]), int(row[4])
            need(0 < number < 1 << 32 and 0 < len(name.encode()) <= 255 and name not in entries
                 and not re.search(r"[\x00-\x1f\x7f]", name), "Invalid or repeated ext4 file name")
            need(re.fullmatch(r"[0-9]{1,12}", row[6]) or not row[6] and stat.S_ISDIR(mode),
                 "Invalid ext4 entry size")
            entries[name] = (number, mode, uid, gid, int(row[6]) if row[6] else None)
        for name, number in ((".", inode), ("..", parent)):
            need(name in entries and entries[name][0] == number and stat.S_ISDIR(entries[name][1]),
                 "Ext4 directory ancestry differs")
            del entries[name]
        self.listed[inode] = (parent, entries)
        return entries

    def path(self, relative, *, optional=False, owner=False):
        parts = relative.split("/")
        need(all(part and part not in (".", "..") for part in parts), "Expected a canonical ext4 path")
        row, parent = self.root, 2
        for index, part in enumerate(parts):
            need(stat.S_ISDIR(row[1]), f"Non-directory ext4 path ancestor: {relative}")
            if owner:
                need(row[2:4] == (0, 0), f"Unsafe ext4 path ancestor: {relative}")
            entries = self.entries(row[0], parent)
            if part not in entries:
                need(optional and index == len(parts) - 1, f"Missing ext4 path: {relative}")
                return None, row[0]
            parent, row = row[0], entries[part]
        return row, parent

    def details(self, row):
        inode, mode, uid, gid, size = row
        kind = {stat.S_IFREG: "regular", stat.S_IFDIR: "directory", stat.S_IFLNK: "symlink"}.get(stat.S_IFMT(mode))
        need(kind is not None, "Unsupported ext4 object type")
        if inode not in self.metadata:
            self.metadata[inode] = self.invoke(f"stat <{inode}>", 32 << 10).decode("utf-8")
        raw = self.metadata[inode]
        meta, ids, links = META.findall(raw), IDS.findall(raw), LINKS.findall(raw)
        need(len(meta) == len(ids) == len(links) == 1
             and (int(meta[0][0]), meta[0][1], int(meta[0][2], 8)) == (inode, kind, stat.S_IMODE(mode))
             and (int(ids[0][0]), int(ids[0][1])) == (uid, gid)
             and (size is None or int(ids[0][2]) == size) and 0 < int(links[0]) <= 65000,
             "Ext4 inode and directory metadata differ")
        return {"uid": uid, "gid": gid, "mode": stat.S_IMODE(mode), "links": int(links[0])}, raw

    def content(self, row, maximum):
        size = row[4]
        need(type(size) is int and 0 <= size <= maximum, "Ext4 file exceeds its bounded read")
        body = self.invoke(f"cat <{row[0]}>", size)
        need(len(body) == size, "Short ext4 file read")
        return body

    def symlink(self, row, detail):
        targets = re.findall(r'^Fast link dest: "([^"\r\n]*)"$', detail, re.M)
        target = targets[0] if len(targets) == 1 else self.content(row, 4096).decode("utf-8")
        need(len(target.encode()) == row[4] and not re.search(r"[\x00-\x1f\x7f]", target),
             "Invalid ext4 symlink data")
        return target

    def ordinary(self, row, cap):
        attrs, _ = self.details(row)
        need(stat.S_ISREG(row[1]) and row[2:4] == (0, 0) and attrs["links"] == 1,
             "Expected a unique root-owned ext4 file")
        return self.content(row, cap)


def section(raw, name):
    parts = raw.decode("utf-8").splitlines()
    headers = [index for index, value in enumerate(parts) if value == f"%{name}%"]
    need(len(headers) == 1, f"Invalid ALPM {name} section")
    index = headers[0] + 1
    try:
        end = parts.index("", index)
    except ValueError as error:
        raise ValueError(f"Unterminated ALPM {name} section") from error
    return parts[index:end]


def alpm(tree, capture, plan, owned):
    database, parent = tree.path("var/lib/pacman", owner=True)
    need(database[2:4] == (0, 0) and stat.S_ISDIR(database[1]), "Untrusted pacman database")
    entries = tree.entries(database[0], parent)
    need("db.lck" not in entries and "local" in entries, "Stopped local database locked or absent")
    local = entries["local"]
    need(local[2:4] == (0, 0) and stat.S_ISDIR(local[1]), "Untrusted pacman local database")
    entries = tree.entries(local[0], database[0])
    selected = {f"{name}-{version}": (name, version) for name, version in plan.rows.items()}
    need(entries.keys() == selected.keys() | {"ALPM_DB_VERSION"}, "Unexpected stopped database package inventory")
    version = tree.ordinary(entries["ALPM_DB_VERSION"], 32)
    need(re.fullmatch(rb"[0-9]{1,4}\n", version), "Unexpected ALPM database version")
    rows, evidence, actual_owners = {}, {}, {}
    total = len(version)
    for directory, (name, version) in sorted(selected.items()):
        row = entries[directory]
        need(row[2:4] == (0, 0) and stat.S_ISDIR(row[1]), "Invalid ALPM package directory")
        members = tree.entries(row[0], local[0])
        need({"desc", "files"} <= members.keys() <= capture.MEMBER_CAPS.keys(), "Unexpected ALPM database members")
        desc = tree.ordinary(members["desc"], capture.MEMBER_CAPS["desc"])
        files = tree.ordinary(members["files"], capture.MEMBER_CAPS["files"])
        total += len(desc) + len(files)
        need(total <= capture.MAX_DB, "ALPM database read exceeded its total bound")
        capture.descriptor(T, desc, name, version)
        observed_name, observed_version = section(desc, "NAME"), section(desc, "VERSION")
        rows[observed_name[0]] = observed_version[0]
        if name == "glib2":
            need(section(desc, "REASON") == [str(plan.reason)], "GLib install reason changed")
        paths = section(files, "FILES") if files else ()
        for path in paths:
            if path in owned:
                need(path not in actual_owners, f"ALPM path appears more than once: {path}")
                actual_owners[path] = name
        evidence[name] = {"desc": pin(desc), "files": pin(files)}
    need(lock_bytes(rows) == plan.raw_lock and actual_owners == owned, "Independent ALPM lock or file ownership differs")
    return {"inventory": pin(lock_bytes(rows)), "protected": pin(lock_bytes(plan.protected)),
            "descriptors": evidence, "glib_install_reason": plan.reason, "ownership": actual_owners}


def initramfs(tree, row, detail, attrs, body_pin, expected):
    stamp = re.findall(r"^ mtime: 0x([0-9a-f]{8}):([0-9a-f]{8}) -- .+$", detail, re.M)
    need(len(stamp) == 1, "Missing nanosecond ext4 initramfs mtime")
    seconds, extra = (int(part, 16) for part in stamp[0])
    if seconds >= 1 << 31:
        seconds -= 1 << 32
    nano = extra >> 2
    mtime = (seconds + ((extra & 3) << 32)) * 10**9 + nano
    actual = attrs | {"pin": body_pin, "mtime_ns": mtime}
    need(nano < 10**9 and actual == expected and not tree.invoke(f"ea_list <{row[0]}>", 16 << 10),
         "Original initramfs metadata or xattr differs")
    return actual


def platform(tree, expected, expected_initramfs):
    result, saved_initramfs = {}, None
    total = 0
    pending = [(name, *tree.path(name, optional=True)) for name in ("boot", "etc/fstab", "etc/crypttab")]
    while pending:
        name, row, parent = pending.pop()
        need(name in expected and name not in result and len(result) < PLATFORM_COUNT, "Unexpected protected ext4 path")
        if row is None:
            result[name] = None
            continue
        attrs, detail = tree.details(row)
        mode = row[1]
        if stat.S_ISDIR(mode):
            result[name] = attrs | {"type": "directory"}
            pending.extend((f"{name}/{leaf}", child, row[0]) for leaf, child in tree.entries(row[0], parent).items())
            need(len(pending) <= PLATFORM_COUNT, "Protected directory exceeds its entry bound")
        elif stat.S_ISLNK(mode):
            result[name] = attrs | {"type": "link", "target": tree.symlink(row, detail)}
        else:
            body = tree.content(row, min(64 << 20, (512 << 20) - total))
            total += len(body)
            body_pin = pin(body)
            result[name] = attrs | {"type": "file", "pin": body_pin}
            if name == INITRAMFS:
                need(body.startswith(b"070701"), "Original initramfs lacks early CPIO magic")
                saved_initramfs = initramfs(tree, row, detail, attrs, body_pin, expected_initramfs)
    need(result == expected and saved_initramfs is not None, "Protected boot or mount state differs")
    return result, saved_initramfs


def checked_link(tree, path, row, target):
    details, raw = tree.details(row)
    need(stat.S_ISLNK(row[1]) and row[2:4] == (0, 0) and details["links"] == 1,
         f"Invalid owned payload symlink: {path}")
    actual = tree.symlink(row, raw)
    need(actual == target, f"Active payload symlink differs: {path}")
    return actual


def payloads(tree, plan):
    observed = {}
    for path, expected in plan.glib.items():
        row, _ = tree.path(path, owner=True)
        if expected["type"] == "symlink":
            actual = {"type": "symlink", "target": checked_link(tree, path, row, expected["target"])}
        else:
            actual = {"type": "file"} | pin(tree.ordinary(row, expected["bytes"]))
        need(actual == expected, f"GLib active payload differs: {path}")
        observed[path] = actual
    for path in plan.opposite:
        row, _ = tree.path(path, optional=True, owner=True)
        need(row is None, f"Stale opposite-version GLib payload remains: {path}")
    vendors = {}
    for name, members in plan.vendors.items():
        files = {}
        for path, expected in members.items():
            row, _ = tree.path(path, owner=True)
            actual = pin(tree.ordinary(row, expected["bytes"]))
            need(actual == expected, f"Vendor payload differs: {name} {path}")
            files[path] = actual
        vendors[name] = files
    aliases = {}
    for name, links in plan.vendor_links.items():
        aliases[name] = {}
        for path, target in links.items():
            row, _ = tree.path(path, owner=True)
            aliases[name][path] = checked_link(tree, path, row, target)
    return observed, vendors, aliases


def fsck(tool, fd, deadline):
    data, errors = bytearray(), bytearray()
    args = [str(E2FSCK), "-fn", f"/proc/self/fd/{fd}"]
    with subprocess.Popen(args, executable=f"/proc/self/fd/{tool}", pass_fds=(tool, fd),
                          env={"LC_ALL": "C", "TZ": "UTC"}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child, selectors.DefaultSelector() as pipes:
        pipes.register(child.stdout, selectors.EVENT_READ, data)
        pipes.register(child.stderr, selectors.EVENT_READ, errors)
        try:
            while pipes.get_map():
                remaining = deadline - time.monotonic()
                need(remaining > 0, "Stopped ext4 FS check timed out")
                for event, _ in pipes.select(remaining):
                    target = event.data
                    chunk = os.read(event.fd, min(4096, (64 << 10) - len(target) + 1))
                    if chunk:
                        target.extend(chunk)
                        need(len(target) <= 64 << 10, "Stopped ext4 FS check output exceeded its bound")
                    else:
                        pipes.unregister(event.fd)
            exit_code = child.wait(timeout=max(.001, deadline - time.monotonic()))
            need(exit_code == 0, f"Stopped ext4 FS check failed with exit {exit_code}")
        finally:
            if child.poll() is None:
                child.kill()
    return {"exit": exit_code, "stdout": bytes(data).decode("ascii"), "stderr": bytes(errors).decode("ascii")}


def image_pin(fd, size, deadline):
    digest = hashlib.sha256()
    for offset in range(0, size, 1 << 20):
        need(time.monotonic() < deadline, "Stopped ext4 hash deadline expired")
        count = min(1 << 20, size - offset)
        chunk = os.pread(fd, count, offset)
        need(len(chunk) == count, "Short stopped ext4 hash read")
        digest.update(chunk)
        os.posix_fadvise(fd, offset, count, os.POSIX_FADV_DONTNEED)
    need(not os.pread(fd, 1, size), "Stopped ext4 image grew")
    return {"bytes": size, "sha256": digest.hexdigest()}


def recovery_fixture(tree, phase):
    paths = (
        "usr/local/libexec/asahi629-glib-recovery",
        "etc/systemd/system/asahi629-glib-recovery.service",
        "etc/systemd/system/multi-user.target.wants/asahi629-glib-recovery.service",
        "etc/sudoers.d/90-asahi629-recovery",
    )
    present = {}
    for relative in paths:
        parts = relative.split("/")
        for length in range(1, len(parts) + 1):
            row, _ = tree.path("/".join(parts[:length]), optional=True, owner=True)
            if row is None:
                break
        present[relative] = row is not None
    need(list(present.values()) == ([True, True, True, False] if phase == "candidate" else [False] * 4),
         "Stopped serial launcher or sudoers residue differs")
    accounts = {}
    for name in ("passwd", "group", "shadow", "gshadow"):
        row, _ = tree.path("etc/" + name, owner=True)
        attrs, _ = tree.details(row)
        need(stat.S_ISREG(row[1]) and row[2] == 0 and attrs["links"] == 1
             and not attrs["mode"] & 0o022, "Unexpected account database inode")
        body = tree.content(row, 1 << 20)
        need(not any(line.startswith(b"asahi629-recovery:") for line in body.splitlines()),
             "Stopped account database contains the disposable serial account")
        accounts[name] = {"metadata": attrs, "pin": pin(body)}
    return {"paths_present": present, "accounts": accounts}


def acquire(image, plan, capture, tools, expected_image, *, size, uuid, timeout, fixture_phase=None):
    image = absolute(image)
    deadline = time.monotonic() + timeout
    with ExitStack() as resources:
        fd = os.open(image, REGULAR)
        resources.callback(os.close, fd)
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == size
             and before.st_uid == os.geteuid() and not before.st_mode & (stat.S_IWGRP | stat.S_IWOTH),
             "Expected privately owned exact ordinary stopped ext4 image")
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        superblock, actual_uuid = capture.ext4(T, fd, size)
        need(actual_uuid == uuid, "Expected exact selected ext4 UUID")
        need(tools.keys() == {str(DEBUGFS), str(E2FSCK)}, "Expected independently pinned ext4 tools")
        tool_rows = {}
        for name in (DEBUGFS, E2FSCK):
            absolute(name)
            tool = os.open(name, REGULAR)
            resources.callback(os.close, tool)
            info = os.fstat(tool)
            need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755
                 and info.st_uid == info.st_gid == 0 and 0 < info.st_size <= 1 << 20
                 and pin(os.pread(tool, info.st_size + 1, 0)) == tools[str(name)], f"Exact pinned tool required: {name}")
            tool_rows[name] = tool, info

        disk_pin = image_pin(fd, size, deadline)
        need(expected_image is None or disk_pin == expected_image, "Stopped ext4 image bytes differ from selected handoff")
        checked = fsck(tool_rows[E2FSCK][0], fd, min(deadline, time.monotonic() + 120))
        tree = Tree(lambda request, cap: capture.command(T, tool_rows[DEBUGFS][0], fd, request, cap, deadline))
        owners = {path: "glib2" for path in plan.glib} | {
            path: name for name, files in plan.vendors.items() for path in files
        } | {
            path: name for name, links in plan.vendor_links.items() for path in links
        }
        packages = alpm(tree, capture, plan, owners)
        protected, old_initramfs = platform(tree, plan.platform, plan.initramfs)
        glib, vendors, vendor_links = payloads(tree, plan)
        state = {"ext4_uuid": actual_uuid, "alpm": packages, "platform": protected, "initramfs": old_initramfs,
                 "glib": glib, "stale_glib_paths_absent": plan.opposite, "vendors": vendors, "vendor_links": vendor_links}
        if fixture_phase is not None:
            state["recovery_fixture"] = recovery_fixture(tree, fixture_phase)
        need(all(same(name, *row) for name, row in tool_rows.items())
             and same(image, fd, before) and capture.ext4(T, fd, size)[0] == superblock
             and time.monotonic() < deadline, "Stopped image, tools or observation deadline changed")
        root = disk_pin | {"dev": before.st_dev, "inode": before.st_ino, "nlink": before.st_nlink,
                           "uuid": actual_uuid, "state_sha256": pin(encoded(state))["sha256"],
                           "fsck_exit": checked["exit"], "at_ns": time.monotonic_ns()}
        return {"root": root, "state": state, "e2fsck": checked, "tools": tools, "superblock": pin(superblock)}


def observe(image, packet, *, phase, packet_sha256, tools, expected_image=None, timeout=300, repository=None):
    """Read an image after the caller verifies independent retirement or unwritten clone custody."""
    need(phase in VERSIONS and type(packet_sha256) is str and HEX.fullmatch(packet_sha256)
         and type(timeout) is int and 0 < timeout <= 1800, "Exact ext4 phase, packet digest and deadline required")
    repository = absolute(Path(__file__).resolve().parents[3] if repository is None else repository)
    plan, capture = selection(packet, packet_sha256, phase, repository)
    return acquire(image, plan, capture, tools, expected_image, size=ROOT_BYTES, uuid=ROOT_UUID, timeout=timeout,
                   fixture_phase=phase)


T = SimpleNamespace(need=need, pin=pin)
