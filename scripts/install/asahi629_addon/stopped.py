# SPDX-License-Identifier: MIT
"""Read back the signed add-on evidence and the retired target without mounting."""

from contextlib import contextmanager
import os
from pathlib import Path, PurePosixPath
import re
from runpy import run_path
import stat
import time
from types import SimpleNamespace
from uuid import UUID

ROOT = Path(__file__).resolve().parents[3]
CAPTURE = ROOT / "scripts/integration/jbig_tiff_asahi629/alpm_capture.py"
EXT4 = ROOT / "scripts/platform/independent_readback.py"
FIXTURE_ID = 65534
MIN_FIXTURE_RSS = 16 << 20
RESULT_SIZE = 64 << 20
PREFIXES = {"cachy-asahi-topmem": "topmem", "cachy-asahi-fish-bang-bang": "fish-bang-bang"}
SUFFIXES = (
    "before.lock", "added.lock", "restored.lock", "alpm.log", "add-preview.txt", "remove-preview.txt",
    "add-clean.txt", "remove-clean.txt", "signature.status", "probe.json",
)
RESULT = "result.json"
PASS = "PASS_SEQUENTIAL_ADDON_TRIAL"
BAD_SIG = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "KEYEXPIRED", "SIGEXPIRED", "NO_PUBKEY"}
CLEAN = b"No database errors have been found!\n"
BOOT_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
LOG = re.compile(rb"\[[^\]\r\n]{1,64}\] \[(PACMAN|ALPM)\] ([^\r\n]+)")


def helpers(path):
    return SimpleNamespace(**run_path(str(path)))


def leaves():
    return {RESULT, "platform.json", "fish-bang-bang-restored-probe.json"} | {
        f"{prefix}-{suffix}" for prefix in PREFIXES.values() for suffix in SUFFIXES
    }


def valid_pin(T, pin, cap):
    return (type(pin) is dict and pin.keys() == {"bytes", "sha256"}
            and type(pin["bytes"]) is int and 0 < pin["bytes"] <= cap
            and type(pin["sha256"]) is str and T.HEX.fullmatch(pin["sha256"]))


def canonical(T, raw):
    row = T.decode(raw)
    T.need(type(row) is dict and T.encoded(row) == raw, "Expected a canonical evidence object")
    return row


def signed_status(T, raw, key):
    primary = key["fingerprint"]
    T.need(type(primary) is str and FINGERPRINT.fullmatch(primary)
           and type(key["created_unix"]) is int and type(key["expires_unix"]) is int
           and 0 < key["created_unix"] < key["expires_unix"], "Invalid selected TEST certificate window")
    lines = raw.decode("utf-8").splitlines()
    T.need(lines and all(line.startswith("[GNUPG:] ") for line in lines), "Invalid signature status stream")
    rows = [line.split() for line in lines]
    good = [row for row in rows if len(row) >= 3 and row[1] == "GOODSIG"]
    valid = [row for row in rows if len(row) >= 12 and row[1] == "VALIDSIG"]
    T.need(len(good) == len(valid) == 1 and not {row[1] for row in rows if len(row) > 1} & BAD_SIG,
           "Expected one valid TEST signature")
    signer, signed_at, expiry = valid[0][2], valid[0][4], valid[0][5]
    T.need(FINGERPRINT.fullmatch(signer) and valid[0][-1] == primary and good[0][2] == signer[-16:]
           and re.fullmatch(r"[0-9]{1,12}", signed_at) and re.fullmatch(r"[0-9]{1,12}", expiry)
           and key["created_unix"] <= int(signed_at) < key["expires_unix"]
           and (not int(expiry) or int(signed_at) < int(expiry)), "Wrong TEST signer or signature time")
    return {"primary": primary, "signing": signer, "signed_at": int(signed_at), "status": T.pin(raw)}


def alpm_actions(T, raw, name, version):
    T.need(raw.endswith(b"\n"), "Incomplete scoped ALPM log")
    rows = [LOG.fullmatch(line) for line in raw.splitlines()]
    T.need(all(rows), "Unexpected scoped package log event")
    actions = [row[2].decode("ascii") for row in rows if row[1] == b"ALPM"]
    expected = []
    for action in ("installed", "removed"):
        expected.extend(("transaction started", f"{action} {name} ({version})", "transaction completed",
                         "running '35-systemd-update.hook'..."))
    T.need(actions == expected, "Scoped ALPM log differs from a single add and inverse")
    return actions


def ordinary_probe(T, raw, kind):
    row = canonical(T, raw)
    common = {"kind", "status", "uid", "gid"}
    T.need(row.get("kind") == kind and row.get("status") == "PASS"
           and row.get("uid") == row.get("gid") == FIXTURE_ID,
           f"Expected ordinary-user {kind} probe")
    if kind == "topmem":
        T.need(row.keys() == common | {"helper_pid", "rss_bytes", "proc_rss_matches", "helper_exit", "helper_retired"}
               and type(row["helper_pid"]) is int and row["helper_pid"] > 1
               and type(row["rss_bytes"]) is int and row["rss_bytes"] >= MIN_FIXTURE_RSS
               and type(row["helper_exit"]) is int and row["helper_exit"] == 0
               and row["proc_rss_matches"] is True and row["helper_retired"] is True, "Topmem helper probe differs")
        return row
    T.need(row.keys() == common | {"preview_helpers_loaded", "user_state", "sessions"}
           and row["preview_helpers_loaded"] is True, "Required Fish Preview helper was not observed")
    state = row["user_state"]
    T.need(type(state) is dict and state.keys() == {"config_sha256", "history_sha256"}
           and all(type(digest) is str and T.HEX.fullmatch(digest) for digest in state.values()), "Fish user state differs")
    expected = {"active": (3, True), "precedence": (0, False)} if kind == "fish-bang-bang" else {"restored": (3, False)}
    T.need(type(row["sessions"]) is dict and row["sessions"].keys() == expected.keys(), "Missing Fish PTY session")
    for label, (count, active) in expected.items():
        session = row["sessions"][label]
        T.need(type(session) is dict
               and session.keys() == {"fish_pid", "exit", "retired", "caller_continued", "custom_binding",
                                      "buffers_observed", "module_active"}
               and type(session["fish_pid"]) is int and session["fish_pid"] > 1
               and type(session["exit"]) is int and session["exit"] == 0
               and all(session[field] is True for field in ("retired", "caller_continued", "custom_binding"))
               and type(session["buffers_observed"]) is int and session["buffers_observed"] == count
               and session["module_active"] is active, "Fish PTY retirement, binding or buffer observation differs")
    return row


def review_evidence(T, files, plan, plan_pin):
    T.need(files.keys() == leaves() and plan["packages"].keys() == PREFIXES.keys(), "Wrong scoped result file set")
    T.need(plan["kind"] == "ASAHI629_ADDON_GUEST_PLAN_V1"
           and T.pin(T.encoded(plan)) == plan_pin and type(plan["nonce"]) is str
           and re.fullmatch(r"[0-9a-f]{32}", plan["nonce"]), "Scoped plan digest or nonce differs")
    result = canonical(T, files[RESULT])
    T.need(result.keys() == {"kind", "status", "nonce", "plan", "boot_id", "fingerprint", "cleanup", "files"}
           and result["kind"] == "ASAHI629_ADDON_RESULT_V1" and result["status"] == PASS
           and result["nonce"] == plan["nonce"] and result["plan"] == plan_pin
           and result["fingerprint"] == plan["key"]["fingerprint"] and result["cleanup"] is True
           and type(result["boot_id"]) is str and BOOT_UUID.fullmatch(result["boot_id"])
           and result["boot_id"] != "00000000-0000-0000-0000-000000000000"
           and result["files"] == {name: T.pin(raw) for name, raw in files.items() if name != RESULT},
           "Exact completed add-on result, file pins and boot identity required")
    protected = canonical(T, files["platform.json"])
    T.need(T.pin(files["platform.json"]) == plan["platform"] and len(protected) == 362,
           "Restored protected snapshot differs from the plan")
    reviews = {}
    for name, prefix in PREFIXES.items():
        package = plan["packages"][name]
        version = package["version"]
        before, added, restored = (files[f"{prefix}-{phase}.lock"] for phase in ("before", "added", "restored"))
        start = T.canonical_lock(before, 629)
        T.need(name not in start and T.pin(before) == plan["lock"] and restored == before
               and T.canonical_lock(added, 630) == start | {name: version} and T.pin(added) == package["added_lock"],
               "Before, addition or exact restore lock differs")
        preview = f"{name} {version}\n".encode("ascii")
        T.need(all(files[f"{prefix}-{phase}-preview.txt"] == preview and files[f"{prefix}-{phase}-clean.txt"] == CLEAN
                   for phase in ("add", "remove")), "Scoped transaction preview or database check differs")
        signature = signed_status(T, files[f"{prefix}-signature.status"], plan["key"])
        actions = alpm_actions(T, files[f"{prefix}-alpm.log"], name, version)
        probe = ordinary_probe(T, files[f"{prefix}-probe.json"], prefix)
        verified = dict(version=version, archive=package["archive"], signature=package["signature"],
                        observed_signature=signature, alpm=actions, probe=probe,
                        before=T.pin(before), added=T.pin(added), restored=T.pin(restored))
        if prefix == "fish-bang-bang":
            inverse = ordinary_probe(T, files["fish-bang-bang-restored-probe.json"], prefix + "-restored")
            T.need(all(probe[field] == inverse[field] for field in ("uid", "gid", "user_state")),
                   "Fish user files or ordinary fixture account changed")
            verified["restored_probe"] = inverse
        reviews[name] = verified
    return dict(kind="ASAHI629_ADDON_STOPPED_RESULT_V1", status=PASS, nonce=result["nonce"],
                boot_id=result["boot_id"], plan=plan_pin, fingerprint=result["fingerprint"],
                cleanup=result["cleanup"], files=result["files"], packages=reviews,
                restored_lock=plan["lock"], protected={"entries": 362, "pin": plan["platform"]})


def read_result(T, result_image, plan, plan_pin, result_pin, result_uuid):
    """Reread a nonce-selected result image supplied by the stopped owner."""
    path = T.ordinary(result_image)
    T.need(valid_pin(T, result_pin, RESULT_SIZE) and result_pin["bytes"] == RESULT_SIZE
           and result_uuid == plan["result_uuid"]
           and type(result_uuid) is str and BOOT_UUID.fullmatch(result_uuid), "Expected selected result image and UUID")
    identity = T.identity(path.lstat())
    T.read(path, result_pin, cap=RESULT_SIZE, collect=False)
    expected = {"evidence/" + leaf for leaf in leaves()}
    reader = helpers(EXT4)
    with reader.Ext4Reader(path, max_nodes=64, max_file_bytes=1 << 20) as image:
        header = image.read(1024, 1024)
        T.need(image.uuid == result_uuid and header[58:60] == b"\x01\x00" and not image.incompat & 4,
               "Result ext4 is dirty or its UUID differs from the selected boot")
        nodes = image.inventory()["nodes"]
        folders = {".", "lost+found", "evidence"}
        T.need(nodes.keys() == expected | folders and all(nodes[folder]["type"] == "directory" for folder in folders),
               "Unexpected result ext4 namespace")
        files = {}
        for name in sorted(expected):
            node = nodes[name]
            T.need(node["type"] == "file" and node["uid"] == node["gid"] == 0
                   and node["mode"] == 0o600 and node["links"] == 1 and 0 < node["size"] <= 1 << 20,
                   "Unexpected result ext4 evidence inode")
            fields, raw = image.inode(node["inode"])
            body = b"".join(image.chunks(fields, raw))
            T.need(T.pin(body) == {"bytes": node["size"], "sha256": node["sha256"]}, "Result inode reread differs")
            files[name.removeprefix("evidence/")] = body
    T.need(T.identity(path.lstat()) == identity, "Stopped result image changed during readback")
    T.read(path, result_pin, cap=RESULT_SIZE, collect=False)
    return review_evidence(T, files, plan, plan_pin) | {"result_image": result_pin}


class Target:
    """Resolve paths by inode under one bounded read-only ext4 descriptor."""

    def __init__(self, T, capture, invoke):
        self.T, self.capture, self.invoke = T, capture, invoke
        self.directories = {}

    def listing(self, inode, parent):
        if inode not in self.directories:
            lines = self.invoke(f"ls -p <{inode}>", 1 << 20).splitlines()
            self.T.need(len(lines) <= 8192, "Stopped target directory exceeds the entry bound")
            dots, body = [], []
            for line in filter(None, lines):
                fields = line.split(b"/")
                self.T.need(len(fields) == 8, "Malformed stopped target directory listing")
                (dots if fields[5] in {b".", b".."} else body).append(line)
            entries = {}
            # The installed /usr/bin has over 2,000 entries. Run bounded
            # portions through the checked-in strict listing parser.
            for offset in range(0, max(1, len(body)), 1000):
                raw = b"\n".join(dots + body[offset:offset + 1000]) + b"\n"
                rows, _ = self.capture.listing(self.T, lambda _request, _cap: raw, inode, parent)
                self.T.need(not entries.keys() & rows.keys(), "Repeated stopped target directory entry")
                entries.update(rows)
            self.directories[inode] = (parent, entries)
        seen_parent, entries = self.directories[inode]
        self.T.need(seen_parent == parent, "Aliased stopped target directory")
        return entries

    def lookup(self, path):
        parts = PurePosixPath(path).parts
        self.T.need(parts and "/".join(parts) == path and all(part not in {".", "..", "/"} for part in parts),
                    "Invalid stopped target path")
        inode = parent = 2
        visited = {inode}
        for index, name in enumerate(parts):
            entry = self.listing(inode, parent).get(name)
            if entry is None or index == len(parts) - 1:
                return entry, inode
            self.T.need(stat.S_ISDIR(entry[1]) and entry[0] not in visited, "Non-directory or cyclic target ancestry")
            visited.add(entry[0])
            parent, inode = inode, entry[0]

    def read(self, entry, cap):
        return self.capture.metadata(self.T, self.invoke, entry, cap)


def verify_database(T, target, restored_lock, count):
    rows = T.canonical_lock(restored_lock, count)
    local, parent = target.lookup("var/lib/pacman/local")
    T.need(local is not None and stat.S_ISDIR(local[1]) and local[2:4] == (0, 0), "Missing stopped local ALPM database")
    packages = {f"{name}-{version}": (name, version) for name, version in rows.items()}
    entries = target.listing(local[0], parent)
    T.need(len(packages) == count and entries.keys() == packages.keys() | {"ALPM_DB_VERSION"},
           "Actual stopped package directories differ from the restored lock")
    version = target.read(entries["ALPM_DB_VERSION"], 32)
    T.need(re.fullmatch(rb"[0-9]{1,4}\n", version), "Invalid stopped local ALPM format")
    files = {"ALPM_DB_VERSION": T.pin(version)}
    seen = {local[0], entries["ALPM_DB_VERSION"][0]}
    remaining = target.capture.MAX_DB - len(version)
    for leaf, (name, pkgver) in sorted(packages.items()):
        entry = entries[leaf]
        T.need(stat.S_ISDIR(entry[1]) and entry[2:4] == (0, 0) and entry[0] not in seen,
               "Invalid or aliased stopped package directory")
        seen.add(entry[0])
        members = target.listing(entry[0], local[0])
        caps = target.capture.MEMBER_CAPS
        T.need({"desc", "files"} <= members.keys() <= caps.keys(), "Unexpected stopped package metadata member")
        for member in sorted(members):
            child = members[member]
            T.need(child[0] not in seen, "Aliased stopped package metadata inode")
            seen.add(child[0])
            body = target.read(child, min(remaining, caps[member]))
            if member == "desc":
                target.capture.descriptor(T, body, name, pkgver)
            remaining -= len(body)
            files[f"{leaf}/{member}"] = T.pin(body)
    return dict(packages=count, lock=T.pin(restored_lock), members=len(files),
                bytes=target.capture.MAX_DB - remaining, snapshot=T.pin(T.encoded(files)))


def verify_protected(T, target, protected):
    T.need(type(protected) is dict and {"boot", "etc/fstab", "etc/crypttab"} <= protected.keys()
           and all(path in {"boot", "etc/fstab", "etc/crypttab"} or path.startswith("boot/") for path in protected)
           and all(path in protected for path in (
               str(PurePosixPath(leaf).parent) for leaf in protected if leaf.startswith("boot/"))),
           "Invalid selected protected platform namespace")
    for path in sorted(protected):
        expected = protected[path]
        actual, parent = target.lookup(path)
        if expected is None:
            T.need(actual is None, "Previously absent platform path appeared: " + path)
            continue
        T.need(actual is not None, "Missing protected path: " + path)
        inode, mode, uid, gid, size = actual
        common = {"uid": uid, "gid": gid, "mode": stat.S_IMODE(mode)}
        T.need(all(expected[field] == value for field, value in common.items()), "Protected inode metadata differs: " + path)
        if stat.S_ISDIR(mode):
            children = target.listing(inode, parent)
            wanted = {PurePosixPath(leaf).name for leaf in protected if str(PurePosixPath(leaf).parent) == path}
            T.need(children.keys() == wanted, "Protected directory members differ: " + path)
            details = target.invoke(f"stat <{inode}>", 16 << 10)
            links = re.findall(rb"^Links: ([0-9]+)   Blockcount: [0-9]+$", details, re.MULTILINE)
            T.need(len(links) == 1, "Missing protected directory link count")
            row = common | {"type": "directory", "links": int(links[0])}
        else:
            T.need(stat.S_ISREG(mode) and expected["type"] == "file" and expected["links"] == 1
                   and expected["pin"]["bytes"] == size and 0 <= size <= 64 << 20,
                   "Protected file kind, length or link count differs: " + path)
            row = common | {"type": "file", "links": 1, "pin": T.pin(target.read(actual, size))}
        T.need(row == expected, "Protected path differs: " + path)
    return dict(entries=len(protected), pin=T.pin(T.encoded(protected)))


def audit_target(T, scratch, restored_lock, protected_snapshot, payload_paths, *,
                 expected_size, expected_uuid, debugfs_pin):
    """Independently inspect the stopped owned target after its retirement gate."""
    scratch = T.ordinary(scratch)
    capture = helpers(CAPTURE)
    payload = sorted(payload_paths)
    T.need(scratch.name in {"root.raw", "scratch.raw"} and type(expected_size) is int and 4096 <= expected_size <= capture.MAX_IMAGE
           and str(UUID(expected_uuid)) == expected_uuid and len(protected_snapshot) == 362
           and 0 < len(payload) == len(set(payload)) <= 64 and all(path.startswith("usr/") for path in payload),
           "Exact stopped Asahi geometry or footprint required")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    deadline = time.monotonic() + 120
    with open_fd(scratch, flags) as image, open_fd(capture.DEBUGFS, flags) as tool:
        image_stat, tool_stat = os.fstat(image), os.fstat(tool)
        T.need(stat.S_ISREG(image_stat.st_mode) and image_stat.st_nlink == 1
               and image_stat.st_uid == os.geteuid() and image_stat.st_size == expected_size,
               "Expected an owned regular stopped target")
        T.need(stat.S_ISREG(tool_stat.st_mode) and tool_stat.st_uid == tool_stat.st_gid == 0
               and tool_stat.st_nlink == 1 and stat.S_IMODE(tool_stat.st_mode) == 0o755
               and 0 < tool_stat.st_size <= 1 << 20
               and T.pin(os.pread(tool, tool_stat.st_size + 1, 0)) == debugfs_pin, "Selected debugfs tool differs")
        header, uuid = capture.ext4(T, image, expected_size)
        T.need(uuid == expected_uuid, "Stopped target UUID differs")
        target = Target(T, capture, lambda request, cap: capture.command(T, tool, image, request, cap, deadline))
        T.need("db.lck" not in target.listing(*db_parent(T, target))
               and all(target.lookup(path)[0] is None for path in payload),
               "ALPM lock or installed add-on payload survived retirement")
        database = verify_database(T, target, restored_lock, 629)
        protected = verify_protected(T, target, protected_snapshot)
        T.need(T.identity(image_stat) == T.identity(os.fstat(image)) == T.identity(scratch.lstat())
               and T.identity(tool_stat) == T.identity(os.fstat(tool)) == T.identity(capture.DEBUGFS.lstat())
               and capture.ext4(T, image, expected_size)[0] == header and time.monotonic() < deadline,
               "Stopped target or selected debugfs identity changed")
    return dict(kind="ASAHI629_ADDON_STOPPED_TARGET_V1", database=database, protected=protected,
                payload_absent=payload, scratch={"bytes": expected_size, "uuid": uuid, "superblock": T.pin(header),
                                                 "identity": list(T.identity(image_stat))}, debugfs=debugfs_pin)


def db_parent(T, target):
    entry, parent = target.lookup("var/lib/pacman")
    T.need(entry is not None and stat.S_ISDIR(entry[1]), "Missing stopped ALPM parent directory")
    return entry[0], parent


@contextmanager
def open_fd(path, flags):
    fd = os.open(path, flags)
    try:
        yield fd
    finally:
        os.close(fd)
