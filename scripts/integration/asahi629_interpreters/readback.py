# SPDX-License-Identifier: MIT
"""Read an owner-selected stopped interpreter trial without executing guest code."""

import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
from runpy import run_path
import stat
import tempfile
import time
from types import SimpleNamespace
from uuid import UUID

HERE = Path(__file__).resolve().parent
LEGACY = HERE.parent / "jbig_tiff_asahi629"
STAGE = SimpleNamespace(**run_path(str(LEGACY / "stage.py")))
CAPTURE = SimpleNamespace(**run_path(str(LEGACY / "alpm_capture.py")))
I = SimpleNamespace(**run_path(str(HERE / "inputs.py")))
PLAN = "ASAHI629_INTERPRETERS_EXPORT_PLAN_V1"
STOPPED = "ASAHI629_INTERPRETERS_STOPPED_V1"
READBACK = "ASAHI629_INTERPRETERS_INDEPENDENT_READBACK_V1"
CAPTURE_MANIFEST = dict(bytes=415401, sha256="a2e09dbcc10e108793f7ea6a5e334bff27136e9af08015ecbace06c46b39d94c")
NONCE = re.compile(r"[a-f0-9]{32}")
ALPM = re.compile(r"\[[^\[\]\r\n]{1,64}\] \[ALPM\] (.+)")
ACTION = re.compile(r"(installed|removed|upgraded|downgraded|reinstalled) ([^ ()]+) \(([^()]+)\)")
ABI = "cpython-314-aarch64-linux-gnu"
DBUS = {
    "_dbus_bindings": dict(bytes=220960, sha256="3767a3e6ee051af8c14282aaa284aa770b0ec3360a12d47f042da2a536fc10ad"),
    "_dbus_glib_bindings": dict(bytes=67832, sha256="b6c7d771ac5bf4a5dd144090bbe91a3621385792588287155cacb5be0315ff9d"),
}
TKINTER = dict(bytes=69376, sha256="dba3139d15315050dfacab1f8417e894aa3173ba4626d47aaed4600043342b6f")
PROTECTED_ROOTS = ("boot", "etc/fstab", "etc/crypttab")


def fields(T, row, keys, description):
    T.need(type(row) is dict and row.keys() == set(keys.split()), description)
    return row


def check_pin(T, ref, maximum, description):
    fields(T, ref, "bytes sha256", description)
    T.need(type(ref["bytes"]) is int and 0 < ref["bytes"] <= maximum
           and type(ref["sha256"]) is str and T.HEX.fullmatch(ref["sha256"]), description)
    return ref


def canonical(T, path, reference, maximum, observed):
    raw = T.read(path, reference, cap=maximum, observed=observed)
    row = T.decode(raw)
    T.need(raw == T.encoded(row), "Expected canonical JSON: " + path.name)
    return row, T.pin(raw)


def check_plan(T, L, plan, nonce, original):
    fields(T, plan, "kind nonce guest_plan capture_manifest protected locks debugfs root trust", "Exact export plan fields")
    T.need(plan["kind"] == PLAN and plan["nonce"] == original["nonce"] == nonce and NONCE.fullmatch(nonce),
           "Export plan and original guest nonce differ")
    T.need(plan["capture_manifest"] == CAPTURE_MANIFEST and plan["protected"] == I.PROTECTED
           and plan["locks"] == I.LOCKS and plan["root"] == dict(bytes=L.O.SIZE, uuid=L.O.UUID),
           "Export plan differs from the reviewed capture, paths, package locks or geometry")
    check_pin(T, plan["debugfs"], 1 << 20, "Exact installed debugfs pin required")
    review = I.review(T, original["interpreter_review"])
    keys = original["media"]["keys"]
    T.need(keys["alarm"]["fingerprint"] == I.ALARM
           and review["fingerprint"] not in L.O.HISTORICAL_TEST | {row["fingerprint"] for row in keys.values()},
           "Expected a distinct scoped TEST and pinned ALARM signer")
    T.need(plan["trust"] == {name: review[name] for name in ("fingerprint", "not_before", "not_after")}
           and original["interpreter_media"] == I.media(review), "Export plan and guest review differ")
    scope = run_path(str(HERE / "stage.py"))
    base = {name: original[name] for name in ("kind", "nonce", "manifest", "media")} | {"code": STAGE.BASE_CODE}
    expected, _ = scope["derive"](L, base, review)
    T.need(original == expected, "Extended guest plan and scoped source bytes differ")


def retirement(T, observation, nonce, plan, result_size, root_size):
    fields(T, observation, "kind nonce plan result_disk stopped_root qemu container absence", "Exact stopped observation fields")
    T.need(observation["kind"] == STOPPED and observation["nonce"] == nonce and observation["plan"] == plan,
           "Stopped observation belongs to another selected plan")
    for name, size in (("result_disk", result_size), ("stopped_root", root_size)):
        T.need(check_pin(T, observation[name], size, "Exact " + name + " pin")["bytes"] == size,
               "Stopped disk geometry differs: " + name)
    qemu = fields(T, observation["qemu"], "pid start_ticks exit reaped output_complete timeout signals", "Exact QEMU record")
    T.need(all(type(qemu[key]) is int and 0 < qemu[key] < 2**63 for key in ("pid", "start_ticks"))
           and type(qemu["exit"]) is int and qemu["exit"] == 0 and qemu["reaped"] is True
           and qemu["output_complete"] is True and qemu["timeout"] is False and qemu["signals"] == [],
           "Natural owned QEMU retirement required")
    outer = fields(T, observation["container"], "id exit removed", "Exact outer container record")
    T.need(type(outer["id"]) is str and T.HEX.fullmatch(outer["id"]) and type(outer["exit"]) is int
           and outer["exit"] == 0 and outer["removed"] is True
           and observation["absence"] == [dict(qemu=[], containers=[])] * 2,
           "Natural outer container retirement and two owner absence observations required")
    return qemu


def process_absent(T, qemu):
    try:
        with (Path("/proc") / str(qemu["pid"]) / "stat").open("rb") as stat_file:
            raw = stat_file.read(4097)
    except FileNotFoundError:
        return
    tail = raw.rpartition(b") ")[2].split()
    T.need(0 < len(raw) <= 4096 and len(tail) > 19 and tail[19].isdigit(),
           "Cannot read the exact owner process start tick")
    T.need(int(tail[19]) != qemu["start_ticks"], "Selected QEMU process is still present")


def log_groups(T, raw):
    T.need(type(raw) is str and 0 < len(raw.encode()) <= 64 << 10 and raw.endswith("\n") and "\0" not in raw,
           "Expected bounded complete ALPM transcript")
    groups, active = [], None
    for line in raw.splitlines():
        body = line.partition("] ")[-1]
        T.need(not T.HOOK_FAILURE.search(body.removeprefix("[ALPM-SCRIPTLET] ").encode()),
               "Interpreter ALPM hook or scriptlet failed")
        match = ALPM.fullmatch(line)
        if match is None:
            T.need("[ALPM]" not in line, "Malformed ALPM transcript row")
            continue
        item = match[1]
        if item == "transaction started":
            T.need(active is None, "Nested ALPM transaction")
            active = []
        elif item == "transaction completed":
            T.need(active is not None, "Unmatched ALPM completion")
            groups.append(sorted(active))
            active = None
        elif action := ACTION.fullmatch(item):
            T.need(active is not None, "ALPM package action outside transaction")
            active.append(action.groups())
        else:
            T.need(not item.startswith(("transaction ", "installed ", "removed ", "upgraded ", "downgraded ",
                                         "reinstalled ", "error")) and not T.HOOK_FAILURE.search(item.encode()),
                   "Invalid ALPM action or hook failure")
    T.need(active is None, "Incomplete ALPM transaction")
    return groups


def journal(T, lane, raw):
    old, new = I.versions(I.INVERSE[lane]), I.versions(I.FORWARD[lane])
    groups = [[("upgraded", lane, old[lane] + " -> " + new[lane])],
              [("downgraded", lane, new[lane] + " -> " + old[lane])]]
    for name in I.versions(I.REMOVE[lane]):
        groups[0].append(("installed", name, new[name]))
        groups[1].append(("removed", name, new[name]))
    actual = log_groups(T, raw)
    T.need(actual == [sorted(group) for group in groups], "ALPM journal differs from the exact " + lane + " swaps")
    return actual


def path_pin(T, row, path, pin):
    fields(T, row, "path bytes sha256", "Exact Python mapped image fields")
    T.need(row == dict(path=path, **pin), "Wrong mapped image: " + path)


def perl_pin(T, row, path, pin=None):
    fields(T, row, "path device inode mode bytes sha256", "Exact Perl file identity")
    value = check_pin(T, {name: row[name] for name in ("bytes", "sha256")}, 16 << 20, "Bounded Perl file pin")
    T.need(row["path"] == path and all(type(row[k]) is int and row[k] > 0 for k in ("device", "inode", "mode"))
           and row["mode"] <= 0o7777 and (pin is None or value == pin), "Wrong Perl file identity: " + path)


def perl_xs(T, row, work, root, name, version):
    fields(T, row, "built_perl dso module roundtrip", "Exact scoped XS probe")
    T.need(row["built_perl"] == version and type(row["roundtrip"]) is int and row["roundtrip"] == 1,
           "Wrong XS compile version or round trip")
    base = f"{work}/perl/{root}"
    perl_pin(T, row["dso"], f"{base}/auto/{name}/{name}.so")
    perl_pin(T, row["module"], f"{base}/{name}.pm")


def perl_probe(T, row, phase, work, payload):
    fields(T, row, "phase version uid gid machine page_size interpreter libperl core vendor baseline_xs candidate_xs sentinel",
           "Exact Perl probe fields")
    candidate = phase == "candidate"
    core = "/usr/lib/perl5/5.42/core_perl"
    T.need(row["machine"] == "aarch64" and type(row["page_size"]) is int and row["page_size"] == 16384
           and row["version"] == ("5.42.3" if candidate else "5.42.2"), "Wrong Perl runtime or version")
    for name, relative in (("interpreter", "usr/bin/perl"), ("libperl", core[1:] + "/CORE/libperl.so")):
        perl_pin(T, row[name], "/" + relative, payload[relative])
    modules = {"Compress/Raw/Bzip2.pm", "Compress/Raw/Zlib.pm", "List/Util.pm", "threads.pm"}
    T.need(type(row["core"]) is dict and row["core"].keys() == modules
           and all(row["core"][name] in (core + "/" + name, "/usr/share/perl5/core_perl/" + name) for name in modules)
           and row["vendor"] == {name: "/usr/share/perl5/vendor_perl/" + name
                                 for name in ("Date/Parse.pm", "Error.pm", "Git.pm", "Mail/Address.pm")},
           "Wrong installed Perl core or vendor consumers")
    perl_xs(T, row["baseline_xs"], work, "site", "Asahi629BaselineXS", "5.42.2")
    perl_pin(T, row["sentinel"], work + "/perl/site/operator.txt",
             T.pin(b"Asahi629 ordinary-user Perl sentinel\0preserve\n"))
    if candidate:
        perl_xs(T, row["candidate_xs"], work, "candidate", "Asahi629CandidateXS", "5.42.3")
        T.need(row["candidate_xs"]["dso"]["sha256"] != row["baseline_xs"]["dso"]["sha256"],
               "Candidate XS must be independently compiled")
    else:
        T.need(row["candidate_xs"] is None, "Unexpected candidate XS in the restored or baseline probe")


def python_probe(T, row, phase, payload):
    fields(T, row, "phase python compiled_python uid gid soabi stdlib interpreter libpython dbus caller sentinel"
           " venv_config tcl tkinter_binding tcl_libraries", "Exact Python probe fields")
    candidate = phase == "candidate"
    T.need(row["python"] == ("3.14.8" if candidate else "3.14.7") and row["compiled_python"] == "3.14.7"
           and row["soabi"] == ABI and row["stdlib"] == ["bz2", "decimal", "sqlite3", "zlib", "zstd"],
           "Wrong Python runtime, historical compiler or stdlib")
    for name, path in (("interpreter", "/usr/bin/python3.14"), ("libpython", "/usr/lib/libpython3.14.so.1.0")):
        path_pin(T, row[name], path, payload[path[1:]])
    T.need(type(row["dbus"]) is dict and row["dbus"].keys() == DBUS.keys(), "Both D-Bus ABI consumers required")
    for name, pin in DBUS.items():
        path_pin(T, row["dbus"][name], f"/usr/lib/python3.14/site-packages/{name}.{ABI}.so", pin)
    for name in ("caller", "sentinel", "venv_config"):
        check_pin(T, row[name], 1 << 20, "Bounded Python fixture: " + name)
    T.need(row["sentinel"] == T.pin(b"VALUE = 'asahi629 operator-owned venv sentinel'\n"), "Wrong Python venv sentinel")
    if candidate:
        path_pin(T, row["tkinter_binding"], f"/usr/lib/python3.14/lib-dynload/_tkinter.{ABI}.so", TKINTER)
        paths = ("usr/lib/libtcl8.6.so", "usr/lib/libtk8.6.so")
        T.need(row["tcl"] == "8.6.16" and row["tcl_libraries"] == {
            "/" + p: dict(path="/" + p, **payload[p]) for p in paths}, "Wrong headless Tcl or mapped Tcl/Tk pair")
    else:
        T.need(row["tcl"] is None and row["tkinter_binding"] is None and row["tcl_libraries"] == {},
               "Unexpected Tcl/Tk at a vendor Python checkpoint")


def trust(T, G, row, review):
    fields(T, row, "fingerprint signatures", "Exact interpreter trust report")
    T.need(row["fingerprint"] == review["fingerprint"] and type(row["signatures"]) is dict
           and row["signatures"].keys() == I.OPERANDS.keys(), "All selected interpreter signatures required")
    for label, value in row["signatures"].items():
        fields(T, value, "status proof observed_at", "Exact detached signature observation")
        T.need(type(value["status"]) is str and 0 < len(value["status"].encode()) <= 16 << 10
               and type(value["observed_at"]) is int and review["not_before"] <= value["observed_at"] < review["not_after"],
               "Signature observation must fall inside the selected TEST window")
        raw = value["status"].encode()
        proof = (G.test_signature(T, raw, review, value["observed_at"]) if label in I.PROJECT
                 else G.signature(T, raw, I.ALARM))
        T.need(proof == value["proof"], "Detached signature evidence differs: " + label)


def checkpoint(T, G, row, nonce, review):
    fields(T, row, "kind nonce status trust cleanup lanes", "Exact completed interpreter checkpoint required")
    cleanup = fields(T, row["cleanup"], "runtime_removed db_lock_absent", "Exact interpreter cleanup proof")
    T.need(row["kind"] == I.KIND and row["nonce"] == nonce and row["status"] == I.PASS
           and all(value is True for value in cleanup.values())
           and type(row["lanes"]) is dict and row["lanes"].keys() == I.FORWARD.keys(),
           "Interpreter checkpoint is incomplete or belongs to another run")
    trust(T, G, row["trust"], review)
    work = "/var/tmp/interpreters-" + nonce
    receipts = {}
    for lane, value in row["lanes"].items():
        fields(T, value, "phases transactions log", "Exact completed " + lane + " lane")
        fields(T, value["phases"], "baseline candidate restored", "All three " + lane + " checkpoints required")
        expected = dict(forward=dict(add=I.versions(I.FORWARD[lane]), remove={}, questions=[]),
                        inverse=dict(add=I.versions(I.INVERSE[lane]), remove=I.versions(I.REMOVE[lane]), questions=[]))
        T.need(value["transactions"] == expected, "Unexpected scoped transactions or questions: " + lane)
        logs = journal(T, lane, value["log"])
        probes = {}
        for phase in I.PHASES:
            point = fields(T, value["phases"][phase], "lock protected entries reasons payloads probe", "Exact checkpoint fields")
            labels = I.FORWARD[lane] if phase == "candidate" else I.INVERSE[lane]
            payload = {path: pin for label in labels for path, pin in I.OPERANDS[label]["payloads"].items()}
            T.need(point["lock"] == I.LOCKS[lane if phase == "candidate" else "baseline"]
                   and point["protected"] == I.PROTECTED and type(point["entries"]) is int and point["entries"] == 362
                   and point["reasons"] == dict.fromkeys(I.versions(labels), 1)
                   and all(type(reason) is int for reason in point["reasons"].values()) and point["payloads"] == payload,
                   "Inventory, protected entries, reasons or selected package files differ: " + lane + "/" + phase)
            probe = point["probe"]
            T.need(type(probe) is dict and probe.get("phase") == phase
                   and all(type(probe.get(k)) is int and probe[k] == I.UID for k in ("uid", "gid")),
                   "Wrong ordinary-user probe checkpoint")
            if lane == "perl":
                perl_probe(T, probe, phase, work, payload)
            else:
                python_probe(T, probe, phase, payload)
            probes[phase] = probe
        persistent = ("baseline_xs", "sentinel") if lane == "perl" else ("caller", "sentinel", "venv_config")
        T.need(all(probes[label][name] == probes["baseline"][name] for label in I.PHASES for name in persistent),
               "Existing ordinary-user fixture changed: " + lane)
        receipts[lane] = dict(phases={label: T.pin(T.encoded(probes[label])) for label in I.PHASES},
                              journal=T.pin(value["log"].encode()), actions=logs)
    return receipts


class StoppedRoot:
    """Read only the selected subtrees of a whole ext4 image by inode."""

    def __init__(self, T, invoke):
        self.T, self.invoke = T, invoke
        self.directories = {}

    def entries(self, inode, parent):
        key = inode, parent
        if key not in self.directories:
            lines = self.invoke(f"ls -p <{inode}>", 1 << 20).splitlines()
            self.T.need(len(lines) <= 8192, "Stopped root directory exceeds the entry bound")
            ancestry, body = [], []
            for line in filter(None, lines):
                fields = line.split(b"/")
                self.T.need(len(fields) == 8, "Malformed stopped root directory listing")
                (ancestry if fields[5] in {b".", b".."} else body).append(line)
            entries = {}
            # Installed payload directories exceed the ALPM directory parser's entry limit.
            for offset in range(0, max(1, len(body)), 1000):
                raw = b"\n".join(ancestry + body[offset:offset + 1000]) + b"\n"
                rows, _ = CAPTURE.listing(self.T, lambda _request, _cap: raw, inode, parent)
                self.T.need(not entries.keys() & rows.keys(), "Repeated stopped root directory entry")
                entries.update(rows)
            self.directories[key] = entries
        return self.directories[key]

    def lookup(self, path):
        parent, current = 2, 2
        parts = PurePosixPath(path).parts
        self.T.need(parts and not PurePosixPath(path).is_absolute() and all(part != ".." for part in parts),
                    "Expected a safe relative stopped root path")
        for index, name in enumerate(parts):
            row = self.entries(current, parent).get(name)
            self.T.need(row is not None or index == len(parts) - 1,
                        "Missing restored root path ancestor: " + path)
            if index == len(parts) - 1:
                return row, current
            self.T.need(stat.S_ISDIR(row[1]) and row[2:4] == (0, 0), "Invalid root path ancestor: " + path)
            current, parent = row[0], current
        raise AssertionError("relative stopped root path is empty")

    def file_pin(self, entry, maximum):
        return self.T.pin(CAPTURE.metadata(self.T, self.invoke, entry, maximum))

    def protect(self):
        protected, seen = {}, set()
        pending = [(path, *self.lookup(path)) for path in PROTECTED_ROOTS]
        remaining = 512 << 20
        while pending:
            path, entry, parent = pending.pop()
            self.T.need(len(protected) + len(pending) < 2048 and path not in protected and entry is not None,
                        "Incomplete or oversized protected root namespace")
            inode, mode, uid, gid, size = entry
            self.T.need(inode not in seen and (uid, gid) == (0, 0), "Aliased or non-root protected path")
            seen.add(inode)
            common = dict(mode=stat.S_IMODE(mode), uid=uid, gid=gid)
            if stat.S_ISDIR(mode):
                children = self.entries(inode, parent)
                links = 2 + sum(stat.S_ISDIR(row[1]) for row in children.values())
                details = self.invoke(f"stat <{inode}>", 16 << 10)
                observed = re.findall(rb"(?m)^Links: ([0-9]+)   Blockcount: [0-9]+$", details)
                self.T.need(observed == [str(links).encode()], "Protected directory link count differs")
                protected[path] = dict(common, type="directory", links=links)
                pending.extend((f"{path}/{name}", child, inode) for name, child in children.items())
            else:
                self.T.need(stat.S_ISREG(mode) and type(size) is int, "Expected a protected regular file")
                payload = self.file_pin(entry, min(remaining, 64 << 20))
                remaining -= size
                protected[path] = dict(common, type="file", links=1, pin=payload)
        return protected


def restored_state(T, invoke, local, lock, protected, nonce):
    """Capture real ALPM members and protected files through the pinned read-only reader."""
    rows = T.canonical_lock(lock, 629)
    _directories, files, size = CAPTURE.collect(T, invoke, local, rows)
    reasons = {}
    for name, version in rows.items():
        desc = T.read(local / f"{name}-{version}" / "desc", files[f"{name}-{version}/desc"], cap=256 << 10)
        matches = re.findall(rb"(?m)^%REASON%\n([01])\n\n", desc)
        occurrences = re.findall(rb"(?m)^%REASON%[^\n]*$", desc)
        T.need(len(occurrences) == len(matches) <= 1, "Malformed or duplicate restored install reason: " + name)
        reasons[name] = int(matches[0]) if matches else 0
    T.need(T.pin(T.encoded(reasons)) == I.REASONS, "Restored 629-package install reasons differ")
    root = StoppedRoot(T, invoke)
    independently_protected = root.protect()
    T.need(independently_protected == protected and T.pin(T.encoded(independently_protected)) == I.PROTECTED,
           "Restored root boot and mount files differ from the selected 362 entries")
    payloads = {path: pin for labels in I.INVERSE.values() for label in labels
                for path, pin in I.OPERANDS[label]["payloads"].items()}
    payloads |= {f"usr/lib/python3.14/site-packages/{name}.{ABI}.so": pin for name, pin in DBUS.items()}
    for path, pin in payloads.items():
        entry, _ = root.lookup(path)
        T.need(entry is not None and root.file_pin(entry, pin["bytes"]) == pin, "Restored payload differs: " + path)
    absent = ["var/lib/pacman/db.lck", f"var/tmp/interpreters-{nonce}"]
    absent += sorted(path for label in I.REMOVE["python"] for path in I.OPERANDS[label]["payloads"])
    absent += sorted(I.PERL_ALIASES)
    for path in absent:
        T.need(root.lookup(path)[0] is None, "Transient root path remains: " + path)
    return dict(lock=T.pin(lock), packages=len(rows), reasons=I.REASONS, members=len(files), database_bytes=size,
                protected=I.PROTECTED, protected_entries=len(independently_protected), payloads=payloads, absent=absent)


def read_root(T, path, root, ref, debugfs, local, lock, protected, nonce, observed):
    T.read(path, ref, cap=CAPTURE.MAX_IMAGE, collect=False, observed=observed)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with ExitStack() as stack:
        image_fd = os.open(path, flags)
        stack.callback(os.close, image_fd)
        image = os.fstat(image_fd)
        T.need(T.identity(image) == observed[str(path)] and image.st_uid == os.geteuid(),
               "Expected the exact private stopped root image")
        header, uuid = CAPTURE.ext4(T, image_fd, root["bytes"])
        T.need(uuid == root["uuid"], "Stopped root UUID differs from the reviewed Asahi root")
        tool_fd = os.open(CAPTURE.DEBUGFS, flags)
        stack.callback(os.close, tool_fd)
        tool = os.fstat(tool_fd)
        T.need(stat.S_ISREG(tool.st_mode) and stat.S_IMODE(tool.st_mode) == 0o755 and tool.st_uid == tool.st_gid == 0
               and tool.st_nlink == 1 and 0 < tool.st_size <= 1 << 20
               and T.pin(os.pread(tool_fd, tool.st_size + 1, 0)) == debugfs, "Pinned debugfs reader differs")
        deadline = time.monotonic() + 90

        def invoke(request, cap):
            return CAPTURE.command(T, tool_fd, image_fd, request, cap, deadline)

        result = restored_state(T, invoke, local, lock, protected, nonce)
        T.need(CAPTURE.ext4(T, image_fd, root["bytes"])[0] == header and T.identity(image) == T.identity(os.fstat(image_fd))
               and T.identity(tool) == T.identity(os.fstat(tool_fd)) == T.identity(CAPTURE.DEBUGFS.lstat()),
               "Stopped root or reader changed during independent capture")
        return result | dict(uuid=uuid, superblock=T.pin(header))


def check_result_image(T, reader, result_disk, identity, nonce, *, cap):
    expected = str(UUID(bytes=hashlib.sha256((nonce + ":OV583_RESULT").encode()).digest()[:16]))
    with reader.Ext4Reader(result_disk, max_nodes=64, max_file_bytes=cap) as image:
        _header, uuid = CAPTURE.ext4(T, image.fd, image.size)
        T.need(uuid == image.uuid == expected and T.identity(os.fstat(image.fd)) == identity,
               "Result filesystem does not belong to the selected nonce and disk")


def independent(L, *, plan, plan_sha256, guest_plan, nonce, result_disk, stopped_root, observation,
                observation_sha256):
    T = L.T
    T.need(type(nonce) is str and NONCE.fullmatch(nonce), "One-use nonce is required")
    observed = {}
    selected, selected_pin = canonical(T, T.ordinary(plan), None, 64 << 10, observed)
    T.need(selected_pin["sha256"] == plan_sha256, "Export plan pin differs")
    original, _ = canonical(T, T.ordinary(guest_plan), selected["guest_plan"], 512 << 10, observed)
    check_plan(T, L, selected, nonce, original)
    ended, ended_pin = canonical(T, T.ordinary(observation), None, 64 << 10, observed)
    T.need(ended_pin["sha256"] == observation_sha256, "Stopped owner observation pin differs")
    qemu = retirement(T, ended, nonce, selected_pin, L.C.RESULT_SIZE, selected["root"]["bytes"])
    process_absent(T, qemu)
    result_disk, stopped_root = T.ordinary(result_disk), T.ordinary(stopped_root)
    T.need(result_disk != stopped_root, "Independent result and stopped root images required")
    T.read(result_disk, ended["result_disk"], cap=L.C.RESULT_SIZE, collect=False, observed=observed)
    reader = L.C.module(L.C.PERL / "frozen/independent_readback.py")
    check_result_image(T, reader, result_disk, observed[str(result_disk)], nonce, cap=L.G.INITRAMFS_LIMIT)

    with tempfile.TemporaryDirectory(prefix="asahi629-interpreters-readback-") as work:
        private = Path(work)
        evidence = private / "evidence"
        L.export(reader, result_disk, evidence, held=False)
        result = L.review(evidence, original, held=False)
        T.need(result["status"] == L.G.PASS, "Original Asahi629 transaction evidence held")
        traces = checkpoint(T, L.G, result["interpreter_checkpoint"], nonce, selected["trust"])
        lock = T.read(evidence / "rollback.lock", I.LOCKS["baseline"], cap=64 << 10)
        protected = T.decode(T.read(evidence / "platform-state.json", result["platform_state"], cap=2 << 20))["rollback"]
        T.need(len(protected) == 362 and T.pin(T.encoded(protected)) == I.PROTECTED,
               "Original Asahi rollback protected snapshot differs")
        restored = read_root(T, stopped_root, selected["root"], ended["stopped_root"], selected["debugfs"],
                             private / "alpm", lock, protected, nonce, observed)
    T.read(result_disk, ended["result_disk"], cap=L.C.RESULT_SIZE, collect=False, observed=observed)
    T.unchanged(observed)
    process_absent(T, qemu)
    return dict(kind=READBACK, status="PASS_STOPPED_ASAHI629_INTERPRETERS", nonce=nonce, plan=selected_pin,
                observation=ended_pin, disks=dict(result=ended["result_disk"], root=ended["stopped_root"]),
                retirement=dict(qemu_pid_start_absent_at_readback=True, container_and_scans="PINNED_OWNER_EVIDENCE"),
                original_asahi=L.G.PASS, stopped_root=restored, traces=traces,
                runtime_scope="VALIDATED_STOPPED_GUEST_TRANSCRIPTS", physical_hardware="NOT RUN")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("plan", "guest-plan", "result-disk", "stopped-root", "observation"):
        cli.add_argument("--" + name, type=Path, required=True)
    for name in ("plan-sha256", "nonce", "observation-sha256"):
        cli.add_argument("--" + name, required=True)
    args = cli.parse_args()
    L = STAGE.legacy()
    try:
        receipt = independent(L, **vars(args))
    except (ValueError, OSError, KeyError, TypeError, IndexError) as error:
        cli.exit(1, f"Stopped interpreter evidence refused: {error}\n")
    print(L.T.encoded(receipt).decode(), end="")


if __name__ == "__main__":
    main()
