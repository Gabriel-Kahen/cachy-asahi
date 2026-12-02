#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independently read and join a stopped Asahi629 two-service run."""

import argparse
import hashlib
import os
from pathlib import Path
from runpy import run_path
import stat
import subprocess
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
P = SimpleNamespace(**run_path(str(HERE / "service_protocol.py")))
C, need, pin = P.C, P.need, P.pin
OWNER_KIND = "ASAHI629_DESKTOP_STOPPED_OWNER_V1"
RESULT_READER = REPO / "scripts/integration/arm16k_perl5423_vm/frozen/independent_readback.py"
RESULT_READER_SHA = "8fb8c2c32dc5a40998bf31cc5727768f88ce51e423b7090cfb702116bdc9b5d3"
ROOT_READER_SHA = "7a90fc24986b857dca6ceb08fdc312e582b858a806146f798f8fcde638828602"


def checked(path, limit, expected):
    raw = C.read(path, limit)
    need(pin(raw) == expected, f"Selected evidence digest differs: {path.name}")
    return raw


def selected_json(path, limit, sha):
    raw = C.read(path, limit)
    need(pin(raw)["sha256"] == sha, f"Selected receipt digest differs: {path.name}")
    return P.canonical(raw), raw


def owner_check(owner, selection, binding_data, host_boot, now):
    fields = {"kind", "nonce", "boot_id", "host_boot_id", "binding_sha256", "result_uuid",
              "qemu", "started_ns", "qemu_exited_ns", "outer_exited_ns", "qemu_exit", "outer_exit",
              "natural", "absence", "result", "uart", "qmp", "entry_root"}
    need(set(owner) == fields and owner["kind"] == OWNER_KIND and owner["nonce"] == selection["nonce"]
         and owner["host_boot_id"] == host_boot and owner["binding_sha256"] == pin(binding_data)["sha256"]
         and owner["result_uuid"] == P.media_uuid(owner["nonce"], "result")
         and owner["natural"] is True and type(owner["qemu_exit"]) is type(owner["outer_exit"]) is int
         and owner["qemu_exit"] == owner["outer_exit"] == 0, "Stopped owner, guest selection, or natural exit differs")
    qemu = owner["qemu"]
    need(set(qemu) == {"pid", "pid_namespace", "start_ticks"} and all(C.positive(val) for val in qemu.values()),
         "Missing independent QEMU process identity")
    absences = owner["absence"]
    need(type(absences) is list and len(absences) == 2 and
         all(set(row) == {"at_ns", "scope", "containers", "qemu"} and C.positive(row["at_ns"])
             and row["scope"] is False and row["containers"] == row["qemu"] == [] for row in absences),
         "Two independent scope, container and QEMU absences required")
    start, qexit, outer = (owner[key] for key in ("started_ns", "qemu_exited_ns", "outer_exited_ns"))
    need(all(C.positive(val) for val in (start, qexit, outer))
         and start < qexit <= outer < absences[0]["at_ns"] < absences[1]["at_ns"] < now,
         "Stopped owner lifetime or observation order differs")
    for key, cap in (("result", P.RESULT_BYTES), ("uart", 256 << 10), ("qmp", 256 << 10), ("entry_root", 512 << 10)):
        row = owner[key]
        need(set(row) == {"bytes", "sha256"} and C.positive(row["bytes"]) and row["bytes"] <= cap
             and C.matches(row["sha256"], r"[0-9a-f]{64}"), f"Unusable owner evidence pin: {key}")
    need(owner["result"]["bytes"] == P.RESULT_BYTES, "Wrong owned result disk size")
    return P.run_context(selection, owner["boot_id"])


def stable(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def same_seal(image, seal):
    info = image.lstat()
    need(image.resolve(strict=True) == image and stat.S_ISREG(info.st_mode)
         and stat.S_IMODE(info.st_mode) == 0o400 and info.st_uid == os.geteuid()
         and (info.st_dev, info.st_ino, info.st_size, info.st_nlink)
         == (seal["dev"], seal["inode"], seal["bytes"], seal["nlink"]), "Frozen A stat identity changed")
    return stable(info)


def hash_result(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
         and info.st_size == P.RESULT_BYTES and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
         "Expected an exact private stopped result image")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        need(stable(os.fstat(stream.fileno())) == stable(info), "Stopped result opened a different inode")
        digest = hashlib.sha256()
        remaining = P.RESULT_BYTES
        while remaining:
            block = stream.read(min(remaining, 1 << 20))
            need(block, "Short stopped result read")
            digest.update(block)
            remaining -= len(block)
        need(not stream.read(1) and stable(os.fstat(stream.fileno())) == stable(path.lstat()) == stable(info),
             "Stopped result changed during read")
    return {"bytes": P.RESULT_BYTES, "sha256": digest.hexdigest()}, stable(info)


def load_exact(path, sha):
    raw = C.read(path, 128 << 10)
    need(pin(raw)["sha256"] == sha, f"Independent reader source differs: {path}")
    env = {"__file__": str(path), "__name__": "asahi629_services_reader"}
    exec(compile(raw, str(path), "exec"), env)
    return env


def result_files(path, expected_uuid, expected_pin):
    checked_image = hash_result(path)
    need(checked_image[0] == expected_pin, "Stopped result disk bytes differ from the independent owner")
    reader = load_exact(RESULT_READER, RESULT_READER_SHA)["Ext4Reader"]
    result = {}
    with reader(path, max_nodes=32, max_file_bytes=P.MAX_RESULT) as disk:
        sb = disk.read(1024, 1024)
        need(disk.uuid == expected_uuid and not disk.incompat & 4 and sb[58:60] == b"\x01\x00",
             "Stopped result filesystem UUID differs or requires recovery")
        nodes = disk.inventory()["nodes"]
        need(set(nodes) == P.RESULT_FILES | {".", "lost+found"}
             and all(nodes[name]["type"] == "directory" for name in (".", "lost+found")),
             "Unexpected stopped result files")
        for name in sorted(P.RESULT_FILES):
            row = nodes[name]
            need(row["type"] == "file" and row["uid"] == row["gid"] == 0 and row["mode"] == 0o600
                 and row["links"] == 1 and 0 < row["size"] < P.MAX_RESULT, "Unexpected stopped result inode")
            fields, raw = disk.inode(row["inode"])
            body = b"".join(disk.chunks(fields, raw))
            need(pin(body) == {"bytes": row["size"], "sha256": row["sha256"]}, "Stopped result inode changed")
            result[name] = body
    need(hash_result(path) == checked_image, "Stopped result changed while decoding")
    return result


def root_readbacks(selection, binding, owner, entry, stopped, a_state):
    seal = selection["sealed_candidate"]["record"]
    before, after = entry["root"], stopped["root"]
    keys = ("dev", "inode", "bytes", "nlink")
    need(all(type(row[key]) is int and row[key] > 0 for row in (before, after) for key in (*keys, "at_ns"))
         and tuple(before[key] for key in keys) == tuple(after[key] for key in keys)
         and before["dev"] == seal["dev"] and before["inode"] != seal["inode"]
         and before["nlink"] == 1 and before["bytes"] == seal["bytes"]
         and before["sha256"] == seal["sha256"]
         and C.matches(after["sha256"], r"[0-9a-f]{64}")
         and seal["at_ns"] < before["at_ns"] < owner["started_ns"] < owner["absence"][-1]["at_ns"] < after["at_ns"],
         "Desktop clone or independent readback custody differs")
    for observed in (entry, stopped):
        root_candidate(observed, seal, selection, binding, a_state)


def root_candidate(observed, seal, selection, binding, a_state):
    root, state = observed["root"], observed["state"]
    need(root["fsck_exit"] == observed["e2fsck"]["exit"] == 0
         and root["uuid"] == state["ext4_uuid"] == P.ROOT_UUID
         and pin(P.encode(state))["sha256"] == root["state_sha256"] == seal["state_sha256"]
         and state == a_state and state["alpm"]["inventory"] == C.CANDIDATE
         and state["alpm"]["protected"] == selection["protected_inventory"]
         and state["alpm"]["glib_install_reason"] == 1
         and state["initramfs"] == binding["initramfs"]
         and len(state["platform"]) == 362 and pin(P.encode(state["platform"])) == C.PLATFORM,
         "Independent stopped candidate lock, platform, initramfs or state differs")

def serial_data(owner, uart, qmp, run, binding_data, guest):
    need(pin(uart) == owner["uart"] and pin(qmp) == owner["qmp"], "Stopped UART or QMP pin differs")
    lines = [line.rstrip(b"\r") for line in uart.split(b"\n") if line.startswith(P.KIND.encode() + b" ")]
    need(lines == [P.marker(run, binding_data, guest)], "Missing, conflicting or stale boot-bound UART completion")
    rows = [C.decode(line) for line in qmp.splitlines()]
    need(rows and "QMP" in rows[0]
         and [row.get("data") for row in rows if row.get("event") == "SHUTDOWN"]
         == [{"guest": True, "reason": "guest-shutdown"}] and not any(row.get("event") == "RESET" for row in rows),
         "Independent guest-originated shutdown is missing or conflicting")


def join(results, selection, binding_data, owner, uart, qmp, packages):
    run = P.run_context(selection, owner["boot_id"])
    need(set(results) == P.RESULT_FILES, "Incomplete or unexpected stopped service export")
    manifest = P.canonical(results["guest.json"])
    need(manifest == {"kind": P.KIND, "status": "PASS_SERVICE_COLLECTION", "run": run, "binding": pin(binding_data),
                      "result_uuid": owner["result_uuid"], "input_uuid": P.media_uuid(run["nonce"], "input"),
                      "files": {key: pin(results[key]) for key in P.RESULT_DATA},
                      "masked_units": {name: {"load": "masked", "active": "inactive"} for name in P.MASKS},
                      "cgroup_quiet_twice": True}, "Guest export manifest, role pins or ownership differs")
    serial_data(owner, uart, qmp, run, binding_data, results["guest.json"])
    for phase in ("before", "after"):
        need(C.candidate(results[phase + ".lock"]) == packages
             and pin(results[phase + "-platform.json"]) == C.PLATFORM, "Guest candidate or protected platform differs")
    for role in P.ROLE_NAMES:
        P.check_role(role, results[role + ".json"], run, selection, packages)
    return {"status": "PASS_STOPPED_ASAHI629_GLIB_SERVICES_ONLY", "run": run, "checks": dict.fromkeys(P.ROLE_NAMES, "PASS"),
            "binding": pin(binding_data), "guest_manifest": pin(results["guest.json"]),
            "result_image": owner["result"], "protected_entries": 362,
            "vendor_tiffgt": "NOT RUN", "hyprland_portal": "NOT RUN", "physical_m2": "NOT RUN",
            "composition_approval": "UNAPPROVED"}


def readback(args):
    binding, raw = selected_json(args.binding, 4096, args.binding_sha256)
    selection_raw = checked(args.selection, 32 << 10, binding["selection"])
    selection = P.canonical(selection_raw)
    P.selected(binding, selection, selection_raw)
    owner, owner_raw = selected_json(args.owner, 16 << 10, args.owner_sha256)
    owner_check(owner, selection, raw, Path("/proc/sys/kernel/random/boot_id").read_text().strip(), time.monotonic_ns())
    uart = checked(args.uart, 256 << 10, owner["uart"])
    qmp = checked(args.qmp, 256 << 10, owner["qmp"])
    stage_lock = C.candidate(checked(args.candidate_lock, 16 << 10, C.CANDIDATE))
    report = join(result_files(args.result, owner["result_uuid"], owner["result"]), selection, raw, owner, uart, qmp,
                  stage_lock)

    ref = selection["sealed_candidate"]
    seal_file = Path(ref["path"])
    seal_at_entry = same_seal(seal_file, ref["record"])
    candidate_ref = selection["receipts"]["raw_ext4"]
    a = P.canonical(checked(Path(candidate_ref["path"]), 512 << 10, candidate_ref["pin"]))
    need(a["root"] == ref["record"], "Pinned sealed-source ext4 receipt differs")
    entry = P.canonical(checked(args.entry_root, 512 << 10, owner["entry_root"]))
    clone = args.stopped_root.absolute()
    node = clone.lstat()
    root = entry["root"]
    root_candidate(entry, ref["record"], selection, binding, a["state"])
    need(root["at_ns"] < owner["started_ns"] and root["sha256"] == ref["record"]["sha256"],
         "Independent clone entry does not precede the owned guest")
    need(clone.resolve(strict=True) == clone and stat.S_ISREG(node.st_mode) and clone != seal_file
         and node.st_uid == os.geteuid() and not node.st_mode & 0o022
         and (node.st_dev, node.st_ino, node.st_size, node.st_nlink)
         == (root["dev"], root["inode"], root["bytes"], root["nlink"])
         and (node.st_dev, node.st_ino) != (ref["record"]["dev"], ref["record"]["inode"]),
         "Stopped root must be the independently observed disposable clone")
    packet = selection["receipts"]["packet"]
    reader = load_exact(args.root_reader, ROOT_READER_SHA)
    observed = reader["observe"](clone, Path(packet["path"]).parent, phase="candidate",
                                 packet_sha256=packet["pin"]["sha256"], tools=a["tools"], repository=REPO)
    need(same_seal(seal_file, ref["record"]) == seal_at_entry, "Frozen A changed during stopped readback")
    root_readbacks(selection, binding, owner, entry, observed, a["state"])
    return report | {"owner": pin(owner_raw), "entry_root": owner["entry_root"], "stopped_root": observed["root"],
                     "uart": owner["uart"], "qmp": owner["qmp"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ("binding", "selection", "owner", "uart", "qmp", "candidate-lock", "result", "entry-root",
                 "stopped-root", "root-reader"):
        parser.add_argument("--" + role, type=Path, required=True)
    parser.add_argument("--binding-sha256", required=True)
    parser.add_argument("--owner-sha256", required=True)
    args = parser.parse_args()
    try:
        print(P.encode(readback(args)).decode(), end="")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Stopped desktop service readback HOLD: {error}\n")


if __name__ == "__main__":
    main()
