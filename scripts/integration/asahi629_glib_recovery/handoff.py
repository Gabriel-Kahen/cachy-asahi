#!/usr/bin/env python3
"""Validate independently selected host observations of a stopped A-to-B handoff."""
import argparse
import json
from pathlib import Path
import re

from common import encode, need, pin, read
HEX32 = re.compile(r"[0-9a-f]{32}")
HEX64 = re.compile(r"[0-9a-f]{64}")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ROOT_BYTES = 16 << 30
ROOT_UUID = "725346d2-f127-47bc-b464-9dd46155e8d6"


def digest(value):
    return isinstance(value, str) and HEX64.fullmatch(value) is not None


def number(value):
    return type(value) is int and value > 0


def owner(record):
    need(isinstance(record, dict) and record.keys() == {
        "nonce", "container", "host_boot", "guest_boot", "qemu",
        "started_ns", "exited_ns", "outer_exited_ns", "qemu_exit",
        "outer_exit", "natural", "absence", "result_uuid", "binding_sha256",
    }, "Invalid ownership record")
    need(digest(record["container"]) and digest(record["binding_sha256"])
         and HEX32.fullmatch(record["nonce"])
         and all(UUID.fullmatch(record[name]) for name in ("host_boot", "guest_boot", "result_uuid")),
         "Invalid owner identifiers")
    qemu = record["qemu"]
    need(qemu.keys() == {"pid", "start_ticks", "pid_namespace"} and all(map(number, qemu.values())),
         "Invalid QEMU identity")
    start, qexit, oexit = (record[f"{name}_ns"] for name in ("started", "exited", "outer_exited"))
    need(all(map(number, (start, qexit, oexit))) and start < qexit <= oexit
         and record["natural"] is True
         and type(record["qemu_exit"]) is type(record["outer_exit"]) is int
         and record["qemu_exit"] == record["outer_exit"] == 0, "Natural owned retirement required")
    rows = record["absence"]
    need(isinstance(rows, list) and len(rows) == 2
         and all(row.keys() == {"at_ns", "qemu", "containers"} and number(row["at_ns"])
                 and row["qemu"] == row["containers"] == [] for row in rows)
         and oexit < rows[0]["at_ns"] < rows[1]["at_ns"],
         "Two ordered post-retirement empty owner censuses required")
    return rows[-1]["at_ns"]


def root(record):
    need(record.keys() == {"at_ns", "dev", "inode", "nlink", "bytes", "sha256", "uuid", "fsck_exit",
                           "state_sha256"} and all(number(record[x]) for x in ("at_ns", "dev", "inode"))
         and type(record["nlink"]) is int and record["nlink"] == 1 and record["bytes"] == ROOT_BYTES
         and record["uuid"] == ROOT_UUID and digest(record["sha256"]) and digest(record["state_sha256"])
         and type(record["fsck_exit"]) is int and record["fsck_exit"] == 0, "Invalid stopped root observation")
    return record["dev"], record["inode"]


def check(a, b, packet_sha256):
    need(a.keys() == {"packet_sha256", "owner", "sealed"} and b.keys() == {
        "packet_sha256", "owner", "sealed_a_binding_sha256", "entry", "stopped", "frozen_a_rechecked",
    } and a["packet_sha256"] == b["packet_sha256"] == packet_sha256 and digest(packet_sha256),
         "Packet or observation framing differs")
    seen_a, seen_b = owner(a["owner"]), owner(b["owner"])
    a_owner, b_owner = a["owner"], b["owner"]
    need(a_owner["host_boot"] == b_owner["host_boot"]
         and all(a_owner[k] != b_owner[k] for k in ("nonce", "container", "guest_boot", "qemu", "result_uuid",
                                                   "binding_sha256")),
         "Expected two distinct owners and guest boots on a common host monotonic clock")
    sealed, entry, stopped, frozen = a["sealed"], b["entry"], b["stopped"], b["frozen_a_rechecked"]
    a_file, entry_file, stopped_file, frozen_file = (root(x) for x in (sealed, entry, stopped, frozen))
    need(seen_a < sealed["at_ns"] < entry["at_ns"] < b_owner["started_ns"]
         and seen_b < stopped["at_ns"] < frozen["at_ns"], "Root readback must bracket separate lifetimes")
    need(b["sealed_a_binding_sha256"] == pin(encode(a))["sha256"],
         "B did not bind the selected A observation")
    need(a_file == frozen_file and entry_file == stopped_file and entry_file != a_file
         and a_file[0] == entry_file[0]
         and all(sealed[k] == entry[k] == frozen[k] for k in ("sha256", "state_sha256")),
         "Same-filesystem reflink custody or frozen A bytes differ")


def observe(path, selected):
    need(digest(selected), "Expected selected observation SHA-256")
    body = read(path.absolute(), cap=64 << 10)
    value = json.loads(body)
    need(pin(body)["sha256"] == selected and encode(value) == body,
         "Observation digest or canonical encoding differs")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet-sha256", required=True)
    for role in ("a", "b"):
        parser.add_argument("--" + role, type=Path, required=True)
        parser.add_argument("--" + role + "-sha256", required=True)
    args = parser.parse_args()
    check(observe(args.a, args.a_sha256), observe(args.b, args.b_sha256), args.packet_sha256)
    print('{"status":"PASS_OBSERVATION_JOIN_ONLY"}')


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise SystemExit(f"Observation join refused: {exc}") from exc
