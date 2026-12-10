# SPDX-License-Identifier: MIT
"""Verify the candidate portal proof and package state after the owner retires."""

import argparse
import json
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace
from uuid import UUID

HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "actor.py")))
S = A.S
O = SimpleNamespace(**run_path(str(HERE / "owner.py")))
need, pin, read = S.need, S.pin, S.read
PACKET = "91824991747734905956fffc7b44e0516361bf525c27c0fabec82cdebe371f32"
RAW_SHA = "7a90fc24986b857dca6ceb08fdc312e582b858a806146f798f8fcde638828602"
TOOLS = {
    "/usr/bin/debugfs": {"bytes": 218712, "sha256": "41d0fc883db19d89f65503ce3cd1c016bd7a33ad750f28a349c050742de0e9b1"},
    "/usr/bin/e2fsck": {"bytes": 405720, "sha256": "3287fdce1c7f9ffadc760e24fbae88a0ecd9abe7536f2f60725c9bfbd480333d"},
}
STATUS = "PASS_STOPPED_CANDIDATE_GLIB_WAYLAND_AND_SCREENCAST"
SCREENCAST_ONLY_STATUS = "PASS_STOPPED_CANDIDATE_GLIB_SCREENCAST_ONLY"
NATIVE_ONLY_STATUS = "PASS_STOPPED_CANDIDATE_GLIB_NATIVE_WAYLAND_ONLY"
PROFILE_CHECKS = {
    S.P.COMBINED: (STATUS, {"documents": "PASS", "wayland_frame_callback": "PASS", "hyprland_portal_screencast": "PASS"}),
    S.P.SCREENCAST_ONLY: (SCREENCAST_ONLY_STATUS, {"documents": "PASS", "hyprland_portal_screencast": "PASS"}),
    S.P.NATIVE_ONLY: (NATIVE_ONLY_STATUS, {"documents": "PASS", "wayland_frame_callback": "PASS"}),
}


def owner(path, digest, prepared, plan):
    C = A.L["C"]
    raw = read(path / "owner-terminal.json", 128 << 10)
    need(pin(raw)["sha256"] == digest, "Selected terminal owner digest differs")
    report = C.json_body(raw, canonical=True)
    need(report["status"] == O.GUARDED_PASS and report["case"] == "live" and report["nonce"] == plan["nonce"]
         and report["preparation"] == prepared and report["scope_exit"] == report["attach_exit"] == report["container"]["exit"] == 0
         and report["container"]["oom_killed"] is False and report["expected_argv_sha256"] ==
         S.CAPSULE.argv_digest(S.qemu(plan, plan["code"][S.P.LANE + "guest.py"])), "Independent guarded owner did not pass")
    rows = report["absence"]
    need(type(rows) is list and len(rows) == 2 and rows[0]["time_ns"] < rows[1]["time_ns"]
         and all(row == {"time_ns": row["time_ns"], "scope": False, "container": False, "qemu": []} for row in rows),
         "Expected two independent retirements of the scope, container and QEMU")
    evidence = path / "actor/qt629"
    checked = read(evidence / "report.json", 128 << 10)
    need(pin(checked) == report["actor_report"], "Stopped actor receipt differs")
    actor = C.json_body(checked, canonical=True)
    need(actor["status"] == A.ACTOR_PASS and actor["preparation"] == prepared and actor["authority"] == report["authority"]
         and actor["nonce"] == plan["nonce"] and actor["originals_verified"] is True
         and actor["cleanup"] == {"qemu_absent_twice": True, "readonly_media_absent": True,
                                  "scratch_retained_for_independent_stop": True}
         and not any((evidence / path).exists() for path in ("boot.raw", "inputs.raw", "ScreenCast-Image")),
         "Actor outcome changed after retirement")
    qemu = read(evidence / "qemu.json", 128 << 10)
    qrow = A.RUNTIME.receipt(evidence / "qemu.json")
    need(pin(qemu) == report["raw"]["qemu"] == actor["qemu"] and A.RUNTIME.natural(qrow)
         and S.CAPSULE.argv_digest(qrow["argv"]) == report["expected_argv_sha256"], "Exact natural QEMU receipt differs")
    return report, pin(raw), actor


def guest(observed, staged, plan, prepared):
    receipt = json.loads(observed, object_pairs_hook=S.unique)
    need(S.wire(receipt) == observed and receipt.keys() == {
         "kind", "status", "nonce", "plan_sha256", "boot_id", "machine", "page_size", "candidate", "before_and_after",
         "proof", "physical_m2", "composition_approval"}, "Malformed guest result")
    nonce = plan["nonce"]
    boot = receipt["boot_id"]
    expected_kind, expected_status = S.guest_labels(plan["profile"])
    need(receipt["kind"] == expected_kind and receipt["status"] == expected_status and receipt["nonce"] == nonce
         and receipt["machine"] == "aarch64" and receipt["page_size"] == 16384 and str(UUID(boot)) == boot
         and receipt["plan_sha256"] == prepared["plan"]["sha256"] and receipt["candidate"] == plan["candidate"]
         and receipt["before_and_after"] == {"packages": S.SERVICE_INPUTS["candidate.lock"], "package_count": 629,
                                             "protected": S.SERVICE_INPUTS["platform.lock.json"], "protected_entries": 362}
         and receipt["physical_m2"] == "NOT RUN" and receipt["composition_approval"] == "UNAPPROVED",
         "Guest selection or package and platform verification differs")
    fuse = staged / "stage/code" / S.P.FUSE
    documents = run_path(str(fuse / "receipt.py"))["validate"]
    portal = run_path(str(fuse / "screencast_receipt.py"))["validate"]
    portal(receipt["proof"], nonce, documents)
    return receipt


def clone(path, packet, before, plan):
    source = S.REPO / "scripts/integration/asahi629_glib_recovery/raw_ext4.py"
    need(pin(read(source, 128 << 10))["sha256"] == RAW_SHA, "Independent stopped ext4 reader differs")
    readback = run_path(str(source))["observe"]
    stopped = readback(path, packet, phase="candidate", packet_sha256=PACKET, tools=TOOLS, repository=S.REPO)
    root, sealed = stopped["root"], plan["candidate"]
    keys = ("dev", "inode", "bytes", "nlink")
    need(tuple(root[key] for key in keys) == tuple(before[key] for key in keys) and before["pin"] == S.SEALED_ROOT
         and before["dev"] == sealed["dev"] and before["inode"] != sealed["inode"]
         and before["nlink"] == 1 and before["bytes"] == sealed["bytes"] and before["observed_at_ns"] < root["at_ns"]
         and root["uuid"] == sealed["uuid"] and root["state_sha256"] == sealed["state_sha256"]
         and root["fsck_exit"] == 0, "After retirement the candidate clone differs from the exact sealed state")
    return root


def verify(staged, run, packet, *, preparation_sha, owner_sha):
    prepared, prepare_pin, plan = A.selection(staged / "preparation.json", staged / "stage", prepared_pin=preparation_sha)
    report, owner_pin, actor = owner(run, owner_sha, prepare_pin, plan)
    evidence = run / "actor/qt629"
    result_pin = actor["result_disk"]
    need(result_pin == report["raw"]["result"], "Independent result image pin differs")
    observed = A.read_result(evidence / "result.raw", plan["nonce"], result_pin)
    need(pin(observed) == actor["guest_receipt"], "Stopped guest result differs from the retired actor")
    serial = read(evidence / "qemu.stdout", 1 << 20)
    need(pin(serial) == actor["serial"] == report["raw"]["uart"], "Stopped serial evidence differs")
    A.exact_uart(serial, plan["nonce"], pin(observed)["sha256"])
    receipt = guest(observed, staged, plan, prepared)
    source = Path(prepared["root"]["path"])
    before = S.same_candidate(source, plan["candidate"])
    clone_after = clone(evidence / "scratch.raw", packet, actor["clone_before"], plan)
    need(S.same_candidate(source, plan["candidate"]) == before, "Sealed candidate changed during independent readback")
    status, checks = PROFILE_CHECKS[plan["profile"]]
    return {"status": status,
            "nonce": plan["nonce"], "preparation": prepare_pin, "owner": owner_pin,
            "sealed_candidate": plan["candidate"], "stopped_clone": clone_after, "result_image": result_pin,
            "checks": checks,
            "guest": receipt, "physical_m2": "NOT RUN", "composition_approval": "UNAPPROVED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("staged", "run", "packet", "receipt"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--preparation-sha256", required=True)
    parser.add_argument("--owner-sha256", required=True)
    args = parser.parse_args()
    data = S.wire(verify(args.staged, args.run, args.packet, preparation_sha=args.preparation_sha256,
                         owner_sha=args.owner_sha256))
    S.write(args.receipt, data)
    print(S.wire(pin(data)).decode("ascii"), end="")


if __name__ == "__main__":
    main()
