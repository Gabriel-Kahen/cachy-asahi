# SPDX-License-Identifier: MIT
"""Independently seal A or read and join B's exact stopped serial inverse."""
import argparse
import json
import os
from pathlib import Path
from runpy import run_path
import stat
import sys
from tempfile import TemporaryDirectory
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
from common import (PACKET_SHA, ROOT_BYTES, ROOT_UUID, SHA, absolute, dump, encode, identity,
                    json_file, need, pin, read, syncdir, write)
from cold_actor import disk_uuid
from console import frames, shutdown, ROLES
import handoff

GUEST_KIND = "ASAHI629_GLIB_RECOVERY_B_GUEST_V1"
ROLE_FILES = {name + ".json" for name in (*ROLES, "cleanup")}
STATUS_FILES = {f"trust-{v}.status" for v in ("2.88.3-1", "2.90.1-1")}
RESULT_FILES = ROLE_FILES | STATUS_FILES | {"inverse.alpm.log"}
READER = REPO / "scripts/integration/arm16k_perl5423_vm/frozen/independent_readback.py"
ALPM_TOOLS = {"/usr/bin/debugfs", "/usr/bin/e2fsck"}


def actor_report(phase, actor, owner):
    row, _ = json_file(actor, cap=2 << 20)
    handoff.owner(owner)
    need(owner["host_boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
         and owner["absence"][-1]["at_ns"] < time.monotonic_ns()
         and owner["nonce"] == row["nonce"] and row["authority_sha256"] == owner["binding_sha256"],
         "Terminal owner and actor report differ")
    if phase == "A":
        need(row["status"] == "PASS_DISPOSABLE_ASAHI_629_THREE_VERSION_REVERSE"
             and row["cleanup"]["qemu_absent_twice"] and row["cleanup"]["disposable_media_absent"]
             and row["glib_forward"]["boot_id"] == owner["guest_boot"],
             "Lifetime A did not complete its retained forward")
        qemu = row["qemu_process"]
        need(qemu == owner["qemu"] | {key: owner[key] for key in ("started_ns", "exited_ns")},
             "Lifetime A process ownership differs")
    else:
        need(row["status"] == "STOPPED_AWAITING_INDEPENDENT_READBACK" and row["retirement"]["passed"] is True
             and row["cancelled"] is False and row["console"]["boot_id"] == owner["guest_boot"]
             and row["qemu"] == owner["qemu"] and row["result_uuid"] == owner["result_uuid"]
             and all(row[k] == owner[k] for k in ("started_ns", "exited_ns")), "Lifetime B ownership differs")
    return row


def raw(image, packet, phase, tools, expected_image=None):
    source = run_path(str(HERE / "raw_ext4.py"))
    return source["observe"](image, packet, phase=phase, packet_sha256=PACKET_SHA, tools=tools,
                             expected_image=expected_image, repository=REPO)


def result_reader():
    return run_path(str(READER))["Ext4Reader"]


def collect_a(worker, stage, stage_pin, packet, owner, tools, destination):
    worker = absolute(worker)
    need(not os.path.lexists(destination), "Sealed output must be fresh")
    report = actor_report("A", worker / "report.json", owner)
    expected_uuid = disk_uuid_legacy(owner["nonce"])
    need(owner["result_uuid"] == expected_uuid, "Unexpected Lifetime A evidence disk UUID")
    f = run_path(str(HERE / "forward.py"))
    legacy = f["S"].legacy()
    _, version = json_file(stage / f["STAGE"], stage_pin)
    _, plan = f["checked_stage"](legacy, stage, version, owner["nonce"])
    result_disk = worker / "result.raw"
    legacy.T.read(result_disk, report["result_disk"], cap=64 << 20, collect=False)
    with result_reader()(result_disk, max_nodes=64, max_file_bytes=14 << 20) as view:
        need(view.uuid == expected_uuid, "Lifetime A evidence disk identity differs")
    with TemporaryDirectory(dir=destination.parent, prefix=".asahi629-evidence-") as directory:
        evidence = Path(directory) / "evidence"
        legacy.export(result_reader_namespace(), result_disk, evidence, held=False)
        result = f["readback_candidate"](legacy, evidence, plan, held=False)
        need(result["glib_forward"] == report["glib_forward"], "Reopened A evidence differs from actor report")
    legacy.T.read(result_disk, report["result_disk"], cap=64 << 20, collect=False)
    pending = worker / f["PENDING"]
    acquired = raw(pending, packet, "candidate", tools)
    descriptor = acquired["root"]
    p = pending.lstat()
    expected = report["pending_root"]
    need((p.st_dev, p.st_ino, p.st_size, stat.S_IMODE(p.st_mode)) ==
         (expected["device"], expected["inode"], expected["bytes"], 0o400)
         and (p.st_dev, p.st_ino) == (descriptor["dev"], descriptor["inode"])
         and identity(p) == identity(pending.lstat())
         and destination.parent.stat().st_dev == p.st_dev,
         "Pending root custody or same-filesystem seal differs")
    observation = {"packet_sha256": PACKET_SHA, "owner": owner, "sealed": descriptor}
    destination.mkdir(mode=0o700)
    dump(destination / "raw-ext4.json", acquired)
    target = destination / "candidate.raw"
    pending.rename(target)
    try:
        after = target.lstat()
        need((after.st_dev, after.st_ino, after.st_nlink) == (p.st_dev, p.st_ino, 1),
             "Seal path does not identify the observed stopped image")
        syncdir(worker)
        syncdir(destination)
        dump(destination / "a-observation.json", observation)
        syncdir(destination)
        syncdir(destination.parent)
    except BaseException:
        (destination / "a-observation.json").unlink(missing_ok=True)
        target.rename(pending)
        raise
    return observation


def disk_uuid_legacy(nonce):
    from hashlib import sha256
    return str(UUID(bytes=sha256((nonce + ":OV583_RESULT").encode()).digest()[:16]))


def result_reader_namespace():
    from types import SimpleNamespace
    return SimpleNamespace(Ext4Reader=result_reader())


def read_result(image, uuid):
    raw = read(image, cap=64 << 20)
    need(len(raw) == 64 << 20, "Expected exact evidence disk size")
    result = {}
    with result_reader()(image, max_nodes=32, max_file_bytes=128 << 10) as disk:
        inventory = disk.inventory()["nodes"]
        need(disk.uuid == uuid and set(inventory) == RESULT_FILES | {".", "lost+found"}
             and all(inventory[name]["type"] == "directory" for name in (".", "lost+found")),
             "Lifetime B evidence disk identity or namespace differs")
        for name in sorted(RESULT_FILES):
            row = inventory[name]
            need(row["type"] == "file" and row["links"] == 1 and row["uid"] == row["gid"] == 0
                 and row["mode"] == 0o600 and 0 < row["size"] <= 128 << 10, "Unexpected evidence file " + name)
            fields, body = disk.inode(row["inode"])
            data = b"".join(disk.chunks(fields, body))
            need(pin(data) == {"bytes": row["size"], "sha256": row["sha256"]}, "Evidence file was changed")
            result[name] = data
    ref = pin(raw)
    read(image, ref, cap=64 << 20)
    return result, ref


def canonical_bytes(body):
    value = json.loads(body)
    need(encode(value) == body, "Guest evidence is not canonical")
    return value


def validate_serial(result, guest, digest, uart):
    boot, nonce = uart["boot_id"], guest["nonce"]
    records = {name: canonical_bytes(result[name + ".json"]) for name in (*ROLES, "cleanup")}
    context = {"kind": GUEST_KIND, "nonce": nonce, "binding": digest, "boot_id": boot}
    sessions = uart["sessions"]
    for role in ROLES:
        row = records[role]
        keys = context.keys() | {"role", "challenge", "session"} | ({"state"} if role != "finish" else set())
        need(row.keys() == keys and all(row[k] == v for k, v in context.items())
             and row["role"] == role and row["challenge"] == guest["challenges"][role],
             "Result record and UART context differ")
        session = row["session"]
        need(session.keys() == {"Id", "User", "Name", "TTY", "Service", "Active", "Remote", "Class", "Type", "Leader"}
             and {k: session[k] for k in ("Id", "User", "Name", "TTY", "Service", "Active", "Remote", "Class", "Type")}
             == {"Id": sessions[role], "User": "63129", "Name": "asahi629-recovery", "TTY": "ttyAMA0",
                 "Service": "login", "Active": "yes", "Remote": "no", "Class": "user-light", "Type": "tty"}
             and session["Leader"].isdigit(), "Result lacks an authenticated serial PAM session")
    cleanup = records["cleanup"]
    need(cleanup.keys() == context.keys() | {"role", "covered_accounts", "session_retired", "launcher_removed"}
         and all(cleanup[k] == v for k, v in context.items())
         and cleanup["role"] == "cleanup" and cleanup["launcher_removed"] is True
         and cleanup["session_retired"] == sessions["finish"]
         and set(cleanup["covered_accounts"]) == {"passwd", "group", "shadow", "gshadow"},
         "Guest fixture cleanup record differs")
    return records


def replay(records, result, packet, selected, guest, digest):
    base = REPO / "scripts/integration/jbig_tiff_asahi629"
    inputs = run_path(str(base / "inputs.py"))
    entry = run_path(str(base / "guest_entry.py"))
    trial = run_path(str(REPO / "scripts/install/overlay583_trial/trial.py"))
    from types import SimpleNamespace
    t = SimpleNamespace(**trial)
    base_guest = run_path(str(REPO / "scripts/install/asahi_maintenance_trial/guest.py"))
    vendor = inputs["ALARM_FINGERPRINT"]
    sig_report = {}
    with TemporaryDirectory(prefix="asahi629-readback-signatures-") as temporary:
        home = Path(temporary)
        write(home / "alarm.gpg", read(packet / "vendor/alarm.gpg", selected["files"]["vendor/alarm.gpg"]))
        for version in ("2.88.3-1", "2.90.1-1"):
            leaf = f"vendor/glib2-{version}-aarch64.pkg.tar.xz"
            sig_report[version] = inputs["verify_alarm"](
                read(packet / leaf, selected["files"][leaf]), read(packet / (leaf + ".sig"), selected["files"][leaf + ".sig"]), home)
            proof = base_guest["signature"](t, result[f"trust-{version}.status"], vendor)
            need(proof["primary"] == proof["signing"] == vendor
                 and records["inverse"]["state"]["trust"][version] == proof, "Guest ALARM proof differs")
    inverse = records["inverse"]["state"]
    groups = entry["log_groups"](t, result["inverse.alpm.log"].decode("ascii"))
    need(groups == [[("downgraded", "glib2", "2.90.1-1 -> 2.88.3-1")]]
         and not trial["HOOK_FAILURE"].search(result["inverse.alpm.log"])
         and inverse["alpm_log"] == pin(result["inverse.alpm.log"])
         and inverse["prepared"] == {"add": {"glib2": "2.88.3-1"}, "remove": {}, "conflicts": []},
         "Independent result does not show the exact successful signed inverse")
    payloads = canonical_bytes(read(packet / "evidence/glib-payloads.json", selected["files"]["evidence/glib-payloads.json"]))
    init = canonical_bytes(read(packet / "evidence/original-boot-artifacts.json",
                                selected["files"]["evidence/original-boot-artifacts.json"]))["baseline"]
    for phase, version, seen in (
        ("candidate", "2.90.1-1", (records["candidate"]["state"], inverse["initial"])),
        ("original", "2.88.3-1", (records["restored"]["state"], inverse["restored"])),
    ):
        expected = {"lock": selected["files"][f"evidence/{phase}.lock"], "reason": 1,
                    "platform": selected["files"]["evidence/platform.lock.json"],
                    "initramfs": init, "payloads": pin(encode(payloads[version])),
                    "installed_root": {"device": "/dev/vda", "uuid": ROOT_UUID, "bytes": ROOT_BYTES},
                    "machine": "aarch64", "page_size": 16384, "pid1": "/usr/lib/systemd/systemd"}
        tokens = {"root=/dev/vda", "fstab=no", "systemd.unit=multi-user.target",
                  "asahi629_glib_nonce=" + guest["nonce"], "asahi629_glib_binding=" + digest}
        need(all(row.keys() == expected.keys() | {"gio", "command_line"}
                 and all(row[k] == v for k, v in expected.items()) and tokens <= set(row["command_line"].split())
                 and row["gio"]["version"] == version.split("-")[0]
                 and all(soname in row["gio"]["loader"] for soname in ("libglib-2.0.so.0", "libgio-2.0.so.0"))
                 for row in seen), "Serial evidence does not match the selected original or candidate state")
    return sig_report


def collect_b(worker, frozen, observation, a_pin, contract, packet, owner, tools, destination):
    worker = absolute(worker)
    need(not os.path.lexists(destination), "Readback output must be fresh")
    selected, _ = json_file(packet / "PACKET.UNISSUED.json", PACKET_SHA)
    guest, guest_pin = json_file(contract, cap=4096)
    report = actor_report("B", worker / "actor.json", owner)
    need(report["a_observation"] == a_pin and report["guest_contract"] == guest_pin
         and guest["nonce"] == owner["nonce"] and guest["result_uuid"] == owner["result_uuid"]
         and owner["result_uuid"] == disk_uuid(owner["nonce"], "RESULT"), "Lifetime B input/owner binding differs")
    serial = read(worker / "serial.redacted", cap=1 << 20)
    uart = frames(serial, owner["nonce"], guest["challenges"])
    need(uart == report["console"], "Independent UART replay differs")
    qmp_raw = read(worker / "qmp.ndjson", cap=256 << 10)
    qmp = [json.loads(row) for row in qmp_raw.splitlines()]
    need(qmp_raw.endswith(b"\n") and qmp and "QMP" in qmp[0]
         and shutdown(qmp) == report["shutdown"], "Independent QMP replay differs")
    result, ref = read_result(worker / "result.raw", owner["result_uuid"])
    signatures = replay(validate_serial(result, guest, guest_pin["sha256"], uart), result, packet, selected,
                        guest, guest_pin["sha256"])
    entry, _ = json_file(worker / "entry.json", cap=2 << 20)
    need(pin(encode(entry["state"]))["sha256"] == entry["root"]["state_sha256"], "Preboot raw state descriptor differs")
    restored = raw(worker / "root.raw", packet, "original", tools)
    still_frozen = raw(frozen, packet, "candidate", tools, {k: observation["sealed"][k] for k in ("bytes", "sha256")})
    need(restored["state"]["recovery_fixture"]["accounts"] == still_frozen["state"]["recovery_fixture"]["accounts"],
         "Stopped account database bytes or ownership differ from the frozen preimage")
    joined = {"packet_sha256": PACKET_SHA, "owner": owner, "sealed_a_binding_sha256": a_pin["sha256"],
              "entry": entry["root"], "stopped": restored["root"], "frozen_a_rechecked": still_frozen["root"]}
    handoff.check(observation, joined, PACKET_SHA)
    destination.mkdir(mode=0o700)
    for name, data in result.items():
        write(destination / name, data)
    dump(destination / "b-observation.json", joined)
    dump(destination / "restored.raw-ext4.json", restored)
    dump(destination / "frozen.raw-ext4.json", still_frozen)
    final = {"status": "PASS_EMULATED_ASAHI629_RETAINED_COLD_SERIAL_INVERSE_ONLY",
             "candidate_a": a_pin, "candidate_cold": uart, "result_ext4": ref,
             "b_observation": pin(encode(joined)), "fresh_sig_status": signatures,
             "uart": pin(serial), "qmp": pin(qmp_raw), "desktop": "NOT_RUN", "physical_m2": "NOT_RUN"}
    dump(destination / "receipt.json", final)
    syncdir(destination)
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("A", "B"))
    for key in ("worker", "packet", "owner", "tools", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    for label in ("owner", "tools", "stage", "a-observation"):
        parser.add_argument("--" + label + "-sha256", required=label in {"owner", "tools"})
    for label in ("stage", "a-observation", "contract", "frozen"):
        parser.add_argument("--" + label, type=Path)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and os.geteuid() != 0, "Isolated ordinary readback required")
    owner, _ = json_file(args.owner, args.owner_sha256, cap=64 << 10)
    tools, _ = json_file(args.tools, args.tools_sha256, cap=64 << 10)
    need(tools.keys() == ALPM_TOOLS, "Expected exact selected ext4 tool pins")
    if args.phase == "A":
        need(args.stage is not None and SHA.fullmatch(args.stage_sha256 or ""), "Expected selected forward stage")
        value = collect_a(args.worker, args.stage, args.stage_sha256, args.packet, owner, tools, absolute(args.output))
    else:
        need(None not in (args.a_observation, args.frozen, args.contract)
             and SHA.fullmatch(args.a_observation_sha256 or ""), "Expected selected A evidence and B contract")
        a, a_pin = json_file(args.a_observation, args.a_observation_sha256, cap=64 << 10)
        value = collect_b(args.worker, args.frozen, a, a_pin, args.contract, args.packet, owner, tools, absolute(args.output))
    print(json.dumps(value, sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
