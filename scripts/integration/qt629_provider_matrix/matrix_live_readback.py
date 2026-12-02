#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independently reopen the live matrix's stopped VM, owner and raw evidence."""

import argparse
import json
from pathlib import Path
from runpy import run_path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
B = run_path(str(HERE / "host_binding.py"))
D = SimpleNamespace(**run_path(str(HERE.parent / "qt629_portal_fuse_probe/stopped_readback.py")))
C, H, M, P, R, need, pin = (B[key] for key in ("C", "H", "M", "P", "R", "need", "pin"))
T = D.T
LANE = "provider-matrix"
OWNER_PASS = "PASS_SCREENCAST_OWNED_ACTOR"
OWNER_HOLD = "HOLD_QT629_PROVIDER_MATRIX_OWNER"
HOLD_FAILURE = {"type": "ValueError", "detail": "Owned actor or scope did not reach a natural successful terminal"}
QEMU_FIELDS = ("exit", "reaped", "ownership", "group_census", "signals", "timeout", "output_complete")
SAFE_FIELDS = {"failure", "cleanup_failure", "signals"}
MEMORY_EVENTS = ("max", "oom", "oom_kill", "oom_group_kill")
GIB = 1 << 30


def exact_invocation(invocation, spec, nonce, authority, prep, authority_sha):
    need(invocation == dict(case="live", nonce=nonce, authority=authority, preparation=prep,
                            expected_qemu=spec["expected_qemu"], roles=spec["roles"],
                            actor_args=[*spec["actor_argv_prefix"], authority_sha]),
         "Complete owned live invocation differs from the separately granted command")


def owner_custody(terminal, invocation, live, scoped, *, nonce, authority, prep, argv):
    held = terminal["status"] == OWNER_HOLD
    if held:
        need(terminal.get("failure") == HOLD_FAILURE and not {"cleanup_failure", "signals"} & terminal.keys()
             and not SAFE_FIELDS & scoped.keys() and terminal["scope_exit"] == 0
             and type(terminal["attach_exit"]) is type(scoped["attach_exit"]) is int
             and type(terminal["container"]["exit"]) is int
             and terminal["attach_exit"] == scoped["attach_exit"] == terminal["container"]["exit"] == 1
             and scoped["container"] == terminal["container"]
             and not {"raw", "qemu", "actor_report"} & terminal.keys(),
             "A held result requires a natural attached actor HOLD and complete outer custody")
        # Reuse the exact retained identity and chronology checks after checking the HOLD exits.
        terminal = terminal.copy()
        terminal.pop("failure")
        container = terminal["container"] | {"exit": 0}
        terminal.update(status=OWNER_PASS, attach_exit=0, container=container)
        scoped = scoped | {"attach_exit": 0, "container": container}
    owner = D.custody(terminal, invocation, live, scoped, nonce=nonce, authority=authority, prep=prep,
                      argv=argv, lane=LANE, owner_pass=OWNER_PASS)
    return held, owner


def retained_launch(work, invocation, terminal):
    launch = run_path(str(HERE.parent / "qt612_r132_replacement/launch.py"))
    create_raw = T.read(work / "actor-create.json", cap=B["SOURCE_CAP"])
    create = json.loads(create_raw)
    systemd, scope_pin = D.json_at(work / "scope-identity.json")
    cid = work / "actor.cid"
    cid_raw = T.read(cid, cap=128)
    labels = {"org.cachy-asahi.overlay583.nonce": invocation["nonce"], "org.cachy-asahi.qt629.phase": "qt629-provider-matrix-live"}
    roles = {Path(target): (Path(source), writable) for target, (source, writable) in invocation["roles"].items()}
    expected = launch["create_args"](terminal["container"]["name"], labels, roles, invocation["actor_args"], cid)
    need(create == expected and create_raw == C.wire(expected) and systemd == terminal["systemd"]
         and cid_raw == terminal["container"]["id"].encode("ascii"),
         "Retained actor creation, exact scope identity or container CID differs")
    return dict(actor_create=T.pin(create_raw), actor_cid=T.pin(cid_raw), scope_identity=scope_pin)


def pressure(raw, peak):
    lines = raw.splitlines()
    need(lines and raw.endswith(b"\n"), "Expected complete retained live memory samples")
    low = high = stamp = 0
    peaks = []
    for line in lines:
        row = json.loads(line)
        available, psi, observed = (row[key] for key in ("available", "full_psi_avg10", "at_ns"))
        need(type(observed) is int and observed > stamp and type(available) is int and available >= 2 * GIB
             and type(psi) in (int, float) and 0 <= psi <= 100,
             "Retained host pressure sample lacks reserve or exact chronology")
        stamp = observed
        low = low + 1 if available < 3.5 * GIB else 0
        high = high + 1 if psi >= 3.0 else 0
        need(low < 2 and high < 3, "Retained live samples show sustained host pressure")
        if "actor" in row:
            actor = row["actor"]
            need(type(actor["memory.peak"]) is int and 0 < actor["memory.peak"] <= 6 * GIB
                 and actor["memory.max"] == 6 * GIB and actor["memory.swap.max"] == actor["memory.swap.current"] == 0
                 and all(type(actor["events"][key]) is int and actor["events"][key] == 0 for key in MEMORY_EVENTS),
                 "Retained actor samples show swap, limit pressure or OOM")
            peaks.append(actor["memory.peak"])
    need(peaks and type(peak) is int and max(peaks) == peak, "Retained pressure peak differs from the owner terminal")
    return dict(peak_bytes=peak, samples=len(lines), actor_samples=len(peaks), actor_swap_bytes=0,
                memory_events=dict.fromkeys(MEMORY_EVENTS, 0))


def independent_absence(owner, nonce, last_owner_stamp):
    need(T.read(D.DOCKER, cap=64 << 20, collect=False)["sha256"] == D.DOCKER_SHA,
         "Selected rootless Docker client differs")
    rows = []
    for _ in range(2):
        if rows:
            time.sleep(.2)
        D.independent_absence(*owner, nonce, lane=LANE)
        at = time.time_ns()
        need(at > last_owner_stamp, "Independent absence precedes the retained owner observation")
        rows.append(dict(at_ns=at, scope="absent", container="absent", qemu=[]))
        last_owner_stamp = at
    return rows


def actor_records(work, terminal, prep, nonce, authority_sha, argv, held, live):
    actor = work / "actor/qt629"
    disk = actor / "result.raw"
    disk_pin = T.read(disk, cap=H["E"]["RESULT_BYTES"], collect=False)
    uart = T.read(actor / "qemu.stdout", cap=1 << 20)
    qemu, qemu_pin = D.json_at(actor / "qemu.json")
    qemu_summary = {key: qemu[key] for key in QEMU_FIELDS}
    pins = dict(result=disk_pin, uart=T.pin(uart), qemu=qemu_pin)
    report, report_pin = D.json_at(actor / "report.json", cap=B["PLAN_CAP"])
    display = T.read(work / "actor.stdout", report_pin, cap=B["PLAN_CAP"])
    need(T.encoded(report) == display and report["nonce"] == nonce and report["authority_sha256"] == authority_sha
         and report["cleanup"]["qemu_absent_twice"] is True and report["cleanup"]["disposable_media_absent"] is True
         and not {"cleanup_failure", "signals"} & report.keys(), "Attached actor report differs from the retired run")
    if not held:
        need(pins == terminal["raw"] and report_pin == terminal["actor_report"] and qemu_summary == terminal["qemu"],
             "Raw stopped evidence differs from the retained owner pins")
    D.qemu_result(qemu, qemu_summary, argv)
    vm, vm_pin = D.json_at(actor / "vm-observation.json")
    need(vm.keys() == {"nonce", "inputs_verified_at_ns", "vm_exited_at_ns"} and vm["nonce"] == nonce
         and type(vm["inputs_verified_at_ns"]) is type(vm["vm_exited_at_ns"]) is int
         and 0 < vm["inputs_verified_at_ns"] < live["observed_at_ns"] < vm["vm_exited_at_ns"]
         < terminal["absence"][0]["time_ns"], "Actor VM chronology differs from the live identity and stopped owner")
    complete = not SAFE_FIELDS & report.keys()
    status = D.G.HOLD if held else D.G.PASS
    if complete:
        need(report["status"] == report["transaction_status"] == status
             and report["originals_verified"] is True and report["base_qemu_sha256"] == prep["base_qemu_sha256"]
             and report["screencast_successor"] == prep["successor"] and report["result_disk"] == disk_pin
             and report["qemu"] == qemu_pin and report["serial"] == pins["uart"]
             and D.C.serial_pass(uart, nonce, lifecycle=held) is not held,
             "Actor status, selected operands or stopped raw evidence differs")
    else:
        need(held and report["status"] == D.A.HOLD and type(report["failure"]) is dict
             and report["failure"].keys() == {"category", "detail"},
             "An incomplete raw readback requires the exact attached host actor HOLD")
    return disk, pins, report, report_pin, qemu_summary, vm_pin, complete


def export_guest(disk, raw, packet, plan, plan_raw, destination, report, *, held):
    plan_pin = packet["staged"]["code/plan.json"]
    profile = P["plan_profile"](plan["qt_replacement"])
    files = {"test-certificate.gpg": "test-certificate.gpg", "test-signature.sig": P["project_name"](profile) + ".sig"}
    test_inputs = {leaf: (Path(row["path"]), pin(row)) for leaf, name in files.items()
                   for row in (packet["media"]["inputs/qt-replacement/" + name],)}
    originals = {role: Path(row["path"]) for role, row in packet["originals"].items()}
    asahi, qt = destination / "asahi", destination / "qt"
    result = H["export_result"](disk, raw["result"], qt, held=held, originals=originals, test_inputs=test_inputs,
                                asahi_bundle=asahi, expected_nonce=plan["nonce"], profile=profile, matrix=True,
                                plan_raw=plan_raw, plan_pin=plan_pin)
    reviewed = D.A.review(asahi, plan, held=held)
    need(reviewed["files"] == report["files"] == result["asahi"],
         "Actor Asahi evidence does not match the independent stopped disk readback")
    cleanup, _ = D.json_at(asahi / "cleanup.json", reviewed["cleanup"], cap=16 << 10)
    if not held:
        need(reviewed["phase"] is None, "Asahi transaction did not complete")
        rollback = D.O.lock_ref("rollback.lock")
        restored = T.canonical_lock(T.read(asahi / "rollback.lock", rollback, cap=64 << 10), 629)
        state, _ = D.json_at(asahi / "platform-state.json", reviewed["platform_state"], cap=2 << 20)
        need(set(state) == set(D.G.SHOW) and all(len(row) == 362 and T.pin(T.encoded(row)) == D.PROTECTED
                                                for row in state.values()),
             "Restored protected-platform state differs from the exact 362-entry reference")
        result.update(restored_packages=len(restored), restored_inventory=rollback,
                      protected_entries=362, protected_platform=D.PROTECTED)
    matrix = result[H["MATRIX_FIELD"]]
    for phase, detail in matrix["phases"].items():
        raw_receipt, _ = D.json_at(qt / (phase + "-screencast.json"), detail["receipt"], cap=16 << 10)
        detail["frame"] = raw_receipt["session"]["frame"]
    return result, cleanup


def publish(destination, disk, raw, packet, plan, plan_raw, context, report, qemu, *, held, complete):
    nonce = plan["nonce"]
    M["require_result_uuid"](disk, raw["result"], nonce)
    with H["E"]["output_parent"](destination) as parent, TemporaryDirectory(prefix=".qt629-live-readback.", dir=destination.parent) as temp:
        temp = Path(temp)
        output = temp / "verified"
        output.mkdir(mode=0o700)
        if complete:
            result, cleanup = export_guest(disk, raw, packet, plan, plan_raw, output, report, held=held)
        else:
            result, cleanup = {"actor_failure": report["failure"], "raw_guest_validation": "INCOMPLETE"}, {}
        retirement = {
            "nonce": nonce, "target_submounts": cleanup.get("target_submounts"), "keyrings": cleanup.get("keyrings", {}),
            "qemu": {key: qemu[key] for key in ("exit", "reaped", "output_complete", "timeout", "signals")},
            "outer_container": context["outer_container"],
            "observations": [dict(event=event, qemu=[], outer_containers=[]) for event in R["EVENTS"][-2:]],
        }
        stopped = dict(kind=M["STOPPED"], nonce=nonce, disk=raw["result"], held=held, retirement=retirement)
        retired_pin = M["put"](output / "RETIREMENT.json", C.wire(stopped))
        need(M["stopped"](output / "RETIREMENT.json", retired_pin["sha256"], nonce, raw["result"]) == (held, retired_pin),
             "Independently derived retirement did not reproduce")
        selection = dict(kind="QT629_PROVIDER_MATRIX_LIVE_STOPPED_SELECTION_V1", nonce=nonce,
                         disk={"path": str(disk), **raw["result"]},
                         retirement={"path": str(destination / "RETIREMENT.json"), **retired_pin}, **context)
        selected_pin = M["put"](output / "STOPPED-SELECTION.json", C.wire(selection))
        verified = dict(kind="QT629_PROVIDER_MATRIX_LIVE_STOPPED_READBACK_V1", nonce=nonce, held=held,
                        status="HOLD_INDEPENDENT_STOPPED_PROVIDER_MATRIX" if held else "PASS_INDEPENDENT_STOPPED_PROVIDER_MATRIX",
                        selection=selected_pin, retirement=retired_pin, raw=raw, physical_m2="NOT RUN", **context, **result)
        verified_pin = M["put"](output / "MATRIX-STOPPED.json", C.wire(verified))
        with H["E"]["directory"](temp) as source_parent:
            H["E"]["publish"](parent, "verified", destination.name, source_parent=source_parent)
    return dict(verified, readback={"path": str(destination / "MATRIX-STOPPED.json"), **verified_pin})


def verify(output, readiness_digest, authority_path, authority_sha, terminal_sha, destination):
    O = run_path(str(HERE / "matrix_live_owner.py"))
    ready, ready_pin, _ = O["reopen"](output, readiness_digest, current=False)
    spec, nonce = ready["live"], ready["nonce"]
    argv = spec["expected_qemu"]
    need(authority_path == output / O["AUTHORITY"] and D.CAPSULE.argv_digest(argv) == ready["argv_sha256"],
         "Independent readback requires the selected authority path and exact QEMU argv")
    authority, authority_pin = O["digest"](authority_path, authority_sha)
    need(authority == O["grant_fields"](ready, ready_pin), "Live grant differs from sealed readiness")
    packet, _ = D.json_at(Path(ready["joined_stage"]) / B["PREPARATION"], ready["joined_preparation"], cap=B["PLAN_CAP"])
    prep, _ = D.json_at(Path(spec["roles"]["/inputs/preparation.json"][0]), ready["actor_preparation"])
    plan_raw = T.read(Path(ready["joined_stage"]) / "code/plan.json", packet["staged"]["code/plan.json"], cap=B["PLAN_CAP"])
    plan = D.canonical(plan_raw, "joined Qt plan")
    need(packet["nonce"] == plan["nonce"] == prep["nonce"] == nonce and packet["boot_argv"]["joined"] == argv
         and packet["boot_argv"]["joined_sha256"] == prep["qemu_sha256"] == ready["argv_sha256"]
         and prep["plan"] == packet["staged"]["code/plan.json"] and prep["joined_preparation"] == ready["joined_preparation"],
         "Live readiness does not bind the exact joined transaction, actor preparation and QEMU argv")
    work = output / "live"
    terminal, terminal_pin = D.json_at(work / "owner-terminal.json", digest=terminal_sha)
    invocation, _ = D.json_at(work / "invocation.json", terminal["invocation"])
    live, _ = D.json_at(work / "LIVE-QEMU-ARGV.json", terminal["live_argv"])
    scoped, _ = D.json_at(work / "scoped.json", terminal["scoped"])
    exact_invocation(invocation, spec, nonce, authority_pin, ready["actor_preparation"], authority_sha)
    held, owner = owner_custody(terminal, invocation, live, scoped, nonce=nonce, authority=authority_pin,
                               prep=ready["actor_preparation"], argv=argv)
    need((terminal["systemd"]["unit"], terminal["container"]["name"]) == (spec["scope"], spec["container"])
         and terminal["peak"] == scoped["peak"], "Retained scope, actor container or peak differs from sealed custody")
    launch = retained_launch(work, invocation, terminal)
    absence = independent_absence(owner, nonce, terminal["absence"][-1]["time_ns"])
    memory_raw = T.read(work / "pressure.jsonl", cap=4 << 20)
    memory = pressure(memory_raw, terminal["peak"]) | {"trace": T.pin(memory_raw)}
    disk, raw, report, report_pin, qemu, vm_pin, complete = actor_records(
        work, terminal, prep, nonce, authority_sha, argv, held, live)
    context = dict(readiness=ready_pin, authority=authority_pin, owner_terminal=terminal_pin, actor_report=report_pin,
                   joined_preparation=ready["joined_preparation"], actor_preparation=ready["actor_preparation"],
                   invocation=terminal["invocation"], live_argv=terminal["live_argv"], argv_sha256=ready["argv_sha256"],
                   vm_observation=vm_pin, memory=memory, independent_retirement=absence,
                   outer_container=dict(id=owner[1], exit=terminal["container"]["exit"], removed=True),
                   scope=dict(unit=owner[0], systemd_invocation=live["systemd_invocation"], scope_cgroup=owner[2],
                              actor_cgroup=owner[3]), qemu_identity=dict(pid=live["pid"], start_ticks=live["start_ticks"]),
                   **launch)
    return publish(destination, disk, raw, packet, plan, plan_raw, context, report, qemu, held=held, complete=complete)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("readiness-directory", "authority", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("readiness-sha256", "authority-sha256", "owner-terminal-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        verified = verify(args.readiness_directory, args.readiness_sha256, args.authority,
                          args.authority_sha256, args.owner_terminal_sha256, args.output)
        sys.stdout.buffer.write(C.wire(verified))
        return 2 if verified["held"] else 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, "Independent stopped Qt matrix readback refused: " + str(error) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
