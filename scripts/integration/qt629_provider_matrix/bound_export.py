#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Export the joined matrix from an independently selected stopped result."""

import argparse
from pathlib import Path
from runpy import run_path
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
B = run_path(str(HERE / "host_binding.py"))
C, H, M, P, need, pin = (B[key] for key in ("C", "H", "M", "P", "need", "pin"))
STOPPED = "QT629_PROVIDER_SCREENCAST_STOPPED_SELECTION_V1"


def record(ref):
    return C.json_body(B["canonical_file"](ref), canonical=True)


def validate_selection(packet, prep_pin, selected):
    """Join independently selected outer custody to the exact prepared command and disk."""
    need(type(selected) is dict and selected.keys() == {
        "kind", "nonce", "preparation", "live_argv", "terminal", "retirement", "disk",
    } and selected["kind"] == STOPPED and selected["preparation"] == prep_pin
         and selected["nonce"] == packet["nonce"] and packet["trust"] == "CURRENT_QT_TEST_INPUTS_VERIFIED",
         "Expected a stopped selection for the independently selected joined run")
    need(type(selected["disk"]) is dict and selected["disk"].keys() == {"path", "bytes", "sha256"}
         and Path(selected["disk"]["path"]).is_absolute(), "Expected the exact stopped result disk role")
    nonce = packet["nonce"]
    live, terminal = (record(selected[role]) for role in ("live_argv", "terminal"))
    ref = selected["retirement"]
    disk = pin(selected["disk"])
    held, retirement_pin = M["stopped"](Path(ref["path"]), ref["sha256"], nonce, disk)
    need(retirement_pin == pin(ref), "Stopped retirement input pin differs")
    retired = record(ref)["retirement"]
    argv = packet["boot_argv"]
    need(live["nonce"] == nonce and live["argv"] == argv["joined"] and live["argv_sha256"] == argv["joined_sha256"]
         and all(type(live[key]) is int and live[key] > 0 for key in ("pid", "start_ticks", "observed_at_ns"))
         and terminal["nonce"] == nonce and terminal["case"] == "live" and terminal["preparation"] == prep_pin
         and terminal["live_argv"] == pin(selected["live_argv"])
         and terminal["expected_argv_sha256"] == argv["joined_sha256"] and terminal["raw"]["result"] == disk,
         "Observed QEMU command, selected preparation or result disk differs")
    qemu, outer = retired["qemu"], retired["outer_container"]
    need(terminal["container"]["id"] == live["container_id"] == outer["id"]
         and terminal["container"]["exit"] == outer["exit"]
         and terminal["systemd"]["invocation"] == live["systemd_invocation"]
         and all(terminal["qemu"][key] == value for key, value in qemu.items()),
         "Outer QEMU, container or scope identity differs")
    samples = terminal["absence"]
    need(type(samples) is list and len(samples) == 2
         and all(sample == dict(time_ns=sample["time_ns"], scope=False, container=False, qemu=[])
                 and type(sample["time_ns"]) is int and sample["scope"] is sample["container"] is False
                 for sample in samples)
         and live["observed_at_ns"] < samples[0]["time_ns"] < samples[1]["time_ns"],
         "Two exact ordered scope, container and QEMU absences required")
    need(held or terminal["status"] == "PASS_SCREENCAST_OWNED_ACTOR"
         and terminal["attach_exit"] == terminal["scope_exit"] == 0 and terminal["container"]["oom_killed"] is False
         and terminal["qemu"]["group_census"] == "EMPTY_TWICE"
         and not {"failure", "cleanup_failure", "signals"} & terminal.keys(),
         "A matrix PASS requires natural outer retirement")
    return held, disk


def export_bound(stage, preparation_sha, stopped_path, stopped_sha, output):
    packet, prep_pin, plan_raw = B["reopen"](stage, preparation_sha)
    stopped_raw, stopped_pin = C.external(stopped_path, B["SOURCE_CAP"], stopped_sha)
    selected = C.json_body(stopped_raw, canonical=True)
    held, disk_pin = validate_selection(packet, prep_pin, selected)
    disk_path = Path(selected["disk"]["path"])
    M["require_result_uuid"](disk_path, disk_pin, packet["nonce"])
    profile = P["plan_profile"](C.json_body(plan_raw, canonical=True)["qt_replacement"])
    media = packet["media"]
    paths = {"test-certificate.gpg": "test-certificate.gpg", "test-signature.sig": P["project_name"](profile) + ".sig"}
    test_inputs = {leaf: (Path(row["path"]), pin(row)) for leaf, name in paths.items()
                   for row in (media["inputs/qt-replacement/" + name],)}
    originals = {role: Path(row["path"]) for role, row in packet["originals"].items()}

    with H["E"]["output_parent"](output) as parent, TemporaryDirectory(prefix=".qt629-matrix-export.", dir=output.parent) as temp:
        temp = Path(temp)
        export = temp / "export"
        export.mkdir(mode=0o700)
        report = H["export_result"](disk_path, disk_pin, export / "qt", held=held, originals=originals,
                                    test_inputs=test_inputs, asahi_bundle=export / "asahi",
                                    expected_nonce=packet["nonce"], profile=profile, matrix=True,
                                    plan_raw=plan_raw, plan_pin=packet["staged"]["code/plan.json"])
        receipt = M["put"](export / "MATRIX-STOPPED.json", C.wire({
            "kind": "QT629_PROVIDER_SCREENCAST_STOPPED_READBACK_V1", "nonce": packet["nonce"], "held": held,
            "preparation": prep_pin, "stopped_selection": stopped_pin, **report,
        }))
        with H["E"]["directory"](temp) as source_parent:
            H["E"]["publish"](parent, "export", output.name, source_parent=source_parent)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stage", "stopped-selection", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("preparation-sha256", "stopped-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        result = export_bound(args.stage, args.preparation_sha256, args.stopped_selection, args.stopped_sha256, args.output)
        sys.stdout.buffer.write(C.wire(result))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Joined Qt ScreenCast stopped export refused: {error}\n")


if __name__ == "__main__":
    main()
