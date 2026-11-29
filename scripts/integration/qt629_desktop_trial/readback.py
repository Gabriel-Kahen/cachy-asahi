#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify the scoped desktop evidence from an independently selected Qt guest UART."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
from runpy import run_path
import zlib


ROOT = Path(__file__).resolve().parents[1]
A = run_path(str(ROOT / "qt629_atspi_probe/run.py"))
X = run_path(str(ROOT / "qt629_xwayland_probe/witness.py"))
G = run_path(str(ROOT / "qt612_r132_replacement/guest_entry.py"))
need = A["need"]
PREFIX = b"QT629_DESKTOP_DIAGNOSTIC_V1 "
PHASES = ("vendor", "replacement", "restoration")
CAP = 1 << 20


def pinned(path, expected):
    need(re.fullmatch(r"[0-9a-f]{64}", expected), "Expected a reviewed SHA-256")
    with path.open("rb") as stream:
        raw = stream.read(CAP + 1)
    need(0 < len(raw) <= CAP and hashlib.sha256(raw).hexdigest() == expected,
         "Selected desktop readback input hash or size differs")
    return raw


def trace(encoded):
    need(type(encoded) is str, "Expected compressed Weston trace")
    decoder = zlib.decompressobj()
    raw = decoder.decompress(base64.b64decode(encoded, validate=True), CAP + 1)
    need(0 < len(raw) < CAP and decoder.eof and not decoder.unused_data, "Invalid or oversized Weston trace")
    return raw


def xwayland(evidence, nonce):
    row, traces = evidence["report"], evidence["zlib_base64_trace"]
    need(row["kind"] == "QT629_XWAYLAND_DIAGNOSTIC_V1" and row["status"] == "PASS_XWAYLAND_SOFTWARE"
         and row["nonce"] == nonce and set(row["reports"]) == set(traces) == {"egl", "auto"}
         and row["weston"]["uid"] == row["weston"]["gid"] == 65534
         and row["xwayland"]["pid"] != row["weston"]["pid"] and row["xwayland"]["start_ticks"] > 0
         and row["retirement"] == dict(signals=["SIGTERM"], forced=False, exit=0, reaped=True, group_absent=True),
         "Incomplete owned XWayland runtime evidence")
    witnesses = {}
    for mode in ("egl", "auto"):
        result = row["reports"][mode]
        body = trace(traces[mode])
        need(result["trace"] == X["BASE"]["pin"](body), "Weston trace digest differs")
        client = result["client"]
        witness = X["witness"](body, client, nonce, mode, client["display"], row["weston"]["pid"])
        need(result["compositor"] == witness, "Independent Weston witness differs")
        witnesses[mode] = witness
    need(witnesses["egl"]["display"] == witnesses["auto"]["display"]
         and witnesses["egl"]["serial"] != witnesses["auto"]["serial"],
         "XWayland mode receipts reused a single surface")
    return witnesses


def xwayland_hold(evidence, nonce):
    need(type(evidence) is dict and evidence.keys() == {
        "mode", "display", "weston_pid", "client", "error", "trace", "zlib_base64_trace",
    }, "Unexpected held XWayland witness fields")
    raw = trace(evidence["zlib_base64_trace"])
    need(len(raw) <= 128 << 10 and X["BASE"]["pin"](raw) == evidence["trace"],
         "Held XWayland trace digest or size differs")
    try:
        X["witness"](raw, evidence["client"], nonce, evidence["mode"], evidence["display"], evidence["weston_pid"])
    except ValueError as error:
        need(str(error) == evidence["error"], "Held XWayland witness error differs")
        return {name: evidence[name] for name in ("mode", "display", "weston_pid", "client", "error", "trace")}
    raise ValueError("Held XWayland trace independently passed")


def atspi(row, nonce):
    need(row["kind"] == "QT629_ATSPI_BRIDGE_DIAGNOSTIC_V1" and row["status"] == "PASS_ATSPI_BRIDGE_ONLY"
         and row["guest_nonce"] == nonce and row["uid"] == 65534 and row["qt_version"] == "6.12.0"
         and row["focus_action"] == "widget-stdin-T", "Incomplete Qt AT-SPI bridge evidence")
    before, after = row["before"], row["after"]
    for phase, sample in (("before", before), ("after", after)):
        A["snapshot"](json.dumps(sample).encode(), row["retired"]["widget"]["pid"], row["token"], phase)
    A["transition"](before, after)
    times = row["monotonic_ns"]
    need(len(times) == 3 and 0 < times[0] < times[1] < times[2]
         and set(row["retired"]) == {"widget", "registry", "bus"}
         and row["retired"]["widget"]["exit"] == 0
         and all(item["group_absent_twice"] is True for item in row["retired"].values()),
         "AT-SPI transition or retirement evidence differs")
    return {"before": before, "after": after}


def cups(evidence, nonce, checkpoint):
    row = evidence["report"]
    title = f"qt629-{nonce}-{checkpoint}"
    need(row["kind"] == "QT629_PRIVATE_CUPS_JOB_V1" and row["status"] == "PASS_PRIVATE_CUPS_JOB"
         and row["nonce"] == nonce and row["checkpoint"] == checkpoint and row["title"] == title
         and row["queue"] == "qt629-private" and row["submitter"] == "nobody"
         and type(row["job_id"]) is int and 0 < row["job_id"] <= 99999
         and row["job_state"] in (3, 4)
         and row["retirement"] == dict(exit=0, group_absent_twice=True),
         "Incomplete owned CUPS job evidence")
    pdf = trace(evidence["zlib_base64_pdf"])
    expected = dict(bytes=len(pdf), sha256=hashlib.sha256(pdf).hexdigest(), format="PDF")
    need(64 < len(pdf) < 128 << 10 and pdf.startswith(b"%PDF-") and pdf.rstrip().endswith(b"%%EOF")
         and row["spool"] == expected, "Private CUPS PDF evidence differs")
    return dict(queue=row["queue"], job_id=row["job_id"], title=title, spool=expected)


def readback(serial, plan):
    nonce = plan["nonce"]
    need(re.fullmatch(r"[0-9a-f]{32}", nonce) and G["diagnostic_scope"](plan["code"])
         and plan["qt_replacement"]["parity_profile"]["project_version"] == "6.12.0-4",
         "Expected the selected Qt 6.12.0-4 desktop guest plan")
    selected = {"xwayland", "atspi"}
    print_trial = G["cups_scope"](plan["code"])
    if print_trial:
        selected.add("cups")
    found = {}
    for line in serial.splitlines():
        if not line.startswith(PREFIX):
            continue
        raw = line[len(PREFIX):]
        need(len(raw) < 192 << 10, "Desktop diagnostic UART record exceeds its envelope")
        row = json.loads(raw, object_pairs_hook=A["unique"])
        phase = row["checkpoint"]
        need(row["nonce"] == nonce and len(found) < len(PHASES) and phase == PHASES[len(found)]
             and row["status"] in ("PASS", "HOLD"), "Unexpected desktop checkpoint nonce, order or result")
        checks = row["checks"]
        need(checks and checks.keys() <= selected | {"setup"}, "Unknown desktop diagnostic checks")
        readers = {"xwayland": lambda evidence: xwayland(evidence, nonce),
                   "atspi": lambda evidence: atspi(evidence, nonce),
                   "cups": lambda evidence: cups(evidence, nonce, phase)}
        results = {}
        for name, item in checks.items():
            if item["status"] == "HOLD":
                results[name] = dict(status="HOLD", error=item["error"])
                if "witness_hold" in item:
                    need(name == "xwayland", "Unexpected held XWayland witness")
                    results[name]["witness_hold"] = xwayland_hold(item["witness_hold"], nonce)
            else:
                need(item["status"] == "PASS" and name in selected, "Unknown desktop check result")
                results[name] = dict(status="PASS", proof=readers[name](item["evidence"]))
        passed = results.keys() == selected and all(item["status"] == "PASS" for item in results.values())
        need(passed == (row["status"] == "PASS"), "Desktop checkpoint status disagrees with its checks")
        found[phase] = dict(status=row["status"], checks=results)
    complete = tuple(found) == PHASES and all(item["status"] == "PASS" for item in found.values())
    success = "PASS_XWAYLAND_ATSPI_AND_CUPS" if print_trial else "PASS_XWAYLAND_AND_ATSPI"
    return dict(kind="QT629_DESKTOP_STOPPED_SERIAL_REVIEW_V1", nonce=nonce,
                status=success if complete else "HOLD_DESKTOP_DIAGNOSTICS",
                checkpoints=found, missing=list(phase for phase in PHASES if phase not in found))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("serial", "guest-plan"):
        parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    args = parser.parse_args()
    try:
        serial = pinned(args.serial, args.serial_sha256)
        plan = json.loads(pinned(args.guest_plan, args.guest_plan_sha256), object_pairs_hook=A["unique"])
        print(json.dumps(readback(serial, plan), sort_keys=True, indent=2))
    except (KeyError, OSError, TypeError, ValueError, zlib.error) as error:
        parser.exit(1, f"Qt desktop readback refused: {error}\n")


if __name__ == "__main__":
    main()
