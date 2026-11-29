# SPDX-License-Identifier: MIT
"""Refuse unbound or incomplete checkpoint traces."""

import base64
import hashlib
import json
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
import zlib


ROOT = Path(__file__).resolve().parents[1]
R = run_path(str(Path(__file__).with_name("readback.py")))
X = run_path(str(ROOT / "qt629_xwayland_probe/test_witness.py"))
NONCE = X["NONCE"]
PLAN = dict(nonce=NONCE, code=dict.fromkeys(R["G"]["DESKTOP_SOURCES"]),
            qt_replacement={"parity_profile": {"project_version": "6.12.0-4"}})


def xwayland():
    modes = {}
    traces = {}
    for mode in ("egl", "auto"):
        client = X["CLIENT"].copy()
        rows = X["ROWS"].copy()
        if mode == "auto":
            client.update(mode=mode, backend="GLX", glx_server_version="1.4")
            rows[0] = rows[0].replace("length 36 (value_len 36)", "length 37 (value_len 37)").replace('"egl ', '"auto ')
            rows[2] = rows[2].replace("SERIAL 2", "SERIAL 3")
            rows[4] = rows[4].replace("set_serial(2", "set_serial(3")
        raw = ("\n".join(rows) + "\n").encode()
        proof = X["witness"](raw, client, NONCE, mode, ":0", 10)
        modes[mode] = dict(client=client, compositor=proof, trace=R["X"]["BASE"]["pin"](raw))
        traces[mode] = base64.b64encode(zlib.compress(raw)).decode()
    return dict(zlib_base64_trace=traces,
                report=dict(kind="QT629_XWAYLAND_DIAGNOSTIC_V1", status="PASS_XWAYLAND_SOFTWARE",
                            nonce=NONCE, weston=dict(uid=65534, gid=65534, pid=10),
                            xwayland=dict(pid=16, start_ticks=20), reports=modes,
                            retirement=dict(signals=["SIGTERM"], forced=False, exit=0, reaped=True, group_absent=True)))


def atspi():
    observations = {}
    for phase in ("before", "after"):
        buttons = {name.lower(): dict(name=name + " " + NONCE, path="/" + name, role="push-button",
                                      focused=(name == "Initial") == (phase == "before"))
                   for name in ("Initial", "Target")}
        observations[phase] = dict(phase=phase, pid=18, bus=":1.8",
                                   window=dict(name="Qt bridge " + NONCE, path="/dialog", role="dialog"),
                                   **buttons)
    return dict(kind="QT629_ATSPI_BRIDGE_DIAGNOSTIC_V1", status="PASS_ATSPI_BRIDGE_ONLY",
                guest_nonce=NONCE, uid=65534, qt_version="6.12.0", token=NONCE, focus_action="widget-stdin-T",
                monotonic_ns=[1, 2, 3], retired={
                    "widget": dict(pid=18, exit=0, group_absent_twice=True),
                    "registry": dict(group_absent_twice=True), "bus": dict(group_absent_twice=True)},
                **observations)


def row(phase):
    return dict(nonce=NONCE, checkpoint=phase, status="PASS",
                checks={name: dict(status="PASS", evidence=fixture())
                        for name, fixture in (("xwayland", xwayland), ("atspi", atspi))})


def serial(*rows):
    return b"".join(R["PREFIX"] + json.dumps(item).encode() + b"\r\n" for item in rows)


def print_row(phase):
    title = f"qt629-{NONCE}-{phase}"
    data = ("%PDF-1.7\n" + title + "\n" + "x" * 43 + "\n%%EOF\n").encode()
    proof = {"kind": "QT629_PRIVATE_CUPS_JOB_V1", "status": "PASS_PRIVATE_CUPS_JOB", "checkpoint": phase,
             "nonce": NONCE, "title": title, "queue": "qt629-private", "submitter": "nobody",
             "job_id": 1, "job_state": 3, "retirement": {"exit": 0, "group_absent_twice": True},
             "spool": {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "format": "PDF"}}
    result = row(phase)
    result["checks"]["cups"] = {"status": "PASS", "evidence": {
        "report": proof, "zlib_base64_pdf": base64.b64encode(zlib.compress(data)).decode()}}
    return result


PRINT_PLAN = PLAN | {"code": PLAN["code"] | dict.fromkeys(R["G"]["CUPS_SOURCES"])}


class ReadbackTests(unittest.TestCase):
    def test_replays_all_provider_checkpoints(self):
        report = R["readback"](serial(*(row(phase) for phase in R["PHASES"])), PLAN)
        self.assertEqual(report["status"], "PASS_XWAYLAND_AND_ATSPI")

    def test_incomplete_checkpoint_result_remains_hold(self):
        result = R["readback"](serial(row("vendor")), PLAN)
        self.assertEqual(result["missing"], ["replacement", "restoration"])
        self.assertEqual(result["status"], "HOLD_DESKTOP_DIAGNOSTICS")

    def test_wrong_nonce_or_phase_refused(self):
        for item in (row("restoration"), row("vendor") | {"nonce": "1" * 32}):
            with self.assertRaisesRegex(ValueError, "checkpoint nonce"):
                R["readback"](serial(item), PLAN)

    def test_digest_mismatch_refused(self):
        item = row("vendor")
        client = item["checks"]["xwayland"]["evidence"]["report"]["reports"]["egl"]
        client["trace"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "trace digest differs"):
            R["readback"](serial(item), PLAN)

    def test_retained_xwayland_hold_replays_exact_missing_callback(self):
        supervisor = run_path(str(ROOT / "qt629_xwayland_probe/run.py"))
        result = row("vendor")
        result["status"] = "HOLD"
        trace = ("\n".join(X["ROWS"][:-1]) + "\n").encode()
        error = "XWayland surface lacks its own committed frame and Weston callback"
        with TemporaryDirectory() as output:
            root = Path(output)
            supervisor["retain_witness_hold"](root, trace, X["CLIENT"], "egl", ":0", 10, ValueError(error))
            held = json.loads((root / "witness-hold.json").read_bytes())
        result["checks"]["xwayland"] = dict(status="HOLD", error=error, witness_hold=held)
        reported = R["readback"](serial(result), PLAN)["checkpoints"]["vendor"]["checks"]["xwayland"]
        self.assertEqual(reported["witness_hold"]["error"], error)
        self.assertEqual(reported["witness_hold"]["trace"], held["trace"])

        complete = trace + X["ROWS"][-1].encode() + b"\n"
        held.update(zlib_base64_trace=base64.b64encode(zlib.compress(complete)).decode())
        with self.assertRaisesRegex(ValueError, "trace digest"):
            R["readback"](serial(result), PLAN)
        held["trace"] = R["X"]["BASE"]["pin"](complete)
        with self.assertRaisesRegex(ValueError, "Held XWayland trace independently passed"):
            R["readback"](serial(result), PLAN)

    def test_focus_path_change_refused(self):
        item = row("vendor")
        item["checks"]["atspi"]["evidence"]["after"]["target"]["path"] += "2"
        with self.assertRaisesRegex(ValueError, "changed between observations"):
            R["readback"](serial(item), PLAN)


    def test_replays_cups_pdf_under_selected_checkpoints_only(self):
        output = R["readback"](serial(*(print_row(phase) for phase in R["PHASES"])), PRINT_PLAN)
        self.assertEqual(output["status"], "PASS_XWAYLAND_ATSPI_AND_CUPS")
        with self.assertRaisesRegex(ValueError, "Unknown desktop diagnostic checks"):
            R["readback"](serial(print_row("vendor")), PLAN)
        with self.assertRaisesRegex(ValueError, "status disagrees"):
            R["readback"](serial(row("vendor")), PRINT_PLAN)

    def test_rejects_spool_pdf_pin_mismatch(self):
        result = print_row("vendor")
        result["checks"]["cups"]["evidence"]["report"]["spool"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Private CUPS PDF evidence differs"):
            R["readback"](serial(result), PRINT_PLAN)


if __name__ == "__main__":
    unittest.main()
