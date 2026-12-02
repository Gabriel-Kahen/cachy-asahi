#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Replay the retained Qt matrix inputs without preparing or launching a guest."""

import argparse
import json
from pathlib import Path
from runpy import run_path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
QT = HERE.parent / "qt612_r132_replacement"
P = run_path(str(QT / "prepare.py"))
C = P["C"]
M = run_path(str(HERE / "checkpoints.py"))
need = M["need"]
LOCK = json.loads((HERE / "inputs.lock.json").read_bytes())


def operand_pin(row):
    return C.file_pin(row["bytes"], row["sha256"])


def pin(role):
    return operand_pin(LOCK["evidence"][role])


def selected(root, role):
    return root / LOCK["evidence"][role]["path"]


def read(path, expected):
    return C.read(path, expected["bytes"], expected)[0]


def replay(script, **options):
    argv = [sys.executable, "-I", "-B", str(script)]
    for key, value in options.items():
        argv.extend(("--" + key.replace("_", "-"), str(value)))
    return subprocess.check_output(argv)


def verify_vendor(report, report_path, portal_source, baseline, projected):
    git = ["git", "-C", str(portal_source)]
    revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    need(revision == LOCK["vendor_reader_revision"], "Select the reviewed attempt 08 reader checkout")
    subprocess.run([*git, "diff", "--quiet", "HEAD", "--", "scripts"], check=True)
    attempt = report_path.parent
    raw = replay(portal_source / "scripts/integration/qt629_portal_fuse_probe/screencast_readback.py",
                 live=attempt / "live", authority=attempt / "authority.ROOT.json",
                 authority_sha256=report["authority"]["sha256"],
                 preparation_sha256=report["preparation"]["sha256"],
                 owner_terminal_sha256=report["owner_terminal"]["sha256"])
    need(C.pin(raw) == pin("vendor_stopped"), "Attempt 08 stopped report did not reproduce")
    guest = report["guest_screencast"]
    M["attribute"](guest, baseline, phase="vendor", run_nonce=report["nonce"])

    # Use the correct projected lock and require the specific provider refusal.
    try:
        M["attribute"](guest, projected, phase="replacement", run_nonce=report["nonce"])
    except ValueError as error:
        need(str(error).startswith("replacement: ScreenCast Qt provider"), "Expected an exact provider refusal")
    else:
        raise ValueError("Vendor ScreenCast was credited to the project provider")

    try:
        M["attribute"](guest, baseline, phase="restoration", run_nonce=report["nonce"])
    except ValueError as error:
        need(str(error) == "restoration: ScreenCast nonce differs", "Expected a distinct phase nonce refusal")
    else:
        raise ValueError("Vendor ScreenCast was credited to project restoration")
    name, version = M["VENDOR"]
    return {"provider": {name: version}, "glib2": M["GLIB"], "nonce": report["nonce"],
            "stopped": C.pin(raw), "frame": guest["session"]["frame"],
            "project_credit_refused": True, "restoration_credit_refused": True}


def verify_desktop(root, data, handoff, platform):
    desktop = data["desktop_stopped"]
    provider = data["desktop_provider_receipt"]
    projection = handoff["projection"]
    need(desktop["nonce"] == provider["nonce"] and desktop["status"] == "PASS_XWAYLAND_MAPPED_TITLE"
         and desktop["provider"]["receipt"] == pin("desktop_provider_receipt")
         and all(provider["original_inputs"][role] == operand_pin(handoff["inputs"][role])
                 for role in ("official_archive", "project_archive"))
         and provider["phases"] == {
             phase: {"lock": lock, "platform": platform}
             for phase, lock in (("baseline", projection["replacement"]["before"]),
                                 ("replacement", projection["replacement"]["after"]),
                                 ("restoration", projection["restoration"]["after"]))},
         "Historical desktop receipt did not use the selected providers and locks")
    owned = selected(root, "desktop_provider_receipt").parents[1]
    raw = replay(HERE.parent / "qt629_desktop_trial/readback.py",
                 serial=owned / "actor/qt629/qemu.stdout", serial_sha256=desktop["uart"]["sha256"],
                 guest_plan=owned / "qt-evidence/guest-plan.json", guest_plan_sha256=desktop["plan"]["sha256"])
    result = json.loads(raw)
    custody = {key: desktop[key] for key in ("plan", "qemu_argv", "qemu_profile", "uart")}
    custody["actor_report"] = desktop["inner"]
    need((result | custody) == data["desktop_readback"] and result["nonce"] == desktop["nonce"]
         and result["status"] == "PASS_XWAYLAND_ATSPI_AND_CUPS", "Historical desktop readback did not reproduce")
    return {"nonce": result["nonce"], "stopped": pin("desktop_stopped"), "provider": pin("desktop_provider_receipt"),
            "readback": pin("desktop_readback")}


def preflight(root, portal_source):
    subprocess.run(["git", "-C", str(REPO), "diff", "--quiet", LOCK["base_revision"], "--",
                    "scripts", f":(exclude){HERE.relative_to(REPO)}"], check=True)
    data = {role: json.loads(read(selected(root, role), pin(role))) for role in LOCK["evidence"]}
    historical = data["historical_handoff"]
    paths = {role: Path(row["path"]) for role, row in historical["inputs"].items()}
    profile = P["load_profile"](selected(root, "historical_profile"), pin("historical_profile")["sha256"])
    handoff = P["handoff"](recovery=paths["project_archive"].parent, official_archive=paths["official_archive"],
                           rollback_evidence=paths["rollback_lock"].parent, terminal=paths["owned_terminal"],
                           public_key=paths["alarm_public_key"], audit=paths["abi_comparison"].parent, profile=profile)
    need(C.pin(C.wire(handoff)) == pin("historical_handoff") and handoff["authority"] is None,
         "Historical unissued archive handoff did not reproduce")
    baseline = read(paths["rollback_lock"], P["PINS"]["rollback_lock"])
    replacement, restored = P["project"](baseline, project_version=P["PARITY_PROJECT_VERSION"])
    locks = {phase: C.file_pin(size, digest) for phase, (size, digest) in M["LOCKS"].items()}
    need(restored == baseline and locks == {
        "vendor": C.pin(baseline), "replacement": C.pin(replacement), "restoration": C.pin(restored),
    }, "Projected inventories differ from the exact provider matrix")
    stopped, preparation, preview = (data[role] for role in ("vendor_stopped", "vendor_preparation", "preview_review"))
    need(stopped["preparation"] == pin("vendor_preparation") and preview["manifest"] == preparation["preview"]
         and preview["authority"] is None and preview["path"] == preparation["paths"]["staging"],
         "Expected the independently reviewed TEST transport")
    read(Path(preview["path"]) / "manifest.json", preview["manifest"])
    successor = preparation["successor"]
    for role in ("kernel", "config", "device_help"):
        read(Path(preparation["paths"]["successor_" + role]), successor[role])

    return {"status": "PASS_QT629_PROVIDER_MATRIX_TEST_SOURCE_DATA_ONLY", "authority": None,
            "base_revision": LOCK["base_revision"], "vendor_reader_revision": LOCK["vendor_reader_revision"],
            "vendor_screencast": verify_vendor(stopped, selected(root, "vendor_stopped"), portal_source,
                                               baseline, replacement),
            "retained_desktop": verify_desktop(root, data, handoff, stopped["protected_platform"]),
            "archive_handoff": pin("historical_handoff"), "project_archive": profile["project_archive"],
            "vendor_archive": operand_pin(handoff["inputs"]["official_archive"]),
            "provider_locks": locks, "successor": successor, "preview_review": pin("preview_review"),
            "preview_last_entry": preview["last_safe_entry_local"],
            "checkpoints": {phase: "NOT RUN" for phase in ("replacement", "restoration")},
            "launch_gate": "HOLD_PORTAL_QT_CHECKPOINT_INTEGRATION", "physical_m2": "NOT RUN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=Path.home() / ".codex/evidence")
    parser.add_argument("--portal-source", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(preflight(args.evidence.resolve(strict=True), args.portal_source.resolve(strict=True)),
                         indent=2, sort_keys=True))
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Qt provider matrix preflight held: {error}\n")


if __name__ == "__main__":
    main()
