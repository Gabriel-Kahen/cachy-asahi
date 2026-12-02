# SPDX-License-Identifier: MIT
"""Qualify Documents, a Wayland callback and ScreenCast on the selected clone."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
import signal
import subprocess
from types import SimpleNamespace
from uuid import UUID

CODE = Path("/trial-code")
ROOT = Path("/trial-scratch")
REPORT = Path("/run/asahi629-glib-portal.json")
FUSE = "scripts/integration/qt629_portal_fuse_probe/"
PLATFORM = "scripts/integration/asahi629_glib_desktop_matrix/service_guest.py"
INPUTS = {"candidate.lock", "platform.lock.json", "service.binding.json"}
REPORT_KIND = "ASAHI629_CANDIDATE_GLIB_PORTAL_GUEST_V2"
STATUS = "PASS_CANDIDATE_GLIB_WAYLAND_AND_SCREENCAST"
REPORTS = {
    "combined": (REPORT_KIND, STATUS),
    "screencast-only": ("ASAHI629_CANDIDATE_GLIB_SCREENCAST_ONLY_GUEST_V1", "PASS_CANDIDATE_GLIB_SCREENCAST_ONLY"),
}
LOCAL_INVENTORY = ("/usr/bin/pacman", "--config", "/dev/null", "-Q")


def module(path):
    return SimpleNamespace(**run_path(str(CODE / path)))


def decode(data, pairs):
    return json.loads(data, object_pairs_hook=pairs)


def validate_inventory(result, packages, phase):
    if result.returncode == 0 and result.stderr == b"" and result.stdout == packages:
        return
    raw = result.stdout
    detail = " ".join(result.stderr[:256].decode("ascii", "replace").split())
    raise ValueError(f"Candidate package lock differs at {phase}, exit={result.returncode}, "
                     f"rows={len(raw.splitlines())}, bytes={len(raw)}, sha256={hashlib.sha256(raw).hexdigest()}, "
                     f"stderr_bytes={len(result.stderr)}, diagnostic={detail!r}")


def run(nonce, plan_sha):
    # PID 1 independently checks plan and worker bytes before launching us.
    platform = module(PLATFORM)
    read, pin, need = platform.read, platform.pin, platform.need
    selected = read(CODE / "plan.json", 64 << 10)
    need(pin(selected)["sha256"] == plan_sha, "Guest plan changed after PID 1 verification")
    plan = json.loads(selected)
    report_kind, status = REPORTS[plan["profile"]]
    need(plan["nonce"] == nonce and plan["kind"] == report_kind and plan["inputs"].keys() == INPUTS
         and plan["physical_m2"] == "NOT RUN" and plan["composition_approval"] == "UNAPPROVED",
         "Expected the nonce-bound candidate portal selection")
    for section, prefix in (("code", ""), ("inputs", "data/")):
        for leaf, expected in plan[section].items():
            need(not leaf.startswith("/") and all(part not in ("", ".", "..") for part in leaf.split("/"))
                 and pin(read(CODE / (prefix + leaf), 128 << 10)) == expected, "Selected guest file differs: " + leaf)
    capsule = module(FUSE + "screencast_capsule.py")
    docs = module(FUSE + "receipt.py")
    validator = module(FUSE + "screencast_receipt.py")
    supervisor = module(FUSE + "screencast_supervisor.py")
    ordinary = supervisor.DOC.ORDINARY
    cmdline = supervisor.P.read(Path("/proc/cmdline"), 4096).decode("ascii")
    capsule.boot_binding(cmdline, nonce)
    need(os.getppid() == 1 and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
         and os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
         and {node.name for node in Path("/sys/class/net").iterdir()} == {"lo"},
         "Expected the offline AArch64/16 KiB control boot")
    boot_id = supervisor.P.read(Path("/proc/sys/kernel/random/boot_id"), 64).decode("ascii").strip()
    need(str(UUID(boot_id)) == boot_id, "Expected a kernel boot identity")

    packages = read(CODE / "data/candidate.lock", 16 << 10)
    need(len(packages.splitlines()) == 629, "Expected the exact 629 package rows")
    expected = decode(read(CODE / "data/platform.lock.json", 128 << 10), supervisor.A.unique)
    binding = decode(read(CODE / "data/service.binding.json", 2048), supervisor.A.unique)

    def observe(phase):
        installed = supervisor.A.command(ordinary + list(LOCAL_INVENTORY), supervisor.A.ENV, seconds=12, limit=16 << 10)
        validate_inventory(installed, packages, phase)
        platform.platform(ROOT, expected, binding["initramfs"])

    observe("entry")
    proof = supervisor.run(nonce, plan_sha)
    validator.validate(proof, nonce, docs.validate)
    observe("retirement")
    need(not supervisor.DOC.L.children(os.getpid()), "An owned guest process survived")
    report = {"kind": report_kind, "status": status, "nonce": nonce, "plan_sha256": plan_sha,
              "boot_id": boot_id, "machine": "aarch64", "page_size": 16384, "candidate": plan["candidate"],
              "before_and_after": {"packages": pin(packages), "protected": plan["inputs"]["platform.lock.json"],
                                   "package_count": 629, "protected_entries": len(expected)},
              "proof": proof, "physical_m2": "NOT RUN", "composition_approval": "UNAPPROVED"}
    raw = (json.dumps(report, sort_keys=True, allow_nan=False) + "\n").encode("ascii")
    need(len(raw) <= 32 << 10, "Candidate portal receipt exceeded its bound")
    platform.write(REPORT, raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nonce")
    parser.add_argument("plan_sha")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{32}", args.nonce) or not re.fullmatch(r"[0-9a-f]{64}", args.plan_sha):
        parser.error("Expected the selected guest nonce and plan digest")

    def interrupted(_signal, _frame):
        raise InterruptedError("Candidate portal guest worker interrupted")

    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        run(args.nonce, args.plan_sha)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, "Candidate portal guest held: " + str(error)[:1024] + "\n")


if __name__ == "__main__":
    main()
