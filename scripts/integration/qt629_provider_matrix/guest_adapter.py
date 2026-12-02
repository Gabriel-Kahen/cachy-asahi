# SPDX-License-Identifier: MIT
"""Join a sealed FUSE ScreenCast phase to the active Qt parity transaction."""

import os
from pathlib import Path
import sys
import time


MATRIX = "scripts/integration/qt629_provider_matrix/checkpoints.py"
FUSE = "scripts/integration/qt629_portal_fuse_probe/"
VIRTUAL = "scripts/virtual/common.py"
FIELD = "qt_provider_screencast"
SOURCE_CAP = 128 << 10
INVENTORY_CAP = 64 << 10


def guest_selection(T, G, code, plan, tokens):
    """Check the joined boot selection before the base package transactions."""
    pins = plan["code"]
    T.need(set(plan) == {"kind", "nonce", "code", "manifest", "media", "qt_media", "qt_replacement", FIELD}
           and plan["kind"] == G.BOOT, "Expected the exact joined Qt ScreenCast guest plan")
    T.need(G.SCREENCAST_CODE | {MATRIX} <= pins.keys(), "Complete pinned FUSE and Qt phase sources required")
    for leaf in sorted(G.SCREENCAST_CODE | {MATRIX}):
        T.read(code / leaf, pins[leaf], cap=SOURCE_CAP, collect=False)
    matrix = G.pinned_module(code / MATRIX, pins[MATRIX])
    capsule = G.pinned_module(code / (FUSE + "screencast_capsule.py"), pins[FUSE + "screencast_capsule.py"])
    boot_nonce = plan["nonce"]
    capsule.boot_binding(" ".join(tokens), boot_nonce)
    T.need(plan[FIELD] == matrix.plan_selection(boot_nonce, capsule.DOCUMENTS_STOPPED),
           "Expected both selected phases of the signed Qt parity profile")
    return matrix


def bind(T, O, G, code, plan, profile, deadline, retirement_error):
    T.need(profile is not None and deadline is not None and hasattr(G, "SCREENCAST_CODE"),
           "Qt ScreenCast needs the joined signed parity worker and its active deadline")
    tokens = G.bounded(Path("/proc/cmdline"), 16 << 10).decode("ascii").split()
    matrix = guest_selection(T, G, code, plan, tokens)
    T.need(profile["project_version"] == matrix.PROJECT[1] and profile["official_version"] == matrix.VENDOR[1],
           "Expected both selected phases of the signed Qt parity profile")
    pins = plan["code"]
    documents = G.pinned_module(code / (FUSE + "receipt.py"), pins[FUSE + "receipt.py"])
    receipt = G.pinned_module(code / (FUSE + "screencast_receipt.py"), pins[FUSE + "screencast_receipt.py"])
    virtual = G.pinned_module(code / VIRTUAL, pins[VIRTUAL])
    boot_nonce = plan["nonce"]
    selected = plan[FIELD]
    args = [sys.executable, "-I", "-B", str(code / (FUSE + "screencast_supervisor.py")),
            "--nonce", boot_nonce, "--plan-sha256", T.pin(T.encoded(plan))["sha256"], "--qt-phase"]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(O.WORK), "LC_ALL": "C", "TZ": "UTC",
           "LD_LIBRARY_PATH": "/trial-media/runtime/usr/lib"}
    evidence = O.WORK / "qt-replacement-evidence"

    def run_phase(phase):
        checkpoint = selected["phases"][phase]
        inventory = T.read(evidence / (phase + ".lock"), checkpoint["inventory"], cap=INVENTORY_CAP)
        remaining = deadline - time.monotonic()
        T.need(remaining > 0, "Guest deadline exhausted before " + phase + " ScreenCast launch")
        try:
            result = virtual.bounded([*args, phase], env=env, timeout=min(G.SCREENCAST_SECONDS, remaining),
                                     limit=G.SCREENCAST_RECEIPT_LIMIT)
        except Exception as error:
            raise retirement_error(f"{phase} ScreenCast supervisor retirement could not be verified: {error}") from error
        if result["returncode"] != 0 or result["error"] or result["stderr"]:
            detail = result["error"] or result["stderr"][:512] or "supervisor exit"
            raise retirement_error(f"{phase} ScreenCast supervisor retirement could not be verified: {detail}")

        body = receipt.validate(T.decode(result["stdout"]), checkpoint["request_nonce"], documents.validate,
                                phase_provider=matrix.PROVIDERS[phase], boot_nonce=boot_nonce)
        matrix.attribute(body, inventory, phase=phase, run_nonce=boot_nonce)
        raw = T.encoded(body)
        T.need(0 < len(raw) <= G.SCREENCAST_RECEIPT_LIMIT, "ScreenCast phase receipt exceeds guest evidence bound")
        with (evidence / (phase + "-screencast.json")).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        return T.pin(raw)

    return run_phase
