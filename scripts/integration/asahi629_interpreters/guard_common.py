# SPDX-License-Identifier: MIT
"""Exact interpreter actor bindings independent of resource admission."""

import hashlib
import json
from pathlib import Path
import re
from runpy import run_path
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
O = SimpleNamespace(**run_path(str(HERE / "owner.py")))
S = O.S
L = S.legacy()
T = L.T
R = O.R
OUT = Path("/out/asahi629")
BASE = Path("/inputs/base-binding.json")
SCOPE = Path("/inputs/interpreter-selection.json")
STAGE = Path("/inputs/interpreter-stage")
PREPARATION = Path("/inputs/preparation.json")
AUTHORITY = Path("/inputs/authority.json")
QUIET = Path("/inputs/quiet-observation.json")
READY = Path("/inputs/live-readiness.json")
CACHE = Path("/inputs/cache-controls.py")
IMAGE_NAMES = {"Image", "boot.raw", "inputs.raw"}
CASES = ("cold", "warm", "live")
CACHE_PIN = "718a1e24e8cc4f4f8828589f8aca3be5d98df55852101577ae345a853d2ae023"
PASS_DENY = "PASS_ASAHI629_INTERPRETERS_PREBOOT_NO_GUEST"
PREP_KIND = "ASAHI629_INTERPRETERS_GUARDED_PREPARATION_V1"
DENIAL_KIND = "ASAHI629_INTERPRETERS_DENIAL_BINDING_V1"
GRANT_KIND = "ROOT_ASAHI629_INTERPRETERS_SLOT_V1"
READY_KIND = "ASAHI629_INTERPRETERS_LIVE_READINESS_V1"
ACTOR_ENTRY = "/src/scripts/integration/asahi629_interpreters/guard_actor.py"
BUDGET = {"cold": 420, "warm": 420, "live": 1500}


def argv_digest(argv):
    data = json.dumps(argv, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def selected(path, expected=None, *, cap=128 << 10):
    raw = T.read(path, expected, cap=cap)
    result = T.decode(raw)
    T.need(raw == T.encoded(result), "Canonical guarded input required: " + path.name)
    return result, T.pin(raw)


def derive_argv(plan, pin):
    nonce = plan["nonce"]
    T.need(re.fullmatch(r"[a-f0-9]{32}", nonce) and T.pin(T.encoded(plan)) == pin, "Exact interpreter boot plan required")
    part = f"{int(nonce[:8], 16) or 1:08x}-01"
    return L.C.qemu_argv(OUT, nonce, part, pin["sha256"], plan["code"]["asahi-guest.py"]["sha256"])


def verify_argv(argv, nonce, plan_pin, worker_pin):
    part = f"{int(nonce[:8], 16) or 1:08x}-01"
    T.need(argv == L.C.qemu_argv(OUT, nonce, part, plan_pin["sha256"], worker_pin["sha256"]),
           "Exact offline R132 interpreter QEMU argv required")


def window(plan, now, allowance):
    for label, cert in (("Preview", plan["media"]["keys"]["preview-test"]), ("interpreter", plan["interpreter_review"])):
        try:
            L.G.current_test(T, cert, now, remaining=allowance)
        except ValueError as error:
            raise ValueError(f"{label} TEST certificate must cover {allowance} more seconds") from error


def grant(row, prep, prep_pin, case, now):
    T.need(type(row) is dict and row.keys() == {
        "kind", "issuer", "nonce", "case", "preparation", "argv_sha256", "not_before", "not_after",
        "prior_denials", "quiet", "readiness",
    } and row["kind"] == GRANT_KIND and row["issuer"] == "Root"
        and row["case"] == case and case in CASES and row["nonce"] == prep["nonce"]
        and row["preparation"] == prep_pin and row["argv_sha256"] == argv_digest(prep["expected_qemu"])
        and type(row["not_before"]) is type(row["not_after"]) is int
        and row["not_before"] <= now < row["not_after"] - (BUDGET[case] + 240)
        and 0 < row["not_after"] - row["not_before"] <= 4 * 3600
        and type(row["prior_denials"]) is dict
        and set(row["prior_denials"]) == {"cold": set(), "warm": {"cold"}, "live": {"cold", "warm"}}[case]
        and (case == "live") == (row["quiet"] is not None)
        and (case == "live") == (row["readiness"] is not None),
        "A separate coordinator grant covering the scheduled case and budget is required")
