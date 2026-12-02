# SPDX-License-Identifier: MIT
"""Qt provider attribution for an already validated ScreenCast receipt."""

import hashlib
import re


KIND = "qt629-provider-screencast-matrix-v1"
GLIB = "2.88.3-1"
PROTECTED = {"bytes": 88933, "sha256": "b4d84a4eacba5e57264bdaca91b68034e87cbd4d997975c55e1f2da3688218a7"}
VENDOR = ("qt6-base", "6.12.0-3")
PROJECT = ("cachy-asahi-qt612-gui-server-source-reference", "6.12.0-4")
PROVIDERS = {"vendor": VENDOR, "replacement": PROJECT, "restoration": VENDOR}
VENDOR_LOCK = (12346, "f335e8430a1d6f8463e95e16524cf78fc224c24fb31cf8717723370490bae9fa")
PROJECT_LOCK = (12383, "8df473640fc9713377f97a0b1900d09af629819fe293441cb124a99d8e80cb2a")
LOCKS = {"vendor": VENDOR_LOCK, "replacement": PROJECT_LOCK, "restoration": VENDOR_LOCK}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def phase_nonce(run_nonce, phase):
    """Bind the portal request token to one selected checkpoint in a new run."""
    need(re.fullmatch(r"[0-9a-f]{32}", run_nonce) and phase in ("replacement", "restoration"),
         "Expected a matrix run nonce and phase")
    return hashlib.sha256(f"qt629-provider-matrix-v1/{run_nonce}/{phase}".encode("ascii")).hexdigest()[:32]


def plan_selection(run_nonce, documents_stopped):
    phases = {}
    for phase in ("replacement", "restoration"):
        name, version = PROVIDERS[phase]
        size, digest = LOCKS[phase]
        phases[phase] = {"provider": {name: version}, "request_nonce": phase_nonce(run_nonce, phase),
                         "inventory": {"bytes": size, "sha256": digest}}
    return {"kind": KIND, "documents_stopped": documents_stopped, "phases": phases}


def attribute(receipt, inventory, *, phase, run_nonce):
    """Match exact installed package and lock to an independently selected phase and nonce."""
    need(phase in PROVIDERS and re.fullmatch(r"[0-9a-f]{32}", run_nonce), "Expected an exact checkpoint selection")
    nonce = run_nonce if phase == "vendor" else phase_nonce(run_nonce, phase)
    session = receipt["session"]
    name, version = PROVIDERS[phase]
    measured = {owner: session["packages"][owner] for owner, _ in (VENDOR, PROJECT) if owner in session["packages"]}
    need(measured == {name: version}, f"{phase}: ScreenCast Qt provider must be {name} {version}")
    need(session["packages"].get("glib2") == receipt["sdk"].get("glib2") == GLIB,
         f"{phase}: ScreenCast requires original GLib {GLIB}")
    need(receipt["nonce"] == session["nonce"] == nonce, f"{phase}: ScreenCast nonce differs")
    need((len(inventory), hashlib.sha256(inventory).hexdigest()) == LOCKS[phase],
         f"{phase}: exact Asahi629 inventory differs")
