# SPDX-License-Identifier: MIT
"""Bind the commissioned Documents result to the ScreenCast actor profile."""

import argparse
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
D = SimpleNamespace(**run_path(str(HERE / "documents_actor.py")))
CAPSULE = D.module(HERE / "screencast_capsule.py")
L, T, G, C = D.L, D.T, D.G, D.C
need = D.need
ACTOR_PATHS, PREPARATION, GUEST_PLAN, PRECEDING, BINDING = (
    D.ACTOR_PATHS, D.PREPARATION, D.GUEST_PLAN, D.PRECEDING, D.BINDING)
PREVIOUS, FRESH_PREVIEW, CACHE, CACHE_PIN = D.PREVIOUS, D.FRESH_PREVIEW, D.CACHE, D.CACHE_PIN
PREP_KIND = "SCREENCAST_PORTAL_PREPARATION_V1"
AUTH_KIND = "SCREENCAST_PORTAL_ROOT_AUTHORITY_V1"
REPLAY_KIND = "SCREENCAST_PORTAL_REPLAY_BINDING_V1"
DOCUMENTS_STOPPED = Path("/inputs/documents-stopped-pass.json")
SUCCESSOR = D.SUCCESSOR | {"device_help": Path("/inputs/successor/device-help.log")}
SUCCESSOR_PINS = {role: dict(bytes=size, sha256=digest) for role, (size, digest) in CAPSULE.PINS.items()}
EXTRA = {leaf: D.SOURCE / leaf for leaf in G.SCREENCAST_CODE}
exact, original_argv = D.exact, D.original_argv
init_bytes = D.bound(D.init_bytes, DOC_RECEIPT=G.SCREENCAST_RECEIPT)
export = D.bound(D.export, DOC_RECEIPT=G.SCREENCAST_RECEIPT)


def selection():
    return D.portal_selection(EXTRA)


def selected_sources():
    paths, _ = selection()
    return L.source_pins() | {
        path.relative_to(D.SOURCE).as_posix(): T.read(path, cap=128 << 10, collect=False)
        for path in (*paths.values(), HERE / "screencast_actor.py", HERE / "documents_actor.py")
    }


def add_checkpoint(base, code):
    return base | {"code": code, "screencast_portal": {"kind": CAPSULE.KIND, "documents_stopped": CAPSULE.DOCUMENTS_STOPPED}}


def selected_argv(base, nonce, base_sha):
    return CAPSULE.derive(base, kind=CAPSULE.KIND, nonce=nonce, base_sha256=base_sha,
                          actor=CAPSULE.ACTOR, pins=CAPSULE.PINS)


def verify_admission(packet):
    need(packet["documents_stopped"] == CAPSULE.DOCUMENTS_STOPPED, "Commissioned Documents pin differs")
    prior, _ = D.exact(DOCUMENTS_STOPPED, CAPSULE.DOCUMENTS_STOPPED)
    need(prior["status"] == "PASS_INDEPENDENT_STOPPED_DOCUMENTS_COMMISSIONING"
         and prior["nonce"] != packet["nonce"] and prior["restored_packages"] == 629 and prior["protected_entries"] == 362
         and prior["scope_container_qemu_absent_twice"] is True
         and prior["guest_documents"]["status"] == "PASS_DOCUMENTS_FUSE_COMMISSIONING",
         "Separately stopped Documents commissioning did not pass")


plan_from_staging = D.bound(D.plan_from_staging, add_checkpoint=add_checkpoint, selection=selection)


def actor(case, binding_sha):
    evaluate = D.bound(
        D.actor, CAPSULE=CAPSULE, SUCCESSOR=SUCCESSOR, SUCCESSOR_PINS=SUCCESSOR_PINS,
        selected_sources=selected_sources, plan_from_staging=plan_from_staging, selected_argv=selected_argv,
        PREP_KIND=PREP_KIND, AUTH_KIND=AUTH_KIND, REPLAY_KIND=REPLAY_KIND, add_checkpoint=add_checkpoint,
        init_bytes=init_bytes, selection=selection, export=export, STAGED_KERNEL="ScreenCast-Image",
        SUCCESSOR_FIELD="screencast_successor", REPLAY_PASS="PASS_SCREENCAST_PREBOOT_NO_GUEST",
        ADMISSION_MOUNTS={"documents_stopped": DOCUMENTS_STOPPED, "device_help": SUCCESSOR["device_help"]}, verify_admission=verify_admission,
    )
    return evaluate(case, binding_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("cold", "warm", "live"))
    parser.add_argument("binding_sha")
    args = parser.parse_args()
    return actor(args.case, args.binding_sha)


if __name__ == "__main__":
    raise SystemExit(main())
