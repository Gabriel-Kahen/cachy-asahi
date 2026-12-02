#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run the exact joined Qt matrix with a separate live coordinator grant."""

import argparse
import os
from pathlib import Path
import re
from runpy import run_path
import sys
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
A = run_path(str(HERE / "matrix_actor.py"))
B, S, D, C, T, L, H, P = (A[name] for name in ("B", "S", "D", "C", "T", "L", "H", "P"))
CAPSULE, need = A["CAPSULE"], T.need
AUTH_KIND = "QT629_PROVIDER_MATRIX_LIVE_ROOT_AUTHORITY_V1"
READY_KIND = "QT629_PROVIDER_MATRIX_LIVE_READINESS_UNISSUED_V1"
AUTH_FIELDS = {"kind", "issuer", "nonce", "preparation", "replays", "quiet", "readiness",
               "actor_source", "argv_sha256"}
REPLAY_FIELDS = {"owner", "peak", "phases", "summary"}
READINESS = Path("/inputs/live-readiness.json")
QUIET = Path("/inputs/quiet-observation.json")
ACTOR_SOURCE = HERE / "matrix_live_actor.py"
ACTOR_PREFIX = ["-I", "-B", "/src/scripts/integration/qt629_provider_matrix/matrix_live_actor.py", "live"]
ADMISSION_MOUNTS = {key: path for key, path in A["ADMISSION_MOUNTS"].items() if key != "denial_fence"} | {
    "readiness": READINESS, "quiet": QUIET,
}
CAP = 128 << 10


def exact_pin(value):
    return (type(value) is dict and value.keys() == {"bytes", "sha256"}
            and type(value["bytes"]) is int and 0 < value["bytes"] <= 512 << 10
            and type(value["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None)


def validate_authority(binding, packet, prep_pin, readiness, ready_pin):
    need(type(binding) is dict and binding.keys() == AUTH_FIELDS
         and binding["kind"] == AUTH_KIND and binding["issuer"] == "Root"
         and type(binding["nonce"]) is str and re.fullmatch(r"[0-9a-f]{32}", binding["nonce"])
         and all(exact_pin(binding[role]) for role in ("preparation", "quiet", "readiness", "actor_source"))
         and type(binding["argv_sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", binding["argv_sha256"])
         and type(binding["replays"]) is dict and binding["replays"].keys() == {"cold", "warm"},
         "Exact issued Qt matrix live authority required")
    for replay in binding["replays"].values():
        need(type(replay) is dict and replay.keys() == REPLAY_FIELDS and type(replay["peak"]) is int
             and 0 < replay["peak"] <= 5 << 30 and all(exact_pin(replay[role]) for role in ("owner", "phases", "summary")),
             "Both exact retired matrix denials required for live")
    need(binding["replays"]["cold"]["owner"] != binding["replays"]["warm"]["owner"],
         "Cold and warm live admission evidence must be distinct")
    live = readiness["live"]
    need(readiness["kind"] == READY_KIND and readiness["authority"] is None and readiness["execution"] == "NOT RUN"
         and binding["readiness"] == ready_pin
         and binding["preparation"] == readiness["actor_preparation"] == prep_pin
         and binding["nonce"] == readiness["nonce"] == packet["nonce"]
         and readiness["joined_preparation"] == packet["joined_preparation"]
         and binding["replays"] == readiness["replays"] and binding["quiet"] == readiness["quiet"]
         and binding["actor_source"] == live["actor_source"]
         and binding["argv_sha256"] == readiness["argv_sha256"] == packet["qemu_sha256"]
         and live["actor_argv_prefix"] == ACTOR_PREFIX
         and type(live["expected_qemu"]) is list and all(type(arg) is str and arg for arg in live["expected_qemu"])
         and CAPSULE.argv_digest(live["expected_qemu"]) == binding["argv_sha256"],
         "Qt live authority does not match the exact readiness, operands or admitted argv")


def export_matrix(disk, dest, *, held, plan, profile, plan_pin):
    """Export bounded Asahi and matrix evidence without copying original archives."""
    result_size = H["E"]["RESULT_BYTES"]
    disk_pin = T.read(disk, cap=result_size, collect=False)
    review = profile["test_review"]
    qt_media = A["QT_MEDIA"]
    test_inputs = {
        "test-certificate.gpg": (qt_media / "test-certificate.gpg", review["certificate"]),
        "test-signature.sig": (qt_media / (P["project_name"](profile) + ".sig"), review["signature"]),
    }
    return H["export_result"](
        disk, disk_pin, dest.parent / "qt-evidence", held=held, test_inputs=test_inputs, asahi_bundle=dest,
        expected_nonce=plan["nonce"], profile=profile, matrix=True, plan_raw=T.encoded(plan), plan_pin=plan_pin,
    )


def actor(case, binding_sha):
    need(case == "live", "The separate Qt live actor admits only the live case")
    need(sys.flags.isolated and sys.dont_write_bytecode and D.SOURCE == Path("/src")
         and os.environ.get(L.ACTOR) == "1", "Expected the selected isolated Qt matrix actor")
    C.actor_boundary(S["ACTOR_PATHS"] | {
        "preparation": S["PREPARATION"], "authority": S["BINDING"], "plan": S["GUEST_PLAN"],
    } | ADMISSION_MOUNTS)

    binding, binding_pin = D.exact(S["BINDING"])
    need(binding_pin["sha256"] == binding_sha, "Selected Qt live authority digest differs")
    need(type(binding) is dict and binding.keys() == AUTH_FIELDS and binding["kind"] == AUTH_KIND
         and binding["issuer"] == "Root", "Exact issued Qt matrix live authority required")
    packet, prep_pin = D.exact(S["PREPARATION"], binding["preparation"])
    readiness, ready_pin = D.exact(READINESS, binding["readiness"])
    validate_authority(binding, packet, prep_pin, readiness, ready_pin)
    D.exact(QUIET, binding["quiet"])
    T.read(ACTOR_SOURCE, binding["actor_source"], cap=CAP, collect=False)
    claim = D.ACTOR_OUT.parent / (".asahi629-claim-" + binding["nonce"])
    need(not os.path.lexists(claim), "Qt matrix live grant has already been claimed")
    plan, profile, _ = A["read_joined"](packet, int(time.time()))

    def joined_base(base, _code):
        need({key: plan[key] for key in ("kind", "nonce", "manifest", "media")} == {
            key: base[key] for key in ("kind", "nonce", "manifest", "media")
        }, "Joined Qt stage differs from the verified base transport")
        return plan

    def plan_from_staging(staging, nonce):
        manifest, _ = D.exact(staging / "manifest.json", packet["preview"], cap=L.O.PLAN_LIMIT)
        need(manifest == plan["media"] and nonce == plan["nonce"], "Joined Qt Preview or nonce differs")
        return plan

    def verify_admission(sealed):
        need(sealed == packet, "Joined Qt actor operands changed")
        witness, reviewed_profile, _ = A["read_joined"](sealed, int(time.time()))
        need(witness == plan and reviewed_profile == profile, "Joined Qt plan changed during live processing")
        S["verify_admission"]({"documents_stopped": CAPSULE.DOCUMENTS_STOPPED, "nonce": sealed["nonce"]})
        H["verify_qt_test"](A["QT_MEDIA"], profile["test_review"], profile=profile)

    def checked_export(_reader, disk, dest, *, held):
        export_matrix(disk, dest, held=held, plan=plan, profile=profile, plan_pin=packet["plan"])

    legacy = SimpleNamespace(**(vars(L) | {"copy_transport": A["packed_joined"]}))
    run = D.bound(
        D.actor, L=legacy, CAPSULE=CAPSULE, SUCCESSOR=S["SUCCESSOR"], SUCCESSOR_PINS=S["SUCCESSOR_PINS"],
        FRESH_PREVIEW=packet["preview"], selected_sources=lambda: B["commit_sources"]()[1],
        plan_from_staging=plan_from_staging, selected_argv=S["selected_argv"], PREP_KIND=A["PREP_KIND"],
        AUTH_KIND=AUTH_KIND, add_checkpoint=joined_base, init_bytes=lambda: T.read(
            A["JOINED"] / "guest-init.sh", packet["init"], cap=B["SOURCE_CAP"]),
        selection=L.selection, export=checked_export, STAGED_KERNEL="ScreenCast-Image",
        SUCCESSOR_FIELD="screencast_successor", REPLAY_PASS=A["REPLAY_PASS"],
        ADMISSION_MOUNTS=ADMISSION_MOUNTS, verify_admission=verify_admission,
    )
    return run(case, binding_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("live",))
    parser.add_argument("binding_sha")
    args = parser.parse_args()
    try:
        return actor(args.case, args.binding_sha)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Joined Qt ScreenCast live actor refused: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
