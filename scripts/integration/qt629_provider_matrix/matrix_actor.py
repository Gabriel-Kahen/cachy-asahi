#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Attach the joined Qt package/guest stage to the guarded denial actor."""

import argparse
import os
from pathlib import Path
import re
from runpy import run_path
import sys
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
B = run_path(str(HERE / "host_binding.py"))
S, H, M, P = (B[name] for name in ("S", "H", "M", "P"))
D, C, T, L, G, CAPSULE = (S[name] for name in ("D", "C", "T", "L", "G", "CAPSULE"))
need = T.need

PREP_KIND = "QT629_PROVIDER_MATRIX_ACTOR_PREPARATION_V1"
REPLAY_KIND = "QT629_PROVIDER_MATRIX_REPLAY_BINDING_V1"
REPLAY_PASS = "PASS_SCREENCAST_PREBOOT_NO_GUEST"
PREP_FIELDS = {
    "kind", "authority", "nonce", "preview", "preceding_authority", "source", "successor",
    "plan", "init", "base_qemu_sha256", "qemu_sha256", "joined_preparation", "actor_source",
}
JOINED = Path("/inputs/joined")
QT_MEDIA = Path("/inputs/qt-media")
ACTOR_SOURCE = HERE / "matrix_actor.py"
ADMISSION_MOUNTS = {
    "documents_stopped": S["DOCUMENTS_STOPPED"], "device_help": S["SUCCESSOR"]["device_help"],
    "joined": JOINED, "qt_media": QT_MEDIA, "denial_fence": S["CACHE"],
}


def require_replay(case, selection, expected):
    need(case in ("cold", "warm"), "The joined Qt actor only admits cold and warm denials")
    need(type(selection) is dict and selection.keys() == {"kind", "authority", "case", "nonce", "preparation"}
         and selection["kind"] == REPLAY_KIND and selection["authority"] is None and selection["case"] == case
         and type(selection["nonce"]) is str and re.fullmatch(r"[0-9a-f]{32}", selection["nonce"])
         and selection["preparation"] == expected,
         "Exact phase-specific unissued joined Qt denial binding required")


def scoped_media(plan, joined):
    media = plan["qt_media"]
    paths = {}
    prefix = "qt-replacement/"
    for role, pin in media.items():
        leaf = role.removeprefix(prefix)
        need(role == prefix + leaf and leaf == Path(leaf).name and leaf not in (".", ".."),
             "Unexpected joined Qt media role")
        entry = joined["media"]["inputs/" + role]
        need(entry.keys() == {"bytes", "sha256", "path"} and B["pin"](entry) == pin,
             "Joined Qt media role does not match the stage")
        paths[role] = QT_MEDIA / leaf
    need(joined["media"].keys() == {"inputs/" + role for role in media}, "Expected only the joined Qt media roles")
    return paths


def read_joined(packet, now):
    need(type(packet) is dict and packet.keys() == PREP_FIELDS and packet["kind"] == PREP_KIND
         and packet["authority"] is None and packet["preceding_authority"] == S["PREVIOUS"]
         and packet["successor"] == S["SUCCESSOR_PINS"],
         "Exact unissued Qt actor preparation required")
    T.read(ACTOR_SOURCE, packet["actor_source"], cap=B["SOURCE_CAP"], collect=False)
    joined, _ = D.exact(JOINED / B["PREPARATION"], packet["joined_preparation"], cap=B["PLAN_CAP"])
    staged = joined["staged"]
    need(joined["kind"] == B["KIND"] and joined["authority"] is None and joined["execution"] == "NOT RUN"
         and joined["custody"] == "UNISSUED_SOURCE_ONLY" and joined["trust"] == "CURRENT_QT_TEST_INPUTS_VERIFIED"
         and joined["nonce"] == packet["nonce"] and joined["preview"]["manifest"] == packet["preview"]
         and joined["retained"]["authority"] == packet["preceding_authority"]
         and joined["successor"] == packet["successor"] and joined["source"] == packet["source"]
         and joined["documents_stopped"] == CAPSULE.DOCUMENTS_STOPPED
         and staged["code/plan.json"] == packet["plan"] and staged["guest-init.sh"] == packet["init"],
         "Joined Qt host and actor preparation differ")
    plan, _ = D.exact(S["GUEST_PLAN"], packet["plan"], cap=B["PLAN_CAP"])
    need(plan["nonce"] == packet["nonce"] and plan["manifest"] == packet["preview"]
         and joined["witnesses"] == plan[B["FIELD"]], "Joined Qt plan or phase selection differs")
    L.O.check_current_trust(T, plan["media"], now)
    profile = P["plan_profile"](plan["qt_replacement"])
    need(profile is not None, "The joined matrix requires the signed Qt parity profile")
    review = profile["test_review"]
    need(review["not_before"] <= now and now + L.O.TRUST_ALLOWANCE < review["not_after"],
         "Current Qt TEST trust must cover the guarded guest allowance")

    paths, sources = B["commit_sources"]()
    need(sources == packet["source"], "Reviewed joined Qt sources differ in the actor")
    init = L.init_bytes()
    need(T.pin(init) == H["PID1"], "The frozen stock Qt PID 1 differs")
    derived, files, base, argv = B["plan_and_argv"](
        paths, sources, packet["nonce"], plan["media"], plan["qt_media"], profile, init)
    need(derived == plan and staged == {leaf: T.pin(raw) for leaf, raw in files.items()}
         and joined["boot_argv"] == dict(stock_sha256=CAPSULE.argv_digest(base),
                                        joined_sha256=CAPSULE.argv_digest(argv), joined=argv)
         and packet["base_qemu_sha256"] == CAPSULE.argv_digest(base)
         and packet["qemu_sha256"] == CAPSULE.argv_digest(argv), "Joined Qt staged worker or exact QEMU command differs")
    for leaf, raw in files.items():
        T.read(JOINED / leaf, staged[leaf], cap=len(raw), collect=False)

    qt_paths = scoped_media(plan, joined)
    need({item.name for item in QT_MEDIA.iterdir()} == {item.name for item in qt_paths.values()},
         "Exact read-only Qt media inputs required")
    C.actor_boundary({"qt-" + role: path for role, path in qt_paths.items()})
    for role, path in qt_paths.items():
        T.read(path, plan["qt_media"][role], cap=16 << 20, collect=False)

    return plan, profile, qt_paths


def packed_joined(staging, plan, root):
    """Keep the exact Asahi transport and add the independently pinned joined guest files."""
    _, stock_pins = L.selection()
    stock = {key: plan[key] for key in ("kind", "nonce", "manifest", "media")} | {"code": stock_pins}
    files, aliases, _ = L.copy_transport(staging, stock, root)

    for role in (*(f"code/{leaf}" for leaf in stock_pins), "code/plan.json"):
        (root / role).unlink()
        del files[role]
    replacement = {f"code/{leaf}": pin for leaf, pin in plan["code"].items()}
    replacement["code/plan.json"] = T.pin(T.encoded(plan))
    for role, pin in replacement.items():
        need(role not in aliases and role not in files, "Joined Qt code overlaps the stock transport")
        C.checked_copy(JOINED / role, root / role, pin)
        files[role] = pin
    for role, pin in plan["qt_media"].items():
        dest = f"inputs/{role}"
        need(dest not in aliases and dest not in files, "Joined Qt media overlaps the stock transport")
        C.checked_copy(QT_MEDIA / Path(role).name, root / dest, pin)
        files[dest] = pin

    directories = {str(path.relative_to(root)) for path in root.rglob("*") if not path.is_symlink() and path.is_dir()}
    return files, aliases, directories


def actor(case, binding_sha):
    need(case in ("cold", "warm"), "The joined Qt actor only admits cold and warm denials")
    need(sys.flags.isolated and sys.dont_write_bytecode and D.SOURCE == Path("/src")
         and os.environ.get(L.ACTOR) == "1", "Expected the selected isolated Qt matrix actor")
    C.actor_boundary(S["ACTOR_PATHS"] | {"preparation": S["PREPARATION"], "authority": S["BINDING"],
                                        "plan": S["GUEST_PLAN"]} | ADMISSION_MOUNTS)
    binding, binding_pin = D.exact(S["BINDING"])
    need(binding_pin["sha256"] == binding_sha, "Selected joined Qt denial binding digest differs")
    packet, prep_pin = D.exact(S["PREPARATION"], binding.get("preparation"))
    require_replay(case, binding, prep_pin)
    need(binding["nonce"] == packet["nonce"], "Joined Qt binding and preparation nonces differ")
    plan, _, _ = read_joined(packet, int(time.time()))

    def selected_sources():
        return B["commit_sources"]()[1]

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
        witness, profile, _ = read_joined(sealed, int(time.time()))
        need(witness == plan, "Joined Qt plan changed during preboot")
        S["verify_admission"]({"documents_stopped": CAPSULE.DOCUMENTS_STOPPED, "nonce": sealed["nonce"]})
        H["verify_qt_test"](QT_MEDIA, profile["test_review"], profile=profile)

    def unavailable_export(*_args, **_kwargs):
        raise ValueError("An unissued Qt denial must stop before guest evidence export")

    legacy = SimpleNamespace(**(vars(L) | {"copy_transport": packed_joined}))
    run = D.bound(
        D.actor, L=legacy, CAPSULE=CAPSULE, SUCCESSOR=S["SUCCESSOR"], SUCCESSOR_PINS=S["SUCCESSOR_PINS"],
        FRESH_PREVIEW=packet["preview"], selected_sources=selected_sources, plan_from_staging=plan_from_staging,
        selected_argv=S["selected_argv"], PREP_KIND=PREP_KIND, REPLAY_KIND=REPLAY_KIND,
        add_checkpoint=joined_base, init_bytes=lambda: T.read(JOINED / "guest-init.sh", packet["init"], cap=B["SOURCE_CAP"]),
        selection=L.selection, export=unavailable_export, STAGED_KERNEL="ScreenCast-Image",
        SUCCESSOR_FIELD="screencast_successor", REPLAY_PASS=REPLAY_PASS,
        ADMISSION_MOUNTS=ADMISSION_MOUNTS, verify_admission=verify_admission,
    )
    return run(case, binding_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("cold", "warm"))
    parser.add_argument("binding_sha")
    args = parser.parse_args()
    try:
        return actor(args.case, args.binding_sha)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Joined Qt ScreenCast denial refused: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
