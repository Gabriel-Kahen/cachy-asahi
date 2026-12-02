#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Seal the joined Qt/FUSE guest sources and inputs without issuing or starting anything."""

import argparse
import os
from pathlib import Path
from runpy import run_path
import sys
from tempfile import TemporaryDirectory
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
QT = HERE.parent / "qt612_r132_replacement"
PORTAL = HERE.parent / "qt629_portal_fuse_probe"
M = run_path(str(QT / "controller.py"))
S = run_path(str(PORTAL / "screencast_actor.py"))
K = run_path(str(HERE / "checkpoints.py"))
PHASE = run_path(str(HERE / "phase_sources.py"))
C, H, P, R, need = (M[key] for key in ("C", "H", "P", "R", "need"))
D, CAPSULE = S["D"], S["CAPSULE"]
KIND = "QT629_PROVIDER_SCREENCAST_PREPARATION_UNISSUED_V1"
INPUTS = "QT629_PROVIDER_SCREENCAST_HOST_INPUTS_V1"
FIELD = "qt_provider_screencast"
PREPARATION = "PREPARATION.UNISSUED.json"
SOURCE_CAP = 128 << 10
PIN_KEYS = {"bytes", "sha256"}
PLAN_CAP = H["MAX_PLAN"]
GUARD_FILES = {
    "owner.py": C.file_pin(26801, "ac1b7f932c8a822352d8b5ab1330f97de1a4398dc4e9a62821590b6101cf9b0f"),
    "host-dec01.py": C.file_pin(16830, "5e0cfa761bcf591a340df234fb499e2235d80bc072bbff2305060946b3da0b86"),
}
PROFILE_KEYS = {"profile", "handoff", "test_dir", "weston", "preview_review", "vendor_preparation", "history", "nonce",
                "sources", "r132", "kind"}


def pin(record):
    return C.file_pin(record["bytes"], record["sha256"])


def canonical_file(ref, limit=SOURCE_CAP, expected=None):
    need(type(ref) is dict and ref.keys() == PIN_KEYS | {"path"}
         and type(ref["path"]) is str, "A separately pinned input path is required")
    selected = pin(ref)
    need(expected is None or selected == expected, "Selected input pin differs")
    return C.read(Path(ref["path"]), limit, selected)[0]


def commit_sources():
    """Select the frozen aliases, Qt closure and source used to read the stopped disk."""
    phase = PHASE["paths"](HERE)
    need(phase.keys() <= D.G.SCREENCAST_CODE, "Unexpected Qt phase source role")
    portal = {leaf: ROOT / leaf for leaf in D.G.SCREENCAST_CODE} | D.ALIASES | phase
    qt = {leaf: ROOT / leaf for leaf in H["GUEST_ENTRY"]["source_names"]()}
    extra = {str(path.relative_to(ROOT)): path for path in (HERE / "checkpoints.py", HERE / "guest_adapter.py")}
    base = {leaf: ROOT / relative for leaf, (relative, _, _) in H["BASE"].items()}
    staged = base | qt | portal | extra
    host = set(D.L.source_pins()) | {
        str(path.relative_to(ROOT)) for path in (
            *staged.values(), HERE / "host_binding.py", HERE / "bound_export.py", HERE / "stopped_matrix.py",
            HERE / "phase_sources.py",
            *(QT / name for name in ("controller.py", "host_stage.py", "prepare.py", "export.py", "readback.py")),
            PORTAL / "documents_actor.py", PORTAL / "screencast_actor.py", PORTAL / "stopped_readback.py",
            ROOT / "scripts/integration/arm16k_perl5423_vm/frozen/independent_readback.py",
        )
    }
    sources = {leaf: C.read(ROOT / leaf, SOURCE_CAP, collect=False)[1] for leaf in sorted(host)}
    for leaf, expected in D.ALIAS_PINS.items():
        need(sources[str(staged[leaf].relative_to(ROOT))] == expected, "Frozen portal source alias differs: " + leaf)
    for leaf, expected in PHASE["PINS"].items():
        need(sources[str(phase[leaf].relative_to(ROOT))] == expected, "Frozen Qt phase source alias differs: " + leaf)
    for leaf, (relative, size, digest) in H["BASE"].items():
        if leaf not in D.ALIASES:
            need(sources[relative] == C.file_pin(size, digest), "Frozen base source differs: " + leaf)
    return staged, sources


def plan_and_argv(staged, sources, nonce, manifest, qt_media, profile, raw_init):
    expected_test_roles = M["test_media"](profile)
    media_names = M["fixed_media"](profile).keys() | expected_test_roles | M["WESTON_MEDIA"]
    need(qt_media.keys() == {"qt-replacement/" + name for name in media_names}, "Exact signed Qt and Weston media required")
    review = profile["test_review"]
    need(qt_media["qt-replacement/test-certificate.gpg"] == review["certificate"]
         and qt_media["qt-replacement/" + P["project_name"](profile) + ".sig"] == review["signature"],
         "Selected project TEST archive roles differ from the profile")
    need(review["fingerprint"] not in {key["fingerprint"] for key in manifest["keys"].values()} | D.L.O.HISTORICAL_TEST,
         "Qt TEST signer must be distinct from the Asahi629 keys")
    code = {leaf: C.read(path, SOURCE_CAP, sources[str(path.relative_to(ROOT))])[0] for leaf, path in staged.items()}
    code["asahi-guest.py"], code["operands.py"] = H["guest_checkpoint"](
        code["asahi-guest.py"], code["operands.py"], qt_media, matrix=True)
    init = H["guest_init"](raw_init, profile=profile, matrix=True)
    plan = dict(kind=H["KIND"], nonce=nonce, code={leaf: C.pin(raw) for leaf, raw in code.items()},
                manifest=C.pin(C.wire(manifest)), media=manifest, qt_media=qt_media,
                qt_replacement=dict(project_review=review, wayland_socket=M["DISPLAY_SOCKET"], parity_profile=profile),
                **{FIELD: K["plan_selection"](nonce, CAPSULE.DOCUMENTS_STOPPED)})
    H["GUEST_ENTRY"]["diagnostic_scope"](plan["code"], screencast=True)
    H["GUEST_ENTRY"]["cups_scope"](plan["code"], screencast=True)
    raw = C.wire(plan)
    need(len(raw) <= PLAN_CAP, "Joined guest plan exceeds the selected boot cap")
    partition = f"{int(nonce[:8], 16) or 1:08x}-01"
    base = D.C.qemu_argv(S["D"].ACTOR_OUT, nonce, partition, C.pin(raw)["sha256"], plan["code"]["asahi-guest.py"]["sha256"])
    argv = S["selected_argv"](base, nonce, CAPSULE.argv_digest(base))
    return plan, {"code/" + leaf: body for leaf, body in code.items()} | {"code/plan.json": raw, "guest-init.sh": init}, base, argv


def prior_inputs(ref):
    expected = C.file_pin(9808, "44cf9b1072297aace34b0f959ef46b4c346f7ea1e0d79c824767930eed20558b")
    prior = C.json_body(canonical_file(ref, expected=expected), canonical=True)
    paths = prior["paths"]
    docs = C.json_body(C.read(Path(paths["documents_stopped"]), SOURCE_CAP, CAPSULE.DOCUMENTS_STOPPED)[0], canonical=True)
    need(docs["status"] == "PASS_INDEPENDENT_STOPPED_DOCUMENTS_COMMISSIONING"
         and docs["scope_container_qemu_absent_twice"] is True and docs["restored_packages"] == 629
         and docs["protected_entries"] == 362 and docs["restored_inventory"] == D.L.O.lock_ref("rollback.lock")
         and docs["protected_platform"] == K["PROTECTED"]
         and docs["guest_documents_pin"] == C.pin(C.wire(docs["guest_documents"])),
         "Expected the previously stopped Documents acceptance")
    D.module(PORTAL / "receipt.py").validate(docs["guest_documents"], docs["nonce"])
    guard = {role: dict(path=str(Path(ref["path"]).parents[1] / role), **expected) for role, expected in GUARD_FILES.items()}
    for item in guard.values():
        canonical_file(item)
    successor = S["SUCCESSOR_PINS"]
    need(prior["successor"] == successor and prior["preceding_authority"] == S["PREVIOUS"], "Portal predecessor pins differ")
    for role in ("kernel", "config", "device_help"):
        C.read(Path(paths["successor_" + role]), successor[role]["bytes"], successor[role], collect=False)
    return prior, docs, guard


def transport(ref):
    reviewed = C.json_body(canonical_file(ref), canonical=True)
    need(reviewed["status"] == "PASS_INDEPENDENT_PUBLIC_ONLY_TEST_TRANSPORT_REFRESH" and reviewed["authority"] is None
         and reviewed["verified_archives"] == 374 and reviewed["verified_vendor_signatures"] == 369
         and reviewed["verified_test_signatures"] == 5 and reviewed["verifier_public_only"] is True
         and reviewed["public_verifier_home_retired"] is True and reviewed["trust_allowance_seconds"] == D.L.O.TRUST_ALLOWANCE,
         "Independently reviewed Preview TEST transport required")
    raw = C.read(Path(reviewed["path"]) / "manifest.json", PLAN_CAP, reviewed["manifest"])[0]
    manifest = C.json_body(raw, canonical=True)
    D.L.O.check_manifest(D.T, manifest)
    key = manifest["keys"]["preview-test"]
    need(reviewed["public_certificate"] == manifest["files"][key["file"]]
         and reviewed["test_review"] == manifest["test_review"], "Preview review differs from its signed media roles")
    C.read(Path(reviewed["path"]) / key["file"], 64 << 10, reviewed["public_certificate"], collect=False)
    need((reviewed["fingerprint"], reviewed["valid_from_epoch"], reviewed["certificate_expiry_epoch"],
          reviewed["last_safe_entry_epoch"]) ==
         (key["fingerprint"], key["not_before"], key["not_after"], key["not_after"] - D.L.O.TRUST_ALLOWANCE - 1),
         "Preview TEST certificate or guarded entry limit differs")
    return reviewed, manifest


def prepare(inputs, *, check_current=True):
    need(type(inputs) is dict and inputs.keys() == PROFILE_KEYS and inputs["kind"] == INPUTS
         and type(inputs["history"]) is bool and type(inputs["nonce"]) is str and R["NONCE"].fullmatch(inputs["nonce"]),
         "Exact unissued joined host input selection required")
    staged, sources = commit_sources()
    need(C.json_body(canonical_file(inputs["sources"]), canonical=True) == sources,
         "Joined sources differ from the externally reviewed exact closure")
    prior, docs, guard = prior_inputs(inputs["vendor_preparation"])
    profile = P["checked_profile"](C.json_body(canonical_file(inputs["profile"]), canonical=True))
    r132 = {role: Path(path) for role, path in inputs["r132"].items()}
    originals, handoff, predecessor = M["selected_originals"](
        Path(inputs["handoff"]["path"]), inputs["handoff"]["sha256"], r132, profile=profile)
    need(handoff == pin(inputs["handoff"]) and inputs["nonce"] not in (prior["nonce"], docs["nonce"], predecessor),
         "Joined trial must use a fresh run nonce")
    precursor = Path(prior["paths"]["preceding_authority"])
    legacy, old, old_pin = M["retained_controller"](precursor.parent)
    need(old_pin == prior["preceding_authority"] and old["nonce"] == predecessor
         and old["actor_image"] == CAPSULE.ACTOR
         and pin(originals["r132_kernel"]) == old["references"]["transaction_kernel"]
         and pin(originals["r132_config"]) == old["references"]["transaction_config"],
         "Qt and FUSE predecessor authority or stock R132 pins differ")
    preview, manifest = transport(inputs["preview_review"])
    display = M["display_intake"](ROOT, Path(inputs["weston"]["path"]), inputs["weston"]["sha256"])
    need(pin(display["intake_receipt"]) == pin(inputs["weston"]), "Selected Weston intake pin differs")

    test_dir = Path(inputs["test_dir"])
    review = profile["test_review"]
    media_paths = {leaf: Path(originals[role]["path"]) for leaf, role in M["fixed_media"](profile).items()}
    media_paths |= {leaf: test_dir / leaf for leaf in M["test_media"](profile)}
    _, qt_media = H["reviewed_media"](media_paths, review, profile=profile)
    for name, item in display["media"].items():
        qt_media["qt-replacement/" + name] = pin(item)
        media_paths[name] = Path(item["path"])
    if check_current and not inputs["history"]:
        now = int(time.time())
        legacy["O"].check_current_trust(legacy["T"], manifest, now)
        need(review["not_before"] <= now and now + legacy["O"].TRUST_ALLOWANCE < review["not_after"],
             "Current Qt TEST trust must cover the guarded guest allowance")
        H["verify_qt_test"](test_dir, review, profile=profile)
    init_path = precursor.parent / "output/asahi629/init.readback"
    raw_init = C.read(init_path, H["PID1"]["bytes"], H["PID1"])[0]
    plan, files, base, argv = plan_and_argv(staged, sources, inputs["nonce"], manifest, qt_media, profile, raw_init)
    media = {"inputs/qt-replacement/" + leaf: dict(path=str(path), **qt_media["qt-replacement/" + leaf])
             for leaf, path in media_paths.items()}
    packet = dict(kind=KIND, authority=None, execution="NOT RUN", custody="UNISSUED_SOURCE_ONLY",
                  trust="HISTORICAL_QT_TEST" if inputs["history"] else "CURRENT_QT_TEST_INPUTS_VERIFIED",
                  nonce=plan["nonce"], predecessor_nonce=predecessor, source_root=str(ROOT), source=sources,
                  source_review=pin(inputs["sources"]), basis=C.pin(C.wire(inputs)),
                  staged={name: C.pin(raw) for name, raw in sorted(files.items())}, media=media,
                  preview=dict(path=preview["path"], manifest=preview["manifest"], review=pin(inputs["preview_review"])),
                  originals=originals, retained=dict(authority=old_pin, control=old["control"],
                  control_boot=old["control_boot"], references=old["references"], tools=old["tools"],
                  init=dict(path=str(init_path), **H["PID1"])),
                  paths={key: prior["paths"][key] for key in (
                      "seed", "control", "control_boot", "transaction_kernel", "preceding_authority", "documents_stopped",
                      "successor_kernel", "successor_config", "successor_device_help")},
                  documents_stopped=CAPSULE.DOCUMENTS_STOPPED, successor=prior["successor"],
                  guard=guard, gate_order=["cold-denial", "warm-denial", "quiet-window", "one-use-authority", "live-entry"],
                  boot_argv=dict(stock_sha256=CAPSULE.argv_digest(base), joined_sha256=CAPSULE.argv_digest(argv), joined=argv),
                  witnesses=K["plan_selection"](plan["nonce"], CAPSULE.DOCUMENTS_STOPPED))
    return packet, files


def reopen(output, digest, *, for_admission=False):
    need(output.is_absolute() and output.resolve(strict=True) == output and output.is_dir(),
         "Canonical joined preparation directory required")
    raw, selection = C.external(output / PREPARATION, PLAN_CAP, digest)
    packet = C.json_body(raw, canonical=True)
    basis_raw = canonical_file(dict(path=str(output / "BASIS.json"), **packet["basis"]), PLAN_CAP)
    basis = C.json_body(basis_raw, canonical=True)
    need(not for_admission or basis["history"] is False, "Historical TEST profile is ineligible for admission")
    expected, files = prepare(basis, check_current=for_admission)
    need(packet == expected, "Joined host packet does not reproduce")
    for leaf, body in files.items():
        C.read(output / leaf, len(body), packet["staged"][leaf], collect=False)
    directories = {str(parent) for leaf in files for parent in Path(leaf).parents if parent != Path(".")}
    paths = {str(path.relative_to(output)): path for path in output.rglob("*")}
    need(paths.keys() == files.keys() | directories | {"BASIS.json", PREPARATION}
         and all(paths[leaf].is_dir() and not paths[leaf].is_symlink() for leaf in directories),
         "Joined host output contains an unexpected file or directory")
    return packet, selection, files["code/plan.json"]


def publish(output, inputs):
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and not os.path.lexists(output),
         "Fresh canonical joined output required")
    packet, files = prepare(inputs)
    with H["E"]["output_parent"](output) as parent, TemporaryDirectory(prefix=".qt629-joined.", dir=output.parent) as temp:
        temp = Path(temp)
        root = temp / "packet"
        root.mkdir(mode=0o700)
        for leaf, raw in files.items():
            M["put"](root / leaf, raw)
        M["put"](root / "BASIS.json", C.wire(inputs))
        result = M["put"](root / PREPARATION, C.wire(packet))
        with H["E"]["directory"](temp) as source_parent:
            H["E"]["publish"](parent, "packet", output.name, source_parent=source_parent)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="command", required=True)
    modes.add_parser("sources", help="Print the exact combined source map for review")
    stage = modes.add_parser("prepare")
    stage.add_argument("--inputs", type=Path, required=True)
    stage.add_argument("--inputs-sha256", required=True)
    stage.add_argument("--output", type=Path, required=True)
    verify = modes.add_parser("verify")
    verify.add_argument("--output", type=Path, required=True)
    verify.add_argument("--preparation-sha256", required=True)
    options = parser.parse_args()
    try:
        if options.command == "sources":
            result = commit_sources()[1]
        elif options.command == "prepare":
            raw, _ = C.external(options.inputs, SOURCE_CAP, options.inputs_sha256)
            result = publish(options.output, C.json_body(raw, canonical=True))
        else:
            packet, result, _ = reopen(options.output, options.preparation_sha256)
            result = dict(preparation=result, trust=packet["trust"], authority=None, execution=packet["execution"])
        sys.stdout.buffer.write(C.wire(result))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Joined Qt ScreenCast binding refused: {error}\n")


if __name__ == "__main__":
    main()
