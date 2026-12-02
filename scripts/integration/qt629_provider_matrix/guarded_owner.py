#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Seal and run the joined Qt matrix's guarded cold/warm denials."""

import argparse
import ast
import os
from pathlib import Path
from runpy import run_path
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
B = run_path(str(HERE / "host_binding.py"))
G = run_path(str(HERE / "matrix_guard.py"))
C, H, M, D, S, need = (B[name] for name in ("C", "H", "M", "D", "S", "need"))
ACTOR = Path(G["ACTOR_ENTRY"])
PREP_KIND = "QT629_PROVIDER_MATRIX_ACTOR_PREPARATION_V1"
REPLAY_KIND = "QT629_PROVIDER_MATRIX_REPLAY_BINDING_V1"
SELECTION_KIND = "QT629_PROVIDER_MATRIX_GUARDED_SELECTION_UNISSUED_V1"
SELECTION = "GUARD-SELECTION.UNISSUED.json"
PREPARATION = "actor-preparation.json"
OWNER = "matrix-owner.py"
CAP = 128 << 10
CASES = G["REPLAY_CASES"]


def code_namespace(raw, path):
    result = {"__file__": str(path), "__name__": "qt629_provider_matrix_guard"}
    exec(compile(raw, str(path), "exec"), result)
    return result


def join(stage, digest, *, current):
    raw, pin = C.external(stage / B["PREPARATION"], B["PLAN_CAP"], digest)
    selected = C.json_body(raw, canonical=True)
    need(selected["kind"] == B["KIND"] and selected["authority"] is None
         and selected["trust"] == "CURRENT_QT_TEST_INPUTS_VERIFIED",
         "Expected the current unissued joined Qt selection")
    original = Path(selected["source_root"])
    need(original.is_absolute() and original.resolve(strict=True) == original and original.is_dir(),
         "Canonical reviewed joined source required")
    _, sources = B["commit_sources"]()
    need(selected["source"] == sources, "Guarded checkout differs from the reviewed joined source closure")
    for leaf, expected in sources.items():
        C.read(original / leaf, CAP, expected, collect=False)
    helper = run_path(str(original / HERE.relative_to(ROOT) / "host_binding.py"))
    packet, observed, plan = helper["reopen"](stage, digest, for_admission=current)
    need(packet == selected and observed == pin and C.pin(plan) == packet["staged"]["code/plan.json"],
         "Joined preparation or guest plan changed")
    return packet, pin, plan


def boundary_sources():
    parts = (HERE / "guarded_owner.py", HERE / "matrix_guard.py", ROOT / ACTOR.relative_to("/src"),
             HERE.parent / "qt612_r132_replacement/launch.py", HERE.parent / "qt612_r132_replacement/receipt.py")
    return {path.relative_to(ROOT).as_posix(): C.read(path, CAP, collect=False)[1] for path in parts}


def actor_preparation(packet, joined_pin, sources):
    boot = packet["boot_argv"]
    return {
        "kind": PREP_KIND, "authority": None, "nonce": packet["nonce"], "preview": packet["preview"]["manifest"],
        "preceding_authority": packet["retained"]["authority"], "source": packet["source"],
        "successor": packet["successor"], "plan": packet["staged"]["code/plan.json"],
        "init": packet["staged"]["guest-init.sh"], "base_qemu_sha256": boot["stock_sha256"],
        "qemu_sha256": boot["joined_sha256"], "joined_preparation": joined_pin,
        "actor_source": sources[ACTOR.relative_to("/src").as_posix()],
    }


def validate_read_paths(roles, work, *, unpublished=()):
    for target, (path, writable) in roles.items():
        need(type(target) is str and Path(target).is_absolute() and str(Path(target)) == target
             and ".." not in Path(target).parts and Path(path).is_absolute() and type(writable) is bool
             and writable == (target == "/out"), "Expected finite canonical invocation roles")
        if not writable:
            source = Path(path)
            need(source.resolve(strict=source not in unpublished) == source and not work.is_relative_to(source)
                 and not source.is_relative_to(work), "Actor read-only input overlaps its private output")


def read_roles(packet, stage, output, case, cache):
    paths = packet["paths"]
    roles = {
        "/src": ROOT, "/inputs/preparation.json": output / PREPARATION,
        "/inputs/guest-plan.json": stage / "code/plan.json", "/inputs/joined": stage,
        "/inputs/authority.json": output / f"{case}-binding.UNISSUED.json",
        "/inputs/preceding-authority.json": Path(paths["preceding_authority"]),
        "/inputs/successor/Image": Path(paths["successor_kernel"]),
        "/inputs/successor/config": Path(paths["successor_config"]),
        "/inputs/successor/device-help.log": Path(paths["successor_device_help"]),
        "/inputs/documents-stopped-pass.json": Path(paths["documents_stopped"]),
        "/inputs/staging": Path(packet["preview"]["path"]),
        "/inputs/seed/seed-root.img": Path(paths["seed"]), "/inputs/control-boot": Path(paths["control_boot"]),
        "/inputs/cache-controls.py": cache,
    }
    for leaf in ("verified-candidate", "independent-readback-PASS.json", "assembly-only-receipt.json",
                 "independent-database-paths.txt", "independent-e2fsck.log"):
        roles["/inputs/control/" + leaf] = Path(paths["control"]) / leaf
    for leaf in ("Image", "config"):
        roles["/inputs/transaction-kernel/" + leaf] = Path(paths["transaction_kernel"]) / leaf
    for name, row in packet["media"].items():
        leaf = Path(name)
        need(leaf.parent == Path("inputs/qt-replacement") and str(leaf) == name,
             "Unexpected joined Qt media role")
        roles["/inputs/qt-media/" + leaf.name] = Path(row["path"])
    return {role: [str(path), False] for role, path in roles.items()}


def invocation(packet, prep_pin, binding_pin, stage, output, case, cache):
    need(case in CASES, "Only cold and warm denial may select an unissued preparation")
    work = output / case
    roles = read_roles(packet, stage, output, case, cache)
    roles["/out"] = [str(work / "actor"), True]
    return {
        "case": case, "nonce": packet["nonce"], "roles": roles,
        "actor_args": ["-I", "-B", str(ACTOR), case, binding_pin["sha256"]],
        "expected_qemu": packet["boot_argv"]["joined"], "authority": None, "preparation": prep_pin,
    }


def derive(stage, joined_digest, output, cache, *, current):
    packet, joined_pin, _ = join(stage, joined_digest, current=current)
    sources = boundary_sources()
    _, cache_pin = C.read(cache, CAP, collect=False)
    need(cache_pin["sha256"] == D.CACHE_PIN, "Attempt 08 cache fence pin differs")
    owner = G["render"](B["canonical_file"](packet["guard"]["owner.py"], expected=G["ORIGINAL_PIN"]), ROOT)
    guard = code_namespace(owner, output / OWNER)
    prep_body = C.wire(actor_preparation(packet, joined_pin, sources))
    prep_pin = C.pin(prep_body)
    files = {OWNER: owner, PREPARATION: prep_body}
    cases = {}
    for case in CASES:
        binding = C.wire({"kind": REPLAY_KIND, "authority": None, "case": case, "nonce": packet["nonce"],
                          "preparation": prep_pin})
        binding_pin = C.pin(binding)
        value = invocation(packet, prep_pin, binding_pin, stage, output, case, cache)
        raw = C.wire(value)
        guard["verify_qemu"](value["expected_qemu"], packet["nonce"])
        name, unit = guard["names"](case, packet["nonce"])
        work = output / case
        labels = {"org.cachy-asahi.overlay583.nonce": packet["nonce"], "org.cachy-asahi.qt629.phase": G["LANE"] + "-" + case}
        # Docker's mount order comes from canonical invocation.json at the scoped boundary.
        canonical = C.json_body(raw, canonical=True)
        scoped_roles = {Path(target): (Path(src), writable) for target, (src, writable) in canonical["roles"].items()}
        create = C.wire(guard["L"]["create_args"](name, labels, scoped_roles, value["actor_args"], work / "actor.cid"))
        files[f"{case}-binding.UNISSUED.json"] = binding
        files[f"{case}-invocation.UNISSUED.json"] = raw
        files[f"{case}-actor-create.UNISSUED.json"] = create
        cases[case] = {"binding": binding_pin, "invocation": C.pin(raw), "actor_create": C.pin(create),
                       "container": name, "scope": unit}
    result = {"kind": SELECTION_KIND, "authority": None, "nonce": packet["nonce"], "execution": "NOT RUN",
              "stage": str(stage), "joined_preparation": joined_pin, "actor_preparation": prep_pin,
              "source_root": str(ROOT), "guard_sources": sources, "guard_reference": packet["guard"],
              "cache_controls": {"path": str(cache), **cache_pin}, "cases": cases,
              "files": {name: C.pin(raw) for name, raw in sorted(files.items())},
              "live_status": "HOLD_SEPARATE_LIVE_AUTHORITY_REQUIRED"}
    return result, files


def render(stage, joined_digest, output, cache):
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and not os.path.lexists(output),
         "Expected new canonical guard artifact directory")
    result, files = derive(stage, joined_digest, output, cache, current=True)
    future = {output / PREPARATION, *(output / f"{case}-binding.UNISSUED.json" for case in CASES)}
    for case in CASES:
        value = C.json_body(files[f"{case}-invocation.UNISSUED.json"], canonical=True)
        validate_read_paths(value["roles"], output / case, unpublished=future)
    with H["E"]["output_parent"](output) as parent, TemporaryDirectory(prefix=".qt629-guard.", dir=output.parent) as temp:
        temp = Path(temp)
        root = temp / "sealed"
        root.mkdir(mode=0o700)
        for name, body in files.items():
            M["put"](root / name, body)
        selected = M["put"](root / SELECTION, C.wire(result))
        with H["E"]["directory"](temp) as source_parent:
            H["E"]["publish"](parent, "sealed", output.name, source_parent=source_parent)
    return selected


def reopen(output, digest, *, current):
    need(output.is_absolute() and output.resolve(strict=True) == output and output.is_dir(),
         "Canonical guarded selection directory required")
    body, pin = C.external(output / SELECTION, CAP, digest)
    selected = C.json_body(body, canonical=True)
    need(selected["kind"] == SELECTION_KIND and selected["authority"] is None, "Expected an unissued denial selection")
    expected, files = derive(Path(selected["stage"]), selected["joined_preparation"]["sha256"], output,
                             Path(selected["cache_controls"]["path"]), current=current)
    need(selected == expected, "Guarded source, actor invocation or predecessor selection changed")
    need(all(path.name in files.keys() | {SELECTION}
             or path.name in CASES and path.is_dir() and not path.is_symlink() for path in output.iterdir()),
         "Unexpected guarded artifact role")
    for name, body in files.items():
        C.read(output / name, len(body), selected["files"][name], collect=False)
    for case in CASES:
        value = C.json_body(files[f"{case}-invocation.UNISSUED.json"], canonical=True)
        validate_read_paths(value["roles"], output / case)
    return selected, pin, files


def attempt08_admission(reference):
    """Use only the pinned attempt-08 denial validator, with no historical host entry invoked."""
    tree = ast.parse(B["canonical_file"](reference, expected=B["GUARD_FILES"]["host-dec01.py"]), filename="host-dec01.py")
    selector = [row for row in tree.body if isinstance(row, ast.FunctionDef) and row.name == "replay_admission"]
    phases = [row.value for row in tree.body if isinstance(row, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == "PHASES" for target in row.targets)]
    need(len(selector) == len(phases) == 1, "Attempt 08 replay admission selection differs")
    view = {"A": {"exact": D.exact}, "T": D.T, "need": need, "PHASES": ast.literal_eval(phases[0])}
    exec(compile(ast.Module(body=selector, type_ignores=[]), "host-dec01.py", "exec"), view)
    return view["replay_admission"]


def require_denial(output, case, selected, files, *, terminal_digest=None):
    work = output / case
    value = selected["cases"][case]
    path = work / "owner-terminal.json"
    if terminal_digest is None:
        terminal, terminal_pin = D.exact(path)
    else:
        raw, terminal_pin = C.external(path, CAP, terminal_digest)
        terminal = C.json_body(raw, canonical=True)
    need(terminal["invocation"] == value["invocation"]
         and terminal["container"]["name"] == value["container"] and terminal["systemd"]["unit"] == value["scope"],
         "Replay terminal belongs to a different invocation, container or scope")
    C.read(work / "invocation.json", CAP, value["invocation"], collect=False)
    C.read(work / "actor-create.json", CAP, value["actor_create"], collect=False)
    packet = C.json_body(files[PREPARATION], canonical=True)
    expected = C.json_body(files[f"{case}-invocation.UNISSUED.json"], canonical=True)["expected_qemu"]
    admission = attempt08_admission(selected["guard_reference"]["host-dec01.py"])
    accepted = admission(work, case, packet, selected["actor_preparation"], expected)
    need(accepted["owner"] == terminal_pin, "Replay terminal changed during verification")
    return accepted


def replay(output, digest, case, *, cold_terminal=None):
    need(case in CASES, "Only cold and warm denial are supported by the unissued matrix")
    need((case == "warm") == (cold_terminal is not None), "Warm denial requires a separately selected cold terminal digest")
    selected, _, files = reopen(output, digest, current=True)
    if case == "warm":
        require_denial(output, "cold", selected, files, terminal_digest=cold_terminal)
    value = C.json_body(files[f"{case}-invocation.UNISSUED.json"], canonical=True)
    guard = code_namespace(files[OWNER], output / OWNER)
    roles = {Path(dst): (Path(src), writable) for dst, (src, writable) in value["roles"].items()}
    guard["run"](output / case, case=case, nonce=value["nonce"], roles=roles,
                 actor_args=value["actor_args"], expected_qemu=value["expected_qemu"], preparation_pin=value["preparation"])
    return require_denial(output, case, selected, files)


def refuse_live():
    raise ValueError("Unissued matrix inputs authorize only exact cold/warm denials; live requires a separate issued authority")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    stage = sub.add_parser("render")
    stage.add_argument("--stage", type=Path, required=True)
    stage.add_argument("--preparation-sha256", required=True)
    stage.add_argument("--cache-controls", type=Path, required=True)
    stage.add_argument("--output", type=Path, required=True)
    for name in ("verify", "replay", "issue", "live"):
        command = sub.add_parser(name)
        command.add_argument("--selection", type=Path, required=True)
        command.add_argument("--selection-sha256", required=True)
        if name == "replay":
            command.add_argument("--case", choices=CASES, required=True)
            command.add_argument("--cold-terminal-sha256")
    args = parser.parse_args()
    try:
        if args.command == "render":
            result = render(args.stage, args.preparation_sha256, args.output, args.cache_controls)
        elif args.command == "verify":
            selected, pin, _ = reopen(args.selection, args.selection_sha256, current=False)
            result = {"selection": pin, "cases": selected["cases"], "authority": None, "execution": "NOT RUN"}
        elif args.command == "replay":
            result = replay(args.selection, args.selection_sha256, args.case, cold_terminal=args.cold_terminal_sha256)
        else:
            refuse_live()
        sys.stdout.buffer.write(C.wire(result))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Guarded Qt provider matrix refused: {error}\n")


if __name__ == "__main__":
    main()
