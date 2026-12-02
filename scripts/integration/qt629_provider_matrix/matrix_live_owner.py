#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare and consume the separately granted live Qt provider matrix slot."""

import argparse
import os
from pathlib import Path
from runpy import run_path
import sys
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
B = run_path(str(HERE / "host_binding.py"))
G = run_path(str(HERE / "matrix_live_guard.py"))
C, M, H, need = (B[name] for name in ("C", "M", "H", "need"))
SEL = "GUARD-SELECTION.UNISSUED.json"
READY = "READINESS.UNISSUED.json"
OWNER = "matrix-live-owner.py"
QUIET = "quiet-observation.json"
AUTHORITY = "authority.ROOT.json"
CAP = 128 << 10
KIND = "QT629_PROVIDER_MATRIX_LIVE_READINESS_UNISSUED_V1"
AUTH_KIND = "QT629_PROVIDER_MATRIX_LIVE_ROOT_AUTHORITY_V1"
ACTOR = G["ACTOR_ENTRY"]
ACCEPTED = {"cold", "warm"}


def digest(path, sha):
    raw, pin = C.external(path, CAP, sha)
    return C.json_body(raw, canonical=True), pin


def namespace(raw, path):
    env = {"__file__": str(path), "__name__": "qt629_provider_matrix_live"}
    exec(compile(raw, str(path), "exec"), env)
    return env


def old_owner(guarded, sha, *, current):
    seal, seal_pin = digest(guarded / SEL, sha)
    source = Path(seal["source_root"])
    need(source.is_absolute() and source.resolve(strict=True) == source and source.is_dir(),
         "Canonical accepted denial source required")
    for role, pin in seal["guard_sources"].items():
        path = Path(role)
        need(path.parts[:1] == ("scripts",) and ".." not in path.parts and path.as_posix() == role,
             "Unexpected accepted guard source role")
        for root in (source, ROOT):
            C.read(root / path, CAP, pin, collect=False)
    entry = HERE.relative_to(ROOT) / "guarded_owner.py"
    raw = C.read(source / entry, CAP, seal["guard_sources"][entry.as_posix()])[0]
    old = namespace(raw, source / entry)
    reopened, old_pin, files = old["reopen"](guarded, sha, current=current)
    need(reopened == seal and old_pin == seal_pin, "Accepted guarded selection did not reproduce")
    return old, seal, seal_pin, files


def accepted_denials(old, guarded, seal, files, external, sha):
    report, pin = digest(external, sha)
    actor = C.json_body(files[old["PREPARATION"]], canonical=True)
    need(report["status"] == "PASS_QT629_EXACT_COLD_AND_WARM_DENIALS"
         and report["selection_sha256"] == C.pin(C.wire(seal))["sha256"]
         and report["selected_qemu_argv_sha256"] == actor["qemu_sha256"]
         and report["guest"] == "NOT RUN" and report["live_authority"] is None
         and report["actor_swap_bytes"] == report["oom_events"] == 0
         and report["independent_absence_count_per_case"] == 2 and report["case_results"].keys() == ACCEPTED,
         "Exact independently accepted cold and warm denials required")
    replays, retired_at = {}, 0
    for case in sorted(ACCEPTED):
        record = report["case_results"][case]
        ref = record["independent"]
        path = guarded.parent / f"{case.upper()}-INDEPENDENT.json"
        need(Path(ref["path"]) == path, "Unexpected independent denial evidence path")
        independent, found = digest(path, ref["sha256"])
        need(B["pin"](ref) == found and independent["status"] == "PASS_EXACT_DENIAL_AND_INDEPENDENT_RETIREMENT"
             and independent["case"] == case and independent["selection"] == C.pin(C.wire(seal))
             and independent["selected_qemu_argv_sha256"] == actor["qemu_sha256"]
             and independent["owner_terminal"] == record["owner_terminal"]
             and independent["authority"] is None and independent["guest"] == "NOT RUN"
             and independent["actor_swap_current_max_bytes"] == 0 and independent["container_oom_killed"] is False
             and all(value == 0 for value in independent["recorded_memory_events"].values()),
             "Independent denial evidence differs from the selected cold/warm record")
        states = independent["independent_retirement"]
        need(len(states) == 2 and all(row == {
            "at_ns": row["at_ns"], "scope": "absent", "container": "absent", "qemu": [],
        } for row in states) and type(states[0]["at_ns"]) is type(states[1]["at_ns"]) is int
             and 0 < states[0]["at_ns"] < states[1]["at_ns"], "Two independently observed absences are required")
        accepted = old["require_denial"](guarded, case, seal, files, terminal_digest=record["owner_terminal"]["sha256"])
        need(accepted == independent["admitted_denial"], "Denial admission does not match independent readback")
        replays[case] = accepted
        retired_at = max(retired_at, states[-1]["at_ns"])
    return actor, replays, {"path": str(external), **pin}, retired_at


def live_source():
    files = ("matrix_live_owner.py", "matrix_live_guard.py", "matrix_live_actor.py", "matrix_live_readback.py")
    return {(HERE / file).relative_to(ROOT).as_posix(): C.read(HERE / file, CAP, collect=False)[1] for file in files}


def projection(output, guarded, sha, independent, independent_sha, *, current):
    old, seal, seal_pin, files = old_owner(guarded, sha, current=current)
    actor, replays, report, retired_at = accepted_denials(old, guarded, seal, files, independent, independent_sha)
    sources = live_source()
    raw = G["render"](B["canonical_file"](seal["guard_reference"]["owner.py"], expected=B["GUARD_FILES"]["owner.py"]), ROOT)
    guard = namespace(raw, output / OWNER)
    argv = C.json_body(files["cold-invocation.UNISSUED.json"], canonical=True)["expected_qemu"]
    need(argv == C.json_body(files["warm-invocation.UNISSUED.json"], canonical=True)["expected_qemu"],
         "Cold and warm invocation arguments differ")
    guard["verify_qemu"](argv, seal["nonce"])
    name, unit = guard["names"]("live", seal["nonce"])
    cold = C.json_body(files["cold-invocation.UNISSUED.json"], canonical=True)["roles"]
    roles = {target: pair for target, pair in cold.items() if target != "/inputs/cache-controls.py"}
    roles |= {"/src": [str(ROOT), False], "/out": [str(output / "live/actor"), True],
              "/inputs/authority.json": [str(output / AUTHORITY), False],
              "/inputs/live-readiness.json": [str(output / READY), False],
              "/inputs/quiet-observation.json": [str(output / QUIET), False]}
    old["validate_read_paths"](roles, output / "live", unpublished={output / leaf for leaf in (AUTHORITY, READY, QUIET)})
    return dict(kind=KIND, authority=None, execution="NOT RUN", nonce=seal["nonce"],
                guarded_selection_path=str(guarded), guarded_selection=seal_pin, joined_stage=seal["stage"],
                joined_preparation=seal["joined_preparation"], actor_preparation=seal["actor_preparation"],
                argv_sha256=actor["qemu_sha256"], replays=replays, independent_denials=report,
                replay_retired_at_ns=retired_at, source_root=str(ROOT), source=sources,
                live={"actor_source": sources[Path(ACTOR).relative_to("/src").as_posix()],
                      "owner_source": C.pin(raw), "expected_qemu": argv, "actor_argv_prefix": ["-I", "-B", ACTOR, "live"],
                      "roles": roles, "container": name, "scope": unit}), raw, guard


def prepare(guarded, sha, independent, independent_sha, output):
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and not os.path.lexists(output),
         "Fresh canonical live readiness output required")
    readiness, raw, guard = projection(output, guarded, sha, independent, independent_sha, current=True)
    with H["E"]["output_parent"](output) as parent, TemporaryDirectory(prefix=".qt629-live-ready.", dir=output.parent) as temp:
        temp = Path(temp)
        root = temp / "readiness"
        root.mkdir(mode=0o700)
        M["put"](root / OWNER, raw)
        observation = root / QUIET
        guard["quiet"](observation)
        body, quiet = C.read(observation, CAP)
        need(C.json_body(body, canonical=True)["samples"][0]["at_ns"] > readiness["replay_retired_at_ns"],
             "Quiet window must follow the independent replay retirements")
        guard["verify_quiet"](observation, quiet["sha256"])
        readiness["quiet"] = quiet
        pin = M["put"](root / READY, C.wire(readiness))
        with H["E"]["directory"](temp) as source:
            H["E"]["publish"](parent, "readiness", output.name, source_parent=source)
    return {"readiness": pin, "path": str(output / READY), "quiet": quiet, "quiet_path": str(output / QUIET),
            "nonce": readiness["nonce"], "authority": None, "execution": "NOT RUN"}


def reopen(output, readiness_digest, *, current=False):
    need(output.is_absolute() and output.resolve(strict=True) == output and output.is_dir(),
         "Canonical live readiness directory required")
    selected, pin = digest(output / READY, readiness_digest)
    need(selected["kind"] == KIND and selected["authority"] is None and selected["execution"] == "NOT RUN",
         "Expected exact unissued Qt matrix readiness")
    independent = selected["independent_denials"]
    seen, raw, guard = projection(output, Path(selected["guarded_selection_path"]), selected["guarded_selection"]["sha256"],
                                  Path(independent["path"]), independent["sha256"], current=current)
    quiet_raw, quiet = C.read(output / QUIET, CAP, selected["quiet"])
    seen["quiet"] = quiet
    need(seen == selected, "Live readiness, actor inputs or denial evidence changed")
    C.read(output / OWNER, CAP, selected["live"]["owner_source"], collect=False)
    if current:
        guard["verify_quiet"](output / QUIET, quiet["sha256"])
    return selected, pin, {OWNER: raw, QUIET: quiet_raw}


def grant_fields(readiness, pin):
    return {"kind": AUTH_KIND, "issuer": "Root", "nonce": readiness["nonce"],
            "preparation": readiness["actor_preparation"], "replays": readiness["replays"], "quiet": readiness["quiet"],
            "readiness": pin, "actor_source": readiness["live"]["actor_source"], "argv_sha256": readiness["argv_sha256"]}


def live(output, readiness_sha, authority_sha):
    readiness, pin, files = reopen(output, readiness_sha, current=True)
    authority, authority_pin = digest(output / AUTHORITY, authority_sha)
    need(authority == grant_fields(readiness, pin), "Expected the separately issued one-use Qt matrix authority")
    spec = readiness["live"]
    work = output / "live"
    need(not os.path.lexists(work), "Live output already selected")
    guard = namespace(files[OWNER], output / OWNER)
    guard["verify_quiet"](output / QUIET, readiness["quiet"]["sha256"])
    for target, (src, rw) in spec["roles"].items():
        if not rw:
            path = Path(src)
            need(path.resolve(strict=True) == path, "Live read-only mount has drifted: " + target)
    claim = Path(readiness["guarded_selection_path"]).parent / f".qt629-provider-matrix-live-{readiness['nonce']}.claim.json"
    M["put"](claim, C.wire({"authority": authority_pin, "readiness": pin, "nonce": readiness["nonce"], "output": str(work)}))
    return guard["run"](work, case="live", nonce=readiness["nonce"],
                        roles={Path(dst): (Path(src), rw) for dst, (src, rw) in spec["roles"].items()},
                        actor_args=[*spec["actor_argv_prefix"], authority_sha], expected_qemu=spec["expected_qemu"],
                        preparation_pin=readiness["actor_preparation"], authority_pin=authority_pin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    prep = modes.add_parser("prepare")
    for field in ("guarded-selection", "independent-denials", "output"):
        prep.add_argument("--" + field, type=Path, required=True)
    for field in ("selection-sha256", "independent-sha256"):
        prep.add_argument("--" + field, required=True)
    for mode in ("verify", "live"):
        action = modes.add_parser(mode)
        action.add_argument("--output", type=Path, required=True)
        action.add_argument("--readiness-sha256", required=True)
        if mode == "live":
            action.add_argument("--authority-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.mode == "prepare":
            report = prepare(args.guarded_selection, args.selection_sha256, args.independent_denials,
                             args.independent_sha256, args.output)
        elif args.mode == "verify":
            selected, pin, _ = reopen(args.output, args.readiness_sha256, current=True)
            report = {"readiness": pin, "quiet": selected["quiet"], "authority": None, "execution": "NOT RUN"}
        else:
            report = live(args.output, args.readiness_sha256, args.authority_sha256)
        sys.stdout.buffer.write(C.wire(report))
        if args.mode == "live" and report["status"] != "PASS_SCREENCAST_OWNED_ACTOR":
            raise SystemExit(1)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, "Qt matrix live owner refused: " + str(error) + "\n")


if __name__ == "__main__":
    main()
