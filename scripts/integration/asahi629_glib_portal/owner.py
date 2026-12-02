# SPDX-License-Identifier: MIT
"""Adapt the reviewed ScreenCast owner around the candidate portal actor."""

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
from runpy import run_path
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
S = SimpleNamespace(**run_path(str(HERE / "selection.py")))
A = SimpleNamespace(**run_path(str(HERE / "actor.py")))
DONOR = "ac1b7f932c8a822352d8b5ab1330f97de1a4398dc4e9a62821590b6101cf9b0f"
ENV = "CACHY_GLIB_PORTAL_SOURCE"
GUARDED_PASS = "PASS_CANDIDATE_GLIB_PORTAL_OWNED_ACTOR"
NO_BOOT_PASS = "PASS_CANDIDATE_GLIB_PORTAL_PREBOOT_NO_GUEST"


def project(donor):
    raw = S.read(donor, 64 << 10)
    S.need(S.pin(raw)["sha256"] == DONOR, "Reviewed host owner donor differs")
    text = raw.decode("ascii")
    once = S.P.once
    first = text.index('SOURCE_NAME = os.environ.get(')
    last = text.index('if SOURCE.resolve(strict=True)')
    text = once(text, text[first:last], f'SOURCE = Path(os.environ[{ENV!r}])\n')
    text = once(text, 'CASES = ("cold", "warm", "live")', 'CASES = ("cold", "live")')
    text = once(text, 'tail = f"qt629-screencast-{case}-{nonce}"', 'tail = f"qt629-candidate-glib-portal-{case}-{nonce}"')
    text = once(text, 'ASAHI_PASS = "PASS_DISPOSABLE_ASAHI_629_THREE_VERSION_REVERSE"', f'ASAHI_PASS = {A.ACTOR_PASS!r}')
    text = once(text, 'HOLD = "HOLD_SCREENCAST_OWNER"', 'HOLD = "HOLD_CANDIDATE_GLIB_PORTAL_OWNER"')
    text = once(text, '    need(roles.get(Path("/src")) == (SOURCE, False),',
                '    need(set(str(path) for path in roles) == {"/src", "/out", "/inputs/stage", "/inputs/preparation.json",\n'
                '         "/inputs/authority.json", "/inputs/documents-stopped-pass.json", "/inputs/candidate.raw", "/inputs/control.raw"},\n'
                '         "Exact candidate portal container mount set required")\n'
                '    need(roles.get(Path("/src")) == (SOURCE, False),')
    text = once(text, 'entry = "/src/scripts/integration/qt629_portal_fuse_probe/screencast_actor.py"',
                f'entry = "/src/{S.P.LANE}actor.py"')
    text = once(text, 'and report["cleanup"]["disposable_media_absent"] is True',
                'and report["cleanup"]["readonly_media_absent"] is True\n'
                '         and report["cleanup"]["scratch_retained_for_independent_stop"] is True')
    text = once(text, '"CACHY_SCREENCAST_SOURCE": SOURCE.name', f'{ENV!r}: str(SOURCE)')
    text = once(text, 'report["status"] = "PASS_SCREENCAST_OWNED_ACTOR"', f'report["status"] = {GUARDED_PASS!r}')
    text = once(text, 'report["status"] = "PASS_SCREENCAST_PREBOOT_NO_GUEST"',
                'actor, actor_pin = selected(work / "actor/qt629/report.json")\n'
                '            need(actor["nonce"] == nonce and actor["status"] == ' + repr(A.PREBOOT) + '\n'
                '                 and actor["qemu_observation"] == "ABSENT" and actor["guest_launches"] == 0\n'
                '                 and actor["cleanup"]["readonly_media_absent"] is True\n'
                '                 and actor["cleanup"]["scratch_retained_for_independent_stop"] is False\n'
                '                 and not any((work / "actor/qt629" / name).exists() for name in ("scratch.raw", "result.raw")),\n'
                '                 "Preboot replay retained media or selected a guest")\n'
                '            report["actor_report"] = actor_pin\n'
                f'            report["status"] = {NO_BOOT_PASS!r}')
    compile(text, "guarded-owner.py", "exec", dont_inherit=True)
    return text.encode("ascii")


@contextmanager
def import_guard(path):
    previous = os.environ.get(ENV)
    os.environ[ENV] = str(S.REPO)
    try:
        yield run_path(str(path))
    finally:
        if previous is None:
            os.environ.pop(ENV, None)
        else:
            os.environ[ENV] = previous


def stage_owner(staged, donor, digest):
    prep, pin, _ = A.selection(staged / "preparation.json", staged / "stage", prepared_pin=digest)
    guarded = project(donor)
    S.write(staged / "guarded-owner.py", guarded)
    unissued = {"kind": A.UNISSUED, "phase": "cold", "nonce": prep["nonce"],
                "preparation": pin, "qemu_sha256": prep["qemu_sha256"]}
    S.write(staged / "cold-binding.UNISSUED.json", S.wire(unissued))
    return {"status": "STAGED_NO_ACTOR_AND_NO_GRANT", "nonce": prep["nonce"],
            "guarded_owner": S.pin(guarded), "cold_binding": S.pin(S.wire(unissued)), "preparation": pin}


def operands(staged, preparation_sha, donor, mode, binding, binding_sha):
    prep_path = staged / "preparation.json"
    tree = staged / "stage"
    prep, prepared, _ = A.selection(prep_path, tree, prepared_pin=preparation_sha)
    authority = A.admitted(binding, binding_sha, mode, prep, prepared)
    guard = staged / "guarded-owner.py"
    S.need(S.read(guard, 64 << 10) == project(donor), "Private guarded owner differs from reviewed source projection")
    candidate, control = (Path(prep[role]["path"]) for role in ("root", "control"))
    S.same_candidate(candidate, prep["root"]["seal"])
    S.need(control.resolve(strict=True) == control and control.is_file() and control.stat().st_size == S.CONTROL["bytes"],
           "Selected control root geometry differs")
    paths = {"/src": S.REPO, "/inputs/preparation.json": prep_path, "/inputs/stage": tree,
             "/inputs/candidate.raw": candidate, "/inputs/control.raw": control,
             "/inputs/documents-stopped-pass.json": tree / "documents-stopped-pass.json", "/inputs/authority.json": binding}
    actor_args = ["-I", "-B", "/src/" + S.P.LANE + "actor.py", mode, authority["sha256"]]
    roles = {Path(target): (source, False) for target, source in paths.items()}
    return guard, prep, prepared, authority, actor_args, roles


def run(staged, output, preparation, donor, mode, binding, binding_sha):
    guard, prep, prepared, authority, args, roles = operands(staged, preparation, donor, mode, binding, binding_sha)
    with import_guard(guard) as api:
        api["verify_qemu"](prep["expected_qemu"], prep["nonce"])
        return api["run"](output, case=mode, nonce=prep["nonce"], roles=roles, actor_args=args,
                          expected_qemu=prep["expected_qemu"], authority_pin=authority if mode == "live" else None,
                          preparation_pin=prepared)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("stage-owner", "check-cold", "cold", "live"))
    parser.add_argument("--staged", type=Path, required=True)
    parser.add_argument("--donor", type=Path, required=True)
    parser.add_argument("--preparation-sha256", required=True)
    parser.add_argument("--binding", type=Path)
    parser.add_argument("--binding-sha256")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.operation == "stage-owner":
        receipt = stage_owner(args.staged, args.donor, args.preparation_sha256)
    elif args.operation == "check-cold":
        path = args.staged / "cold-binding.UNISSUED.json"
        guard, prep, prepared, _, argv, roles = operands(args.staged, args.preparation_sha256, args.donor, "cold", path,
                                                          S.pin(S.read(path, 2048))["sha256"])
        control = A.disk_pin(roles[Path("/inputs/control.raw")][0], S.CONTROL)
        with import_guard(guard) as api:
            api["verify_qemu"](prep["expected_qemu"], prep["nonce"])
            with tempfile.TemporaryDirectory(prefix="portal-owner-check-", dir=args.staged.parent) as temp:
                root = Path(temp)
                (root / "actor").mkdir()
                bind_paths = {str(target): [str(source), rw] for target, (source, rw) in roles.items()}
                bind_paths["/out"] = [str(root / "actor"), True]
                api["args_and_roles"]({"case": "cold", "nonce": prep["nonce"], "roles": bind_paths,
                                      "actor_args": argv, "expected_qemu": prep["expected_qemu"],
                                      "authority": None, "preparation": prepared}, root)
        receipt = {"status": "PASS_PASSIVE_OWNER_BINDING_ONLY", "nonce": prep["nonce"], "preparation": prepared,
                   "actor_roles": sorted(str(role) for role in roles), "control_root": control, "guest_launches": 0}
    else:
        if not args.binding or not args.binding_sha256 or not args.output:
            parser.error("Running the owner requires its exact binding, digest and fresh output")
        receipt = run(args.staged, args.output, args.preparation_sha256, args.donor, args.operation,
                      args.binding, args.binding_sha256)
    print(S.wire(receipt).decode("ascii"), end="")
    return int(receipt["status"].startswith("HOLD"))


if __name__ == "__main__":
    raise SystemExit(main())
