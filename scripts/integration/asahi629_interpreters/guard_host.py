# SPDX-License-Identifier: MIT
"""Prepare or execute one separately scheduled guarded interpreter phase."""

import argparse
import os
from pathlib import Path
import re
from runpy import run_path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "guard_common.py")))
T, L, S = A.T, A.L, A.S
DONOR = {"bytes": 26801, "sha256": "ac1b7f932c8a822352d8b5ab1330f97de1a4398dc4e9a62821590b6101cf9b0f"}
DONOR_ROLES = "f381dba8b5b5df11567a37c1acda3db687900c30182fb746694528e50416e309"
LANE = "asahi629-interpreters"
PREPARATION = "PREPARATION.UNISSUED.json"
PREP_FILE = "actor-preparation.json"
RUNNER = "guarded-owner.py"
READINESS = "LIVE-READINESS.UNISSUED.json"
CAP = 128 << 10
INPUT_ROLES = {
    "/inputs/staging", "/inputs/seed/seed-root.img", "/inputs/control-boot",
    "/inputs/control/verified-candidate", "/inputs/control/independent-readback-PASS.json",
    "/inputs/control/assembly-only-receipt.json", "/inputs/control/independent-database-paths.txt",
    "/inputs/control/independent-e2fsck.log", "/inputs/transaction-kernel/Image", "/inputs/transaction-kernel/config",
}
DONOR_SELECTOR = rb'''SOURCE_NAME = os.environ.get("CACHY_SCREENCAST_SOURCE", "source")
if re.fullmatch(r"source(?:-[0-9]{2})?", SOURCE_NAME) is None:
    raise ValueError("Expected an exact private ScreenCast source selection")
SOURCE = HERE / SOURCE_NAME
if SOURCE.resolve(strict=True) != SOURCE or not SOURCE.is_dir():
    raise ValueError("ScreenCast source must be a canonical private sibling directory")
'''


def only(raw, old, new):
    T.need(raw.count(old) == 1, "Expected one reviewed guard source seam")
    return raw.replace(old, new, 1)


def render_guard(raw):
    T.need(T.pin(raw) == DONOR, "Reviewed attempt-08 owner pin differs")
    verifier = rf'''def verify_qemu(expected, nonce):
    need(type(expected) is list and len(expected) == 48 and all(type(arg) is str and arg for arg in expected),
         "Expected frozen interpreter QEMU argv")
    plan = re.search(r"\bcachy_overlay583_plan=([0-9a-f]{{64}})\b", expected[25])
    worker = re.search(r"\bcachy_overlay583_worker=([0-9a-f]{{64}})\b", expected[25])
    need(plan is not None and worker is not None, "Expected plan and worker pins in QEMU arguments")
    INTERPRETERS["verify_argv"](expected, nonce, {{"sha256": plan[1]}}, {{"sha256": worker[1]}})


'''.encode()
    raw = only(raw, DONOR_SELECTOR, f"SOURCE = Path({str(A.ROOT)!r})\n".encode())
    cap = b'CAPSULE = run_path(str(SOURCE / "scripts/integration/qt629_portal_fuse_probe/screencast_capsule.py"))'
    raw = only(raw, cap, (f'INTERPRETERS = run_path(str(SOURCE / "{HERE.relative_to(A.ROOT)}/guard_common.py"))\n'
                          'CAPSULE = {"argv_digest": INTERPRETERS["argv_digest"]}').encode())
    start = raw.index(b"def verify_qemu(expected, nonce):")
    finish = raw.index(b"def args_and_roles(value, work):", start)
    raw = raw[:start] + verifier + raw[finish:]
    old = b'''    paths = [Path("/inputs") / leaf for leaf in ("preparation.json", "authority.json", "documents-stopped-pass.json")]
    need(all(path in roles for path in paths), "Expected exact preparation, invocation binding and stopped Documents")
    preparation, binding, documents = (roles[path][0] for path in paths)
    preparation_pin = C.read(preparation, CAP, collect=False)[1]
    binding_pin = C.read(binding, CAP, collect=False)[1]
    documents_pin = C.read(documents, CAP, collect=False)[1]
    need(preparation_pin == value["preparation"] and binding_pin["sha256"] == args[4]
         and (case != "live" or binding_pin == value["authority"])
         and documents_pin == CAPSULE["DOCUMENTS_STOPPED"], "Selected ScreenCast preparation or read-only binding changed")
'''
    replacement = b'''    paths = tuple(Path("/inputs") / leaf for leaf in ("preparation.json", "authority.json", "base-binding.json"))
    need(all(path in roles for path in paths), "Expected pinned interpreter preparation, binding and base authority")
    prep, prep_pin = selected(roles[paths[0]][0])
    binding, binding_pin = selected(roles[paths[1]][0])
    need(prep_pin == value["preparation"] and binding_pin["sha256"] == args[4]
         and prep["nonce"] == nonce and binding["case"] == case and prep["expected_qemu"] == expected
         and (binding_pin == value["authority"] if case == "live" else binding["authority"] is None),
         "Selected interpreter preparation or binding changed")
    INTERPRETERS["verify_argv"](expected, nonce, prep["plan"], prep["worker"])
'''
    raw = only(raw, old, replacement)
    # Sample the current charge before the high-water mark. Sampling peak
    # first can pair a newly charged current value with an older peak.
    raw = only(raw, b'"memory.peak", "memory.current")}', b'"memory.current", "memory.peak")}')
    for previous, new in (
        (b'HOLD = "HOLD_SCREENCAST_OWNER"', b'HOLD = "HOLD_ASAHI629_INTERPRETERS_OWNER"'),
        (b'tail = f"qt629-screencast-{case}-{nonce}"', f'tail = f"{LANE}-{{case}}-{{nonce}}"'.encode()),
        (b'entry = "/src/scripts/integration/qt629_portal_fuse_probe/screencast_actor.py"',
         f"entry = {A.ACTOR_ENTRY!r}".encode()),
        (b'"org.cachy-asahi.qt629.phase": "screencast-" + case', f'"org.cachy-asahi.qt629.phase": "{LANE}-" + case'.encode()),
        (b'env=os.environ | {"CACHY_SCREENCAST_SOURCE": SOURCE.name}', b'env=os.environ'),
        (b'("caa-qt", "caa-asahi629", "caa-glib")', b'("caa-qt", "caa-asahi629", "caa-glib", "asahi629-glib-")'),
        (b'actor = work / "actor/qt629"', b'actor = work / "actor/asahi629"'),
        (b'work / "actor/qt629/qemu.json"', b'work / "actor/asahi629/qemu.json"'),
        (b'report["serial"] == pins["uart"], "Actor report or raw stopped evidence differs")',
         b'report["serial"] == pins["uart"] and report["interpreter_checkpoint"]["status"] == "PASS_ASAHI629_INTERPRETERS"\n'
         b'         and report["cleanup"]["independent_readback_root_retained"] == "stopped-root.raw"\n'
         b'         and report["stopped_root"]["bytes"] == 16 * GIB and (actor / "stopped-root.raw").stat().st_size == 16 * GIB,\n'
         b'         "Interpreter actor report or raw stopped evidence differs")\n'
         b'    pins["stopped_root"] = report["stopped_root"]'),
    ):
        raw = only(raw, previous, new)
    compile(raw, RUNNER, "exec")
    return raw


def namespace(raw, path):
    scope = {"__file__": str(path), "__name__": "guarded_interpreter_owner"}
    exec(compile(raw, str(path), "exec"), scope)
    return scope


def saved_pin(path, cap=CAP):
    return T.read(path, cap=cap, collect=False)


def sources():
    roots = ("guard_common.py", "guard_actor.py", "guard_host.py")
    files = [HERE / file for file in roots] + [
        A.ROOT / "scripts/integration/qt612_r132_replacement/launch.py",
        A.ROOT / "scripts/integration/qt612_r132_replacement/receipt.py",
        A.ROOT / "scripts/integration/arm16k_perl5423_vm/runtime.py",
    ]
    return {str(path.relative_to(A.ROOT)): saved_pin(path) for path in files}


def static_inputs(stage_root, roles_file):
    stage_root = T.ordinary(stage_root)
    stage = stage_root / "stage"
    pin = saved_pin(stage / S.STAGE)
    record, plan = S.checked_stage(L, stage, pin)
    base_path = stage_root / "base-binding.CANDIDATE.UNISSUED.json"
    base, base_pin = A.selected(base_path)
    T.need(base["issuer"] is None and base["kind"] == L.KIND and base["actor_image"] == L.C.ACTOR_IMAGE
           and base["nonce"] == plan["nonce"] and base["plan"] == record["base_plan"]
           and base["media"] == plan["manifest"] and base["source"] == L.source_pins(), "Exact original unissued base required")
    previous, prior_pin = A.selected(T.ordinary(roles_file))
    T.need(prior_pin["sha256"] == DONOR_ROLES and INPUT_ROLES <= previous["roles"].keys(),
           "Reviewed cold control/seed role paths differ")
    roles = {path: previous["roles"][path] for path in sorted(INPUT_ROLES)}
    for path, (source, writable) in roles.items():
        T.need(writable is False and not any(ch in source for ch in ",\n\r") and T.ordinary(Path(source)).exists(),
               "Selected exact read-only dependency is missing: " + path)
    for path, key in (("/inputs/seed/seed-root.img", "seed"), ("/inputs/transaction-kernel/Image", "transaction_kernel"),
                      ("/inputs/transaction-kernel/config", "transaction_config")):
        body = Path(roles[path][0])
        T.need(body.stat().st_size == base["references"][key]["bytes"], "Retained dependency size changed")
    manifest_path = Path(roles["/inputs/staging"][0]) / "manifest.json"
    T.read(manifest_path, plan["manifest"], cap=S.CAP, collect=False)
    cache = Path(previous["roles"]["/inputs/cache-controls.py"][0])
    T.need(saved_pin(cache)["sha256"] == A.CACHE_PIN, "Reviewed cache control file changed")
    prep = dict(kind=A.PREP_KIND, authority=None, execution="NOT RUN", nonce=plan["nonce"],
                stage=pin, plan=record["plan"], worker=plan["code"]["asahi-guest.py"], export_plan=record["export_plan"],
                base=base_pin, actor_paths=base["paths"], expected_qemu=A.derive_argv(plan, record["plan"]), sources=sources())
    roles.update({"/src": [str(A.ROOT), False], str(A.STAGE): [str(stage), False]})
    return prep, roles, base_path, cache, plan


def make_invocation(artifact, prep, prep_pin, base_roles, base, cache, case, binding):
    roles = dict(base_roles)
    roles.update({str(A.PREPARATION): [str(artifact / PREP_FILE), False],
                  str(A.AUTHORITY): [str(artifact / (f"{case}-binding.UNISSUED.json" if case != "live" else "live-grant.ROOT.json")), False],
                  str(A.BASE): [str(base if case != "live" else artifact / "base.ROOT.json"), False],
                  "/out": [str(artifact / case / "actor"), True]})
    if case == "live":
        roles.update({str(A.SCOPE): [str(artifact / "scope.ROOT.json"), False],
                      str(A.QUIET): [str(artifact / "quiet-observation.json"), False],
                      str(A.READY): [str(artifact / READINESS), False]})
    else:
        roles[str(A.CACHE)] = [str(cache), False]
    return dict(case=case, nonce=prep["nonce"], roles=roles,
                actor_args=["-I", "-B", A.ACTOR_ENTRY, case, binding["sha256"]],
                expected_qemu=prep["expected_qemu"], authority=binding if case == "live" else None, preparation=prep_pin)


def create_vector(owner, artifact, invocation):
    name, unit = owner["names"](invocation["case"], invocation["nonce"])
    roles = {Path(dst): (Path(src), rw) for dst, (src, rw) in sorted(invocation["roles"].items())}
    labels = {"org.cachy-asahi.overlay583.nonce": invocation["nonce"], "org.cachy-asahi.qt629.phase": LANE + "-" + invocation["case"]}
    vector = owner["L"]["create_args"](name, labels, roles, invocation["actor_args"], artifact / invocation["case"] / "actor.cid")
    return vector, name, unit


def derive(stage_root, donor, roles_file, artifact):
    prep, roles, base, cache, plan = static_inputs(stage_root, roles_file)
    shell = render_guard(T.read(donor, DONOR, cap=CAP))
    owner = namespace(shell, artifact / RUNNER)
    prep_body = T.encoded(prep)
    prep_pin = T.pin(prep_body)
    files = {RUNNER: shell, PREP_FILE: prep_body}
    cases = {}
    for case in ("cold", "warm"):
        binding = dict(kind=A.DENIAL_KIND, authority=None, case=case, nonce=prep["nonce"], preparation=prep_pin)
        binding_body = T.encoded(binding)
        invocation = make_invocation(artifact, prep, prep_pin, roles, base, cache, case, T.pin(binding_body))
        A.verify_argv(invocation["expected_qemu"], prep["nonce"], prep["plan"], prep["worker"])
        vector, name, unit = create_vector(owner, artifact, invocation)
        files |= {f"{case}-binding.UNISSUED.json": binding_body, f"{case}-invocation.UNISSUED.json": T.encoded(invocation),
                  f"{case}-create.UNISSUED.json": T.encoded(vector)}
        cases[case] = dict(container=name, scope=unit, binding=T.pin(binding_body), invocation=T.pin(T.encoded(invocation)),
                           create=T.pin(T.encoded(vector)))
    absent = {"bytes": None, "sha256": "<live-grant-sha256>"}
    live = make_invocation(artifact, prep, prep_pin, roles, base, cache, "live", absent)
    vector, name, unit = create_vector(owner, artifact, live)
    files["live-invocation.TEMPLATE.json"] = T.encoded(live)
    files["live-create.TEMPLATE.json"] = T.encoded(vector)
    cases["live"] = dict(container=name, scope=unit, template=T.pin(T.encoded(live)), create_template=T.pin(T.encoded(vector)))
    result = dict(kind="ASAHI629_INTERPRETERS_HOST_VECTORS_UNISSUED_V1", authority=None, execution="NOT RUN",
                  stage_root=str(stage_root), donor=str(donor), roles_file=str(roles_file), preparation=prep_pin,
                  nonce=prep["nonce"], argv_sha256=A.argv_digest(prep["expected_qemu"]), cases=cases,
                  files={name: T.pin(raw) for name, raw in files.items()})
    return result, files, prep, plan, roles, base, cache, owner


def publish(stage, donor, roles_file, output):
    T.need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and not os.path.lexists(output),
           "Expected new private host preparation directory")
    result, files, *_ = derive(stage, donor, roles_file, output)
    with TemporaryDirectory(prefix=".interpreters-host-", dir=output.parent) as scratch:
        tmp = Path(scratch) / "sealed"
        tmp.mkdir(mode=0o700)
        for name, body in files.items():
            S.S.put(tmp / name, body)
        S.S.put(tmp / PREPARATION, T.encoded(result))
        os.rename(tmp, output)
    return result


def reopen(bundle, digest):
    T.ordinary(bundle)
    record, seen = A.selected(bundle / PREPARATION)
    T.need(seen["sha256"] == digest and record["authority"] is None, "Selected host preparation pin differs")
    material = derive(*(Path(record[k]) for k in ("stage_root", "donor", "roles_file")), bundle)
    T.need(material[0] == record, "Re-derived host preparation differs")
    for leaf, raw in material[1].items():
        T.read(bundle / leaf, T.pin(raw), cap=len(raw), collect=False)
    return material


def guarded_invoke(owner, bundle, value):
    case = value["case"]
    roles = {Path(dst): (Path(src), rw) for dst, (src, rw) in sorted(value["roles"].items())}
    return owner["run"](bundle / case, case=case, nonce=value["nonce"], roles=roles, actor_args=value["actor_args"],
                        expected_qemu=value["expected_qemu"], authority_pin=value["authority"],
                        preparation_pin=value["preparation"])


def pressure(work, case, peak):
    raw = T.read(work / "pressure.jsonl", cap=4 << 20)
    rows = [T.decode(line) for line in raw.splitlines()]
    T.need(rows and all(left["at_ns"] < right["at_ns"] for left, right in zip(rows, rows[1:])),
           "Actor pressure rows are missing or out of order")
    controls = [row["actor"] for row in rows if "actor" in row]
    T.need(controls and max(row["memory.peak"] for row in controls) == peak,
           "Actor peak differs from the observed samples")
    for row in controls:
        T.need(row["memory.max"] == 6 << 30 and row["memory.swap.max"] == row["memory.swap.current"] == 0
               and row["memory.current"] <= row["memory.peak"]
               and (case == "live" or row["memory.peak"] <= 5 << 30)
               and not any(row["events"].get(key, 0) for key in ("max", "oom", "oom_kill", "oom_group_kill")),
               "Actor memory, swap or critical event evidence differs")
    return T.pin(raw)


def owner_terminal(bundle, case, digest, material, *, value=None):
    record, files, prep, _plan, _roles, _base, _cache, owner = material
    work = bundle / case
    final, pin = A.selected(work / "owner-terminal.json")
    if digest is not None:
        T.need(pin["sha256"] == digest, "Exact selected owner terminal digest required")
    value = T.decode(files[f"{case}-invocation.UNISSUED.json"]) if value is None else value
    vector, container, unit = create_vector(owner, bundle, value)
    invocation = T.pin(T.encoded(value))
    T.read(work / "invocation.json", invocation, cap=CAP, collect=False)
    T.read(work / "actor-create.json", T.pin(T.encoded(vector)), cap=CAP, collect=False)
    scoped, _ = A.selected(work / "scoped.json", final["scoped"])
    T.need(final["case"] == case and final["status"] == ("PASS_SCREENCAST_OWNED_ACTOR" if case == "live"
                                                        else "PASS_SCREENCAST_PREBOOT_NO_GUEST")
           and final["nonce"] == prep["nonce"] and final["preparation"] == record["preparation"]
           and final["invocation"] == invocation and final["authority"] == value["authority"]
           and final["expected_argv_sha256"] == record["argv_sha256"]
           and final["systemd"]["unit"] == unit and final["container"]["name"] == container
           and final["scope_exit"] == final["attach_exit"] == final["container"]["exit"] == 0
           and final["container"]["oom_killed"] is False and len(final["absence"]) == 2
           and all(row["scope"] is False and row["container"] is False and row["qemu"] == [] for row in final["absence"])
           and len(scoped["container_absence_at_ns"]) == 2 and scoped["status"] == "ACTOR_STOPPED"
           and scoped["systemd"] == final["systemd"] and scoped["container"] == final["container"]
           and not set(final) & {"failure", "cleanup_failure", "signals"},
           "Reviewed guarded scope, process, or retirement evidence held")
    pressure(work, case, final["peak"])
    return final, pin, scoped, value


def denial(bundle, case, digest, material):
    term, pin, _, value = owner_terminal(bundle, case, digest, material)
    record, _, prep, _, _, _, _, _ = material
    work = bundle / case
    admission, _ = A.selected(bundle / f"{case}-slot-used.json")
    T.need(admission["case"] == case and admission["nonce"] == prep["nonce"]
           and admission["preparation"] == record["preparation"]
           and admission["invocation"] == term["invocation"], "Scheduled denial did not bind the exact invocation")
    actor, _ = A.selected(work / "actor.stdout")
    T.need(actor["status"] == A.PASS_DENY and actor["kind"] == A.DENIAL_KIND and actor["case"] == case
           and actor["nonce"] == value["nonce"] and actor["preparation"] == term["preparation"]
           and actor["plan"] == prep["plan"] and actor["argv"] == value["expected_qemu"] and actor["authority"] is None
           and actor["qemu_started"] is False and 0 < term["peak"] <= 5 << 30
           and all(not os.path.lexists(work / path) for path in (
               "LIVE-QEMU-ARGV.json", "actor/asahi629/qemu.json", "actor/asahi629/qemu.stdout",
               "actor/asahi629/result.raw", "actor/asahi629/stopped-root.raw")),
           "Denial reached guest code or did not reach the exact reviewed QEMU barrier")
    raw = T.read(work / "actor/replay-phases.jsonl", actor["phases"], cap=1 << 20)
    phases = [T.decode(line) for line in raw.splitlines()]
    names = [row["phase"] for row in phases]
    expected = ["begin", "source-cache-observed", "binding-complete", "preboot-complete-qemu-denied",
                "post-qemu-rehash-replay-complete", "retired", A.PASS_DENY]
    T.need(names == (expected if case == "cold" else expected[:1] + [
        "warm-up-begin", "warm-input-pins-verified", "warm-initial-observed", "warm-interleaved-first-pass",
        "warm-up-complete"] + expected[1:]) and all(row["case"] == case for row in phases)
        and all(left["at_ns"] < right["at_ns"] for left, right in zip(phases, phases[1:])),
        "Missing case-specific cache, denial, and retirement chronology")
    barrier = next(row for row in phases if row["phase"] == "preboot-complete-qemu-denied")
    T.need(barrier["argv"] == value["expected_qemu"] and set(barrier["before"]) == A.IMAGE_NAMES
           and all(row["memory"]["memory.max"] == 6 << 30
                   and row["memory"]["memory.swap.max"] == row["memory"]["memory.swap.current"] == 0
                   and 0 <= row["memory"]["memory.current"] <= row["memory"]["memory.peak"] <= 5 << 30
                   and not any(row["memory"]["memory.events"].get(key, 0) for key in
                               ("max", "oom", "oom_kill", "oom_group_kill")) for row in phases),
           "Denial QEMU vector, memory or swap proof differs")
    return pin


def both(bundle, args, material):
    cold = denial(bundle, "cold", args.cold_terminal_sha256, material)
    warm = denial(bundle, "warm", args.warm_terminal_sha256, material)
    T.need(cold != warm, "Separate accepted cold and warm terminal evidence required")
    return dict(cold=cold, warm=warm)


def plan_ready(bundle, args, material, *, now=None):
    record, _files, prep, plan, _roles, base_path, _cache, owner = material
    cuts = both(bundle, args, material)
    quiet = owner["verify_quiet"](bundle / "quiet-observation.json", args.quiet_sha256)
    quiet_pin = saved_pin(bundle / "quiet-observation.json")
    base, _ = A.selected(base_path, prep["base"])
    reviewed_base = base | {"issuer": "Root"}
    scope = dict(kind=A.O.KIND, issuer="Root", approval_status="UNAPPROVED", nonce=prep["nonce"],
                 authority=T.pin(T.encoded(reviewed_base)), stage=prep["stage"])
    A.window(plan, int(time.time()) if now is None else now, L.O.TRUST_ALLOWANCE)
    return dict(kind=A.READY_KIND, authority=None, nonce=prep["nonce"], preparation=record["preparation"],
                execution="NOT RUN", prior_denials=cuts, quiet=quiet_pin, quiet_end_ns=quiet["samples"][-1]["at_ns"],
                base=T.pin(T.encoded(reviewed_base)), scope=T.pin(T.encoded(scope)))


def verify_trust(material, now=None):
    _record, _files, prep, plan, roles, _base, _cache, _owner = material
    now = int(time.time()) if now is None else now
    A.window(plan, now, L.O.TRUST_ALLOWANCE)
    stage = Path(roles[str(A.STAGE)][0])
    preview_path = Path(roles["/inputs/staging"][0])
    verifies = S.verify(L, preview_path, plan["media"], stage / "inputs" / S.I.SCOPE,
                       plan["interpreter_review"], now=now)
    limits = {name: dict(not_after=cert["not_after"],
                         last_admission_epoch=cert["not_after"] - L.O.TRUST_ALLOWANCE - 1,
                         last_pre_qemu_epoch=cert["not_after"] - L.G.TIMEOUT - 1)
              for name, cert in (("preview", plan["media"]["keys"]["preview-test"]),
                                 ("interpreters", plan["interpreter_review"]))}
    return dict(authority=None, execution="NOT RUN", nonce=prep["nonce"], observed_at=now,
                admission_allowance=L.O.TRUST_ALLOWANCE, launch_allowance=L.G.TIMEOUT,
                limits=limits, signatures=verifies)


def run_case(bundle, case, args, material):
    record, files, prep, plan, roles, base, cache, owner = material
    grant_path = bundle / f"{case}-grant.ROOT.json"
    grant, pin = A.selected(grant_path)
    T.need(pin["sha256"] == args.grant_sha256, "Explicit coordinator slot grant digest required")
    A.grant(grant, prep, record["preparation"], case, int(time.time()))
    A.window(plan, int(time.time()), L.O.TRUST_ALLOWANCE)
    if case != "live":
        if case == "warm":
            T.need(grant["prior_denials"]["cold"] == denial(bundle, "cold", args.cold_terminal_sha256, material),
                   "Warm grant and selected cold terminal differ")
        value = T.decode(files[f"{case}-invocation.UNISSUED.json"])
    else:
        ready, _ = A.selected(bundle / READINESS, grant["readiness"])
        T.need(ready == plan_ready(bundle, args, material)
               and grant["prior_denials"] == ready["prior_denials"] and grant["quiet"] == ready["quiet"],
               "Live grant must bind current quiet, both accepted denials and exact readiness")
        T.read(bundle / "base.ROOT.json", ready["base"], cap=CAP, collect=False)
        T.read(bundle / "scope.ROOT.json", ready["scope"], cap=CAP, collect=False)
        value = make_invocation(bundle, prep, record["preparation"], roles, base, cache, case, pin)
    # The immutable one-use claim precedes the outer scope and cannot be overwritten.
    S.S.put(bundle / f"{case}-slot-used.json", T.encoded(dict(
        case=case, nonce=prep["nonce"], grant=pin, preparation=record["preparation"], invocation=T.pin(T.encoded(value)))))
    result = guarded_invoke(owner, bundle, value)
    if case != "live":
        denial(bundle, case, None, material)
    return result


def stopped_bind(bundle, args, material):
    record, _files, prep, _plan, roles, base, cache, owner = material
    _, grant_pin = A.selected(bundle / "live-grant.ROOT.json")
    T.need(grant_pin["sha256"] == args.grant_sha256, "Expected the same selected live grant")
    value = make_invocation(bundle, prep, record["preparation"], roles, base, cache, "live", grant_pin)
    terminal, terminal_pin, scoped, _ = owner_terminal(bundle, "live", args.live_terminal_sha256, material, value=value)
    work = bundle / "live"
    used, used_pin = A.selected(bundle / "live-slot-used.json")
    T.need(used == dict(case="live", nonce=prep["nonce"], grant=grant_pin, preparation=record["preparation"],
                        invocation=terminal["invocation"]), "Stopped trial was not the scheduled exact live invocation")
    raw, report_pin, raw_qemu = owner["raw_live"](work, value["expected_qemu"], prep["nonce"], terminal, scoped)
    T.need(raw == terminal["raw"] and report_pin == terminal["actor_report"] and raw_qemu == terminal["qemu"],
           "Raw stopped state or joined QEMU evidence differs")
    live, live_pin = A.selected(work / "LIVE-QEMU-ARGV.json", terminal["live_argv"])
    group = scoped["actor_cgroup"]
    absent = owner["absence_samples"](terminal["systemd"]["unit"], terminal["systemd"]["group"], group,
                                     terminal["container"]["name"], terminal["container"]["id"])
    T.need(terminal["absence"][-1]["time_ns"] < absent[0]["time_ns"] < absent[1]["time_ns"],
           "Two independently fresh absence checks are required")
    observation = dict(kind="ASAHI629_INTERPRETERS_STOPPED_V1", nonce=prep["nonce"], plan=prep["export_plan"],
        result_disk=raw["result"], stopped_root=raw["stopped_root"],
        qemu={key: raw_qemu[key] for key in ("exit", "reaped", "output_complete", "timeout", "signals")} |
             {key: live[key] for key in ("pid", "start_ticks")},
        container=dict(id=terminal["container"]["id"], exit=terminal["container"]["exit"], removed=True),
        absence=[dict(qemu=[], containers=[])] * 2)
    S.S.put(bundle / "STOPPED-OBSERVATION.json", T.encoded(observation))
    evidence = dict(terminal=terminal_pin, invocation=terminal["invocation"], live_qemu=live_pin, scope=scoped["systemd"],
                    pressure=pressure(work, "live", terminal["peak"]), grant=grant_pin, slot=used_pin, raw=raw, actor_report=report_pin, independent_absence=absent,
                    observation=T.pin(T.encoded(observation)))
    S.S.put(bundle / "STOPPED-OWNER-JOIN.json", T.encoded(evidence))
    return evidence


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=("render", "verify", "trust", "cold", "warm", "quiet", "ready", "live", "stopped-bind"))
    for name in ("bundle", "stage", "donor", "roles-file"):
        cli.add_argument("--" + name, type=Path)
    for name in ("bundle-sha256", "grant-sha256", "cold-terminal-sha256", "warm-terminal-sha256", "quiet-sha256",
                 "live-terminal-sha256"):
        cli.add_argument("--" + name)
    args = cli.parse_args()
    try:
        if args.mode == "render":
            result = publish(args.stage, args.donor, args.roles_file, args.bundle)
        else:
            material = reopen(args.bundle, args.bundle_sha256)
            if args.mode == "verify":
                result = material[0]
            elif args.mode == "trust":
                result = verify_trust(material)
            elif args.mode in A.CASES:
                result = run_case(args.bundle, args.mode, args, material)
            elif args.mode == "quiet":
                both(args.bundle, args, material)
                A.window(material[3], int(time.time()), L.O.TRUST_ALLOWANCE)
                result = material[7]["quiet"](args.bundle / "quiet-observation.json")
            elif args.mode == "ready":
                result = plan_ready(args.bundle, args, material)
                S.S.put(args.bundle / READINESS, T.encoded(result))
            else:
                result = stopped_bind(args.bundle, args, material)
    except (OSError, ValueError, KeyError, TypeError) as error:
        cli.exit(1, f"Interpreter guarded owner refused: {error}\n")
    print(T.encoded(result).decode("ascii"), end="", flush=True)
    return int(args.mode in A.CASES and not result["status"].startswith("PASS"))


if __name__ == "__main__":
    raise SystemExit(main())
