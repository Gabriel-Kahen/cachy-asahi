#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare and run the exact, separately granted Asahi629 add-on host owner."""

import argparse
import ast
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from runpy import run_path
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
S = run_path(str(HERE / "signed.py"))
G = run_path(str(HERE / "owner_guard.py"))
T = S["T"]
LANE = "scripts/install/asahi629_addon/"
RUNTIME = S["VM"] + "runtime.py"
ORIGIN = S["VM"] + "helper-origin.json"
LAUNCH = "scripts/integration/qt612_r132_replacement/launch.py"
LAUNCH_PIN = S["S"]["pin"](39880, "9601a7bafe32eb0858e14e3c9519df71374910b766e05f771556b76a40cd29fb")
DEBUGFS = S["S"]["pin"](218712, "41d0fc883db19d89f65503ce3cd1c016bd7a33ad750f28a349c050742de0e9b1")
ORIGIN_PIN = S["S"]["pin"](1830, "75c8fe2567e7fdc613137ecd93c61dda694e4af250b73862b438cf8b5fab237f")
ENTRY = "/src/" + LANE + "host_actor.py"
CAP = 128 << 10
PLAN = "owner-plan.UNISSUED.json"
TEMPLATE = "guard-template.py.data"
RENDERED = "guarded-owner.py"
QUIET = "quiet.json"
GRANT = "authority.ROOT.json"
ACTOR_AUTHORITY = "actor-authority.json"
WORK = "run"
TERMINAL = "owner-terminal.json"
RETIREMENT = "retirement.json"
PASS = "PASS_ASAHI629_ADDON_OWNED_ACTOR"
KIND = "ASAHI629_ADDON_OWNER_PLAN_UNISSUED_V1"
AUTH_KIND = "ASAHI629_ADDON_HOST_ROOT_AUTHORITY_V1"
SCOPE = "exclusive-asahi629-addons-offline"
SOURCE_PATHS = {LANE + name for name in ("host_owner.py", "owner_guard.py", "host_actor.py")} | {LAUNCH, ORIGIN}
LAUNCH_HELPERS = {"create_args", "owned_container", "DockerCommandError", "Docker", "listed", "saved_cid",
                  "retire", "cancellation", "error_record"}
LAUNCH_CONSTANTS = {"DOCKER_SHA", "GIB", "CID", "ACTOR_IMAGE", "RETIRE_TIMEOUT", "ATTACH_TIMEOUT"}


def json_body(raw, *, canonical=True):
    row = T.decode(raw)
    T.need(not canonical or T.encoded(row) == raw, "Canonical JSON bytes required")
    return row


def read(path, maximum=CAP, pin=None, *, collect=True):
    received = T.read(Path(path), pin, cap=maximum, collect=collect)
    return (received, T.pin(received)) if collect else (None, received)


def external(path, maximum, digest):
    raw, pin = read(path, maximum)
    T.need(pin["sha256"] == digest, "Selection digest differs: " + Path(path).name)
    return raw, pin


def document(path, digest=None):
    raw, pin = read(path)
    T.need(digest is None or pin["sha256"] == digest, "Selected document digest differs: " + path.name)
    return json_body(raw), pin


def put(path, body):
    path = T.ordinary(Path(path))
    pin = S["write"](path, body)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin


def seal(path, value):
    return put(path, T.encoded(value))


def launch_helpers():
    """Use only the pinned tested Docker/retirement functions and constants."""
    path = ROOT / LAUNCH
    raw, _ = read(path, CAP, LAUNCH_PIN)
    tree = ast.parse(raw, filename=str(path))
    keep, names = [], set()
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in LAUNCH_HELPERS:
            keep.append(node)
            names.add(node.name)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in LAUNCH_CONSTANTS:
                keep.append(node)
                names.add(name)
    T.need(names == LAUNCH_HELPERS | LAUNCH_CONSTANTS, "Retained guarded launch source closure differs")
    api = SimpleNamespace(external=external, read=read, wire=T.encoded, json_body=json_body)
    context = dict(__name__="asahi629_addon_guarded_launch", C=api, M={"put": put}, need=T.need,
                   os=os, stat=stat, re=re, json=json, signal=signal, subprocess=subprocess, time=time,
                   contextmanager=contextmanager, Path=Path)
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(path), "exec"), context)
    T.need(context["ACTOR_IMAGE"] == S["ACTOR_IMAGE"], "Guarded launcher selected another actor image")
    return context


def guard_namespace(raw, path):
    context = {"__file__": str(path), "__name__": "asahi629_addon_guarded_owner"}
    exec(compile(raw, str(path), "exec"), context)
    return context


def argv_digest(argv):
    return sha256(json.dumps(argv, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def guard_qemu(expected, nonce):
    T.need(type(expected) is list and expected.count("-append") == 1 and type(nonce) is str
           and re.fullmatch("[a-f0-9]{32}", nonce), "Expected an exact add-on QEMU vector")
    command = expected[expected.index("-append") + 1]
    parts = command.split()
    pins = {}
    checks = {"nonce": "[a-f0-9]{32}", "plan": "[a-f0-9]{64}", "guest": "[a-f0-9]{64}",
              "input": "[a-f0-9-]{36}", "result": "[a-f0-9-]{36}"}
    for role, pattern in checks.items():
        marker = "asahi_addon_" + role + "="
        rows = [row.removeprefix(marker) for row in parts if row.startswith(marker)]
        T.need(len(rows) == 1 and re.fullmatch(pattern, rows[0]), "Unexpected QEMU boot pin")
        pins[role] = rows[0]
    plan = dict(nonce=nonce, guest={"sha256": pins["guest"]}, input_uuid=pins["input"], result_uuid=pins["result"])
    T.need(pins["nonce"] == nonce and expected == S["qemu_argv"](Path("/packet"), Path("/out"),
                                                                plan, {"sha256": pins["plan"]}),
           "The full owner QEMU vector differs from the sealed add-on profile")


def bounds(packet, room):
    path = T.ordinary(Path(packet["root"]["host_path"]))
    info = S["root_identity"](path, packet["root"], host=True)
    T.need(room.stat().st_dev == info.st_dev, "The planned output must share the retained source's reflink filesystem")
    return path


def derive(bundle, digest, room, guard_template, *, current):
    bundle = T.ordinary(bundle)
    packet, pin, guest = S["check"](bundle, digest)
    root = bounds(packet, room.parent)
    if current:
        S["reviewed_signing"](T.read(bundle / "signing.json", S["SIGNING"], cap=CAP))
    raw = G["render"](guard_template, ROOT)
    actor_auth = T.encoded(S["actor_template"](packet, pin) | {"issuer": "Root"})
    argv = S["qemu_argv"](Path("/packet"), Path("/out"), guest, packet["plan"])
    guard_qemu(argv, packet["nonce"])
    sources = {name: read(ROOT / name, CAP, collect=False)[1] for name in sorted(SOURCE_PATHS)}
    T.need(sources[ORIGIN] == ORIGIN_PIN and sources[LAUNCH] == LAUNCH_PIN,
           "Pinned guarded-launch or frozen helper source differs")
    read(Path("/usr/bin/debugfs"), 1 << 20, DEBUGFS, collect=False)
    selected = dict(kind=KIND, issuer=None, execution="NOT RUN", nonce=packet["nonce"],
                    plan_directory=str(room), packet={"path": str(bundle), **pin},
                    root=str(root), source_root=str(ROOT), sources=sources, debugfs=DEBUGFS,
                    guard={"template": T.pin(guard_template), "rendered": T.pin(raw)},
                    actor_authority=T.pin(actor_auth), qemu_argv=argv, argv_sha256=argv_digest(argv),
                    claim=str(bundle.parent / f".asahi629-addons-live-{packet['nonce']}.claim.json"),
                    scope_exit_budget=G["OWNER_SECONDS"])
    tail = "asahi629-addons-live-" + packet["nonce"]
    selected["invocation"] = dict(container="caa-" + tail, scope="cachy-" + tail + ".scope",
                                  image=S["ACTOR_IMAGE"], docker=str(Path.home() / "bin/docker"),
                                  endpoint=f"unix:///run/user/{os.getuid()}/docker.sock",
                                  prefix=actor_prefix(selected),
                                  roles={str(dst): [str(src), rw] for dst, (src, rw) in roles(selected).items()})
    return selected, raw, actor_auth


def authority_fields(plan, pin, quiet=None, slot=None):
    return dict(kind=AUTH_KIND, issuer=None if slot is None else "Root", scope=SCOPE, nonce=plan["nonce"],
                owner_plan=pin, packet={key: plan["packet"][key] for key in ("bytes", "sha256")},
                quiet=quiet, actor_source=plan["sources"][LANE + "host_actor.py"],
                argv_sha256=plan["argv_sha256"], slot=slot)


def prepare(bundle, packet_sha, template, output):
    output = T.ordinary(output)
    T.need(not os.path.lexists(output), "Expected a fresh owner plan directory")
    T.need(all(not (output.is_relative_to(item) or item.is_relative_to(output)) for item in (ROOT, bundle)),
           "Owner output overlaps selected source or packet")
    template_raw, _ = read(template, G["TEMPLATE_BYTES"],
                           S["S"]["pin"](G["TEMPLATE_BYTES"], G["TEMPLATE_SHA256"]))
    value, raw, _actor_auth = derive(bundle, packet_sha, output, template_raw, current=True)
    plan_body = T.encoded(value)
    plan_pin = T.pin(plan_body)
    # Publish only after all bytes are written. No host/actor grant is created.
    with TemporaryDirectory(prefix=".asahi629-addons-owner-", dir=output.parent) as temporary:
        pending = Path(temporary) / "plan"
        pending.mkdir(mode=0o700)
        put(pending / TEMPLATE, template_raw)
        put(pending / RENDERED, raw)
        put(pending / PLAN, plan_body)
        seal(pending / "authority-fields.UNISSUED.json", authority_fields(value, plan_pin))
        output.mkdir(mode=0o700)
        for leaf in (TEMPLATE, RENDERED, "authority-fields.UNISSUED.json", PLAN):
            os.link(pending / leaf, output / leaf, follow_symlinks=False)
            (pending / leaf).unlink()
    return dict(status="OWNER_PLAN_UNISSUED", authority=None, owner_plan=plan_pin, path=str(output / PLAN),
                nonce=value["nonce"], packet=value["packet"])


def reopen(plan_file, digest, *, current=False):
    plan_file = T.ordinary(plan_file)
    value, pin = document(plan_file, digest)
    room = plan_file.parent
    T.need(plan_file.name == PLAN and value["kind"] == KIND and value["issuer"] is None
           and value["execution"] == "NOT RUN" and value["plan_directory"] == str(room),
           "Expected the exact unissued owner plan")
    reference = value["packet"]
    template, _ = read(room / TEMPLATE, CAP, value["guard"]["template"])
    derived, raw, actor_auth = derive(Path(reference["path"]), reference["sha256"], room, template, current=current)
    T.need(derived == value, "Owner plan sources, packet, root, or argv changed")
    read(room / RENDERED, CAP, value["guard"]["rendered"], collect=False)
    return value, pin, raw, actor_auth


def verify_grant(plan, pin, authority, authority_sha, *, current):
    room = Path(plan["plan_directory"])
    authority = T.ordinary(authority)
    T.need(authority == room / GRANT, "Expected the separate coordinator grant beside the plan")
    row, grant_pin = document(authority, authority_sha)
    quiet = read(room / QUIET, CAP, collect=False)[1]
    slot = row.get("slot")
    T.need(type(slot) is dict and slot.keys() == {"lease_id", "not_before_unix", "not_after_unix"}
           and type(slot["lease_id"]) is str and re.fullmatch("[A-Za-z0-9._-]{1,96}", slot["lease_id"])
           and type(slot["not_before_unix"]) is type(slot["not_after_unix"]) is int
           and 0 < slot["not_before_unix"] < slot["not_after_unix"]
           and row == authority_fields(plan, pin, quiet, slot), "Exact separately granted exclusive host slot required")
    if current:
        T.need(slot["not_before_unix"] <= time.time() < slot["not_after_unix"],
               "The exclusive add-on slot has not opened or has expired")
    return row, grant_pin


def actor_prefix(plan):
    return ["-I", "-B", ENTRY, "--packet-sha256", plan["packet"]["sha256"],
            "--authority-sha256", plan["actor_authority"]["sha256"],
            "--source-sha256", plan["sources"][LANE + "host_actor.py"]["sha256"],
            "--helper-origin-sha256", plan["sources"][ORIGIN]["sha256"]]


def roles(plan):
    room = Path(plan["plan_directory"])
    return {Path(dst): (Path(src), dest_writable) for dst, src, dest_writable in (
        ("/src", plan["source_root"], False), ("/packet", plan["packet"]["path"], False),
        ("/origin/root.raw", plan["root"], False), ("/authority/issued.json", room / ACTOR_AUTHORITY, False),
        ("/out", room / WORK / "actor", True),
    )}


def invocation(plan, pin, grant, grant_pin):
    slot = grant["slot"]
    return dict(case="live", nonce=plan["nonce"], roles=plan["invocation"]["roles"],
                actor_args=[*plan["invocation"]["prefix"], "--slot-start-unix", str(slot["not_before_unix"]),
                            "--slot-end-unix", str(slot["not_after_unix"])],
                expected_qemu=plan["qemu_argv"], authority=grant_pin, preparation=pin)


def claim_fields(plan, pin, grant_pin):
    return dict(nonce=plan["nonce"], plan=pin, grant=grant_pin, output=str(Path(plan["plan_directory"]) / WORK),
                actor=plan["actor_authority"], argv_sha256=plan["argv_sha256"])


def guard_invocation(value, work):
    room = work.parent
    plan, pin, raw, _actor_auth = reopen(room / PLAN, value["preparation"]["sha256"], current=True)
    grant, grant_pin = verify_grant(plan, pin, room / GRANT, value["authority"]["sha256"], current=True)
    guard_namespace(raw, room / RENDERED)["verify_quiet"](room / QUIET, grant["quiet"]["sha256"])
    expected = invocation(plan, pin, grant, grant_pin)
    T.need(value == expected and work == room / WORK
           and document(Path(plan["claim"]))[0] == claim_fields(plan, pin, grant_pin), "Invocation or persistent claim differs")
    read(room / ACTOR_AUTHORITY, CAP, plan["actor_authority"], collect=False)
    for dst, (src, writable) in roles(plan).items():
        T.need(T.ordinary(src).exists() and (dst == Path("/out")) == writable
               and (writable or not src.is_relative_to(work) and not work.is_relative_to(src)),
               "Add-on actor bind overlaps, escaped or drifted")
    return expected["actor_args"], roles(plan)


def slot_remaining(work):
    grant, pin = document(work.parent / GRANT)
    left = grant["slot"]["not_after_unix"] - time.time()
    lane, _ = document(work / "invocation.json")
    T.need(left > 0 and lane["authority"] == pin, "Exclusive slot expired or its authority changed")
    return left


def guard_raw_live(work, expected, nonce, terminal, scoped):
    out = work / "actor"
    live, live_pin = document(work / "LIVE-QEMU-ARGV.json")
    first, last = terminal["absence"]
    container = terminal["container"]
    inner_first, inner_last = scoped["container_absence_at_ns"]
    T.need(live_pin == terminal["live_argv"] and live["nonce"] == nonce and live["argv"] == expected
           and live["argv_sha256"] == terminal["expected_argv_sha256"] == argv_digest(expected)
           and live["systemd_invocation"] == terminal["systemd"]["invocation"]
           and live["container_id"] == container["id"] and live["actor_cgroup"] == scoped["actor_cgroup"]
           and type(live["pid"]) is type(live["start_ticks"]) is int and min(live["pid"], live["start_ticks"]) > 0
           and live["observed_at_ns"] < inner_first < inner_last < first["time_ns"] < last["time_ns"]
           and all(row == {"time_ns": row["time_ns"], "scope": False, "container": False, "qemu": []}
                   for row in (first, last)), "Raw actor evidence does not join double retirement of the live PID")
    qemu, qemu_pin = document(out / "qemu.json")
    T.need(qemu["argv"] == expected and run_path(str(ROOT / RUNTIME))["natural"](qemu), "Expected exact natural QEMU exit")
    actor, actor_pin = document(out / "actor-stopped.json")
    serial, serial_pin = read(out / "qemu.stdout", 1 << 20)
    result_pin = read(out / "result.raw", S["RESULT_SIZE"], collect=False)[1]
    stdout = read(work / "actor.stdout", CAP)[0]
    resources = actor["resource"]
    critical = ("max", "oom", "oom_kill", "oom_group_kill")
    T.need(resources.keys() == {"before", "after"}
           and all(row["swap"] == 0 and 0 < row["peak"] <= 6 << 30
                   and all(row["events"].get(key, 0) == 0 for key in critical) for row in resources.values()),
           "Actor recorded swap, limit pressure, or OOM")
    T.need(stdout == T.encoded(actor_pin) and actor["kind"] == "ASAHI629_ADDON_ACTOR_STOPPED_V1"
           and actor["nonce"] == nonce and actor["qemu"] == qemu_pin
           and actor["serial"] == serial_pin and actor["result"] == result_pin
           and serial.replace(b"\r", b"").splitlines().count(f"ASAHI629-ADDON {nonce} PASS".encode()) == 1,
           "Actor summary, raw output or guest success marker differs")
    return dict(qemu=qemu_pin, uart=serial_pin, result=result_pin), actor_pin, {
        key: qemu[key] for key in ("exit", "reaped", "ownership", "group_census", "signals", "timeout", "output_complete")}


def readback(plan_file, digest, authority, authority_sha):
    plan, pin, _raw, _auth = reopen(plan_file, digest)
    room = Path(plan["plan_directory"])
    grant, grant_pin = verify_grant(plan, pin, authority, authority_sha, current=False)
    work = room / WORK
    terminal, terminal_pin = document(work / TERMINAL)
    scoped, scoped_pin = document(work / "scoped.json")
    observed, observed_pin = document(work / "invocation.json")
    T.need(observed == invocation(plan, pin, grant, grant_pin) and terminal["invocation"] == observed_pin
           and document(Path(plan["claim"]))[0] == claim_fields(plan, pin, grant_pin)
           and terminal["container"]["name"] == plan["invocation"]["container"]
           and terminal["systemd"]["unit"] == plan["invocation"]["scope"]
           and terminal["preparation"] == pin and terminal["authority"] == grant_pin
           and terminal["nonce"] == plan["nonce"] and terminal["case"] == "live"
           and terminal["scoped"] == scoped_pin and terminal["status"] == PASS
           and terminal["attach_exit"] == terminal["scope_exit"] == terminal["container"]["exit"] == 0
           and terminal["container"]["oom_killed"] is False and scoped["status"] == "ACTOR_STOPPED"
           and terminal["container"] == scoped["container"] and terminal["systemd"] == scoped["systemd"],
           "Exact naturally retired guarded owner proof needed")
    raw_pins, actor_pin, qemu = guard_raw_live(work, plan["qemu_argv"], plan["nonce"], terminal, scoped)
    T.need((raw_pins, actor_pin, qemu) == (terminal["raw"], terminal["actor_report"], terminal["qemu"]),
           "Owner terminal summary changed")
    out = work / "actor"
    retirement = dict(kind="ASAHI629_ADDON_HOST_RETIREMENT_V1", nonce=plan["nonce"],
                      authority_sha256=plan["actor_authority"]["sha256"], actor=actor_pin, container_exit=0,
                      absence=[{"containers": [], "qemu": []} for _ in terminal["absence"]])
    transfer = room / RETIREMENT
    if transfer.exists():
        T.need(document(transfer)[0] == retirement, "Retirement reader binding already differs")
    else:
        seal(transfer, retirement)
    retirement_pin = T.pin(T.encoded(retirement))
    scratch = out / "scratch.raw"
    before = T.identity(scratch.lstat())
    result = S["readback"](SimpleNamespace(bundle=Path(plan["packet"]["path"]), packet_sha256=plan["packet"]["sha256"],
                                          output=out, authority=room / ACTOR_AUTHORITY,
                                          authority_sha256=plan["actor_authority"]["sha256"],
                                          retirement=transfer, debugfs_sha256=plan["debugfs"]["sha256"]))
    T.need(list(before) == result["final"]["scratch"]["identity"] == list(T.identity(scratch.lstat())),
           "Stopped source identity changed across the joined reader")
    read(transfer, CAP, retirement_pin, collect=False)
    read(work / TERMINAL, CAP, terminal_pin, collect=False)
    return dict(status=result["status"], owner_terminal=terminal_pin, retirement=retirement_pin, result=result)


def start(plan_file, digest, authority, authority_sha):
    plan, pin, raw, actor_auth = reopen(plan_file, digest, current=True)
    room = Path(plan["plan_directory"])
    grant, grant_pin = verify_grant(plan, pin, authority, authority_sha, current=True)
    guard = guard_namespace(raw, room / RENDERED)
    guard["verify_quiet"](room / QUIET, grant["quiet"]["sha256"])
    work = room / WORK
    T.need(not os.path.lexists(work) and not os.path.lexists(room / ACTOR_AUTHORITY), "This owner output has already been used")
    seal(Path(plan["claim"]), claim_fields(plan, pin, grant_pin))
    put(room / ACTOR_AUTHORITY, actor_auth)
    invoke = invocation(plan, pin, grant, grant_pin)
    terminal = guard["run"](work, case="live", nonce=plan["nonce"], roles=roles(plan), actor_args=invoke["actor_args"],
                            expected_qemu=plan["qemu_argv"], authority_pin=grant_pin, preparation_pin=pin)
    if terminal["status"] != PASS:
        return terminal
    result = readback(plan_file, digest, authority, authority_sha)
    seal(room / "independent-stopped.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="mode", required=True)
    prep = actions.add_parser("prepare")
    for role in ("bundle", "guard-template", "output"):
        prep.add_argument("--" + role, type=Path, required=True)
    prep.add_argument("--packet-sha256", required=True)
    for mode in ("verify", "observe", "run", "readback"):
        item = actions.add_parser(mode)
        item.add_argument("--plan", type=Path, required=True)
        item.add_argument("--plan-sha256", required=True)
        if mode in ("run", "readback"):
            item.add_argument("--authority", type=Path, required=True)
            item.add_argument("--authority-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.mode == "prepare":
            row = prepare(args.bundle, args.packet_sha256, args.guard_template, args.output)
        elif args.mode in ("verify", "observe"):
            plan, pin, raw, _auth = reopen(args.plan, args.plan_sha256, current=args.mode == "observe")
            quiet = None
            if args.mode == "observe":
                room = Path(plan["plan_directory"])
                T.need(not os.path.lexists(room / WORK) and not os.path.lexists(Path(plan["claim"])),
                       "Owner already consumed the one-use slot")
                guard_namespace(raw, room / RENDERED)["quiet"](room / QUIET)
                quiet = read(room / QUIET, collect=False)[1]
            row = dict(status="OWNER_PLAN_UNISSUED", owner_plan=pin, quiet=quiet, authority=None, nonce=plan["nonce"],
                       fields=authority_fields(plan, pin, quiet))
        else:
            action = start if args.mode == "run" else readback
            row = action(args.plan, args.plan_sha256, args.authority, args.authority_sha256)
        sys.stdout.buffer.write(T.encoded(row))
        if str(row["status"]).startswith("HOLD"):
            raise SystemExit(1)
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Add-on host owner held: {error}\n")


if __name__ == "__main__":
    main()
