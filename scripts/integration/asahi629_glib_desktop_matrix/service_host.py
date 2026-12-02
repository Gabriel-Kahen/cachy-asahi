#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Own and retire the separately admitted Asahi629 desktop-service actor."""

import argparse
import json
import os
from pathlib import Path
from runpy import run_path
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "service_owner_plan.py")))
R, P, C, need = A.R, A.P, A.C, A.need
LABEL = "org.cachy-asahi.asahi629-desktop."
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
PASS = "STOPPED_OUTER_ACCEPTED"


def git(repo, *args):
    return subprocess.check_output(["/usr/bin/git", "-C", str(repo), *args], env=ENV, timeout=8)


def owners(plan):
    ref = plan["host_owner"]
    need(set(ref) == {"path", "pin"} and ref["pin"]["sha256"] ==
         "b8c1a36dbc42f4a49504be86b111b98815a0bb8b7659ef87378291535ed2e032",
         "Wrong independently proven outer guard source")
    path = A.absolute(ref["path"])
    A.read(path, 64 << 10, ref["pin"])
    for name in ("common.py",):
        A.read(path.parent / "source/scripts/integration/asahi629_glib_recovery" / name,
               128 << 10, plan["reference_files"][name])
    guards = run_path(str(path))
    repo = guards["REPO"]
    need(git(repo, "rev-parse", "HEAD").decode().strip() == guards["REVISION"]
         and not git(repo, "status", "--porcelain", "--untracked-files=normal"), "Reviewed shared donor checkout differs")
    return guards, guards["project_library"]()


def invocation(plan_path, authority_path, chosen, sha, nonce):
    paths = chosen.paths
    binds = {Path("/" + ("src" if role == "source" else role)): (value, False)
             for role, value in paths.items() if role != "output"}
    binds |= {Path("/plan.json"): (plan_path, False), Path("/authority.json"): (authority_path, False),
              Path("/out"): (paths["output"] / "actor", True)}
    output = paths["output"]
    need(all(path.exists() and (rw or not path.is_relative_to(output) and not output.is_relative_to(path))
             for path, rw in binds.values()), "Actor inputs overlap writable run or are missing")
    labels = {LABEL + key: value for key, value in {"nonce": nonce, "grant": sha, "uid": str(os.getuid())}.items()}
    args = ["-I", "-B", "/src/" + A.LANE + "service_actor.py", "--plan-sha256",
            C.pin(A.read(plan_path, 128 << 10))["sha256"], "--authority-sha256", sha]
    return A.name(nonce), labels, binds, args


def rootless(docker):
    opts = json.loads(docker.call("info", "--format", "{{json .SecurityOptions}}", timeout=8))
    identifier = docker.call("image", "inspect", "--format", "{{.Id}}", A.IMAGE, timeout=8).decode().strip()
    need("name=rootless" in opts and identifier == A.IMAGE, "Exact retained rootless actor image required")


def check_attach(state, attached, peak):
    need(type(attached) is int and attached == state["ExitCode"] == 0
         and state["Status"] == "exited" and state["Running"] is False and state["Pid"] == 0
         and state["OOMKilled"] is False and not state["Error"] and C.positive(peak) and peak <= 5 * A.GIB,
         "Missing measured natural actor exit")


def inspection(docker, legacy, name, labels, binds, args):
    def inspect(container, timeout=12):
        raw = docker.call("container", "inspect", container, timeout=timeout)
        state = legacy["owned_container"](raw, container, name, labels, binds, args)
        row, = json.loads(raw)
        host = row["HostConfig"]
        need(host["IpcMode"] == "private" and host["CgroupnsMode"] == "private" and not host["PidMode"]
             and not host.get("DeviceRequests") and "CACHY_ASAHI629_DESKTOP_ACTOR=1" in row["Config"]["Env"],
             "Selected desktop actor namespace or configuration differs")
        return state
    return inspect


def scoped(plan, chosen, authority, plan_path, authority_path, plan_pin, authority_sha, guards, legacy):
    def admitted():
        A.grant(authority, plan, plan_pin, A.boot_id(), int(time.time()))
    admitted()
    output = chosen.paths["output"]
    control = output / "control"
    unit = A.scope(plan["nonce"])
    scope = guards["scope_state"](unit)
    need(scope["ActiveState"] == "active" and scope["ControlGroup"] and scope["InvocationID"]
         and Path("/proc/self/cgroup").read_text().strip() == "0::" + scope["ControlGroup"],
         "Selected host scope did not own the actor")
    A.dump(control / "scope-start.json", scope)
    docker = legacy["Docker"]()
    rootless(docker)
    window = guards["quiet"](docker, "B")
    admitted()
    name, labels, binds, args = invocation(plan_path, authority_path, chosen, authority_sha, plan["nonce"])
    cidfile = control / "actor.cid"
    create = legacy["create_args"](name, labels, binds, args, cidfile)
    create[2:2] = ["--ipc=private", "--cgroupns=private", "--env", "CACHY_ASAHI629_DESKTOP_ACTOR=1"]
    A.dump(control / "quiet-window.json", window)
    A.dump(control / "docker-create.json", create)

    inspect = inspection(docker, legacy, name, labels, binds, args)
    terminal = {"status": "HOLD", "nonce": plan["nonce"], "grant": authority_sha, "plan": plan_pin,
                "scope": scope["ControlGroup"], "invocation": scope["InvocationID"]}
    cid, submitted, retired = None, False, False
    try:
        with legacy["cancellation"]() as pending:
            need(not pending and not legacy["listed"](docker, "name", "^/" + name + "$"), "Selected actor name occupied")
            A.dump(control / "create-entered.json", {"nonce": plan["nonce"], "grant": authority_sha})
            submitted = True
            docker.call(*create)
            cid = legacy["saved_cid"](cidfile)
            need(cid and legacy["listed"](docker, "name", "^/" + name + "$") == cid
                 and inspect(cid)["Status"] == "created", "Fresh owned desktop actor identity differs")
            admitted()
            attached, peak, group = guards["attach"](docker, cid, inspect, control, "B", pending)
            state = inspect(cid)
            need(not pending and group is not None, "Desktop owner cancelled or lacks cgroup telemetry")
            check_attach(state, attached, peak)
            _cid, scans, stopped = legacy["retire"](docker, name, cid, inspect, cidfile=cidfile)
            need(_cid == cid and len(scans) == 2 and stopped is not None and not group.exists(),
                 "Selected actor did not retire")
            retired = True
            terminal.update(status=PASS, cid=cid, cgroup=str(group), peak=peak, attached=attached,
                            actor_exit=state["ExitCode"], oom=state["OOMKilled"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        terminal["failure"] = str(error)[:448]
    finally:
        if submitted and not retired:
            try:
                claimed, scans, _state = legacy["retire"](docker, name, cid, inspect, cidfile=cidfile,
                                                          create_uncertain=cid is None)
                terminal.update(cid=claimed, retirement_observations=scans)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                terminal["retirement_error"] = str(error)[:448]
        A.dump(control / "outer-terminal.json", terminal)
    return int(terminal["status"] != PASS)


def absent_twice(plan, terminal, guards, legacy):
    docker = legacy["Docker"]()
    unit = A.scope(plan["nonce"])
    owner_group = Path("/sys/fs/cgroup") / terminal["scope"].lstrip("/")
    actor_group = Path(terminal["cgroup"])

    def missing_scope():
        state = guards["scope_state"](unit)
        return (state.get("LoadState") == "not-found" and not state.get("ControlGroup")
                and not owner_group.exists() and not actor_group.exists())

    deadline = time.monotonic() + 12
    while not missing_scope():
        need(time.monotonic() < deadline, "Desktop owner scope did not retire")
        time.sleep(0.1)
    observations = []
    for _ in range(2):
        need(missing_scope() and not legacy["listed"](docker, "id", terminal["cid"])
             and not legacy["listed"](docker, "name", "^/" + A.name(plan["nonce"]) + "$")
             and not guards["qemu_pids"](), "Desktop scope, container or QEMU still present")
        observations.append({"at_ns": time.monotonic_ns(), "scope": False, "containers": [], "qemu": []})
        time.sleep(0.1)
    return observations


def owner_evidence(plan, chosen, terminal, outer_exited, observations):
    out = chosen.paths["output"]
    work = out / "actor/vm"
    actor = P.canonical(A.read(out / "actor/actor.json", 64 << 10))
    need(terminal["status"] == PASS and terminal["nonce"] == actor["nonce"] == plan["nonce"]
         and terminal["grant"] == actor["authority"] and terminal["plan"] == actor["plan"]
         and actor["status"] == "STOPPED_SERVICE_ACTOR" and actor["argv"] == plan["qemu"]
         and actor["binding"] == C.pin(chosen.binding) and actor["bootstrap"]["verified"] is True
         and actor["retirement"]["group_census"] == "EMPTY_TWICE"
         and actor["retirement"]["passed"] is True and not actor["retirement"]["signals"]
         and actor["retirement"]["exit"] == terminal["actor_exit"] == terminal["attached"] == 0
         and terminal["oom"] is False, "Independent outer and actor terminal evidence differ")
    need(P.canonical(A.read(work / "argv.json", 16 << 10, actor["argv"]["pin"])) == chosen.argv,
         "Recorded live QEMU argv differs")
    check_qemu_identity(actor, chosen.argv)
    owner = {"kind": R.OWNER_KIND, "nonce": plan["nonce"], "boot_id": actor["guest_boot"], "host_boot_id": A.boot_id(),
             "binding_sha256": C.pin(chosen.binding)["sha256"], "result_uuid": actor["result_uuid"],
             "qemu": actor["qemu"], "started_ns": actor["started_ns"], "qemu_exited_ns": actor["qemu_exited_ns"],
             "outer_exited_ns": outer_exited, "qemu_exit": 0, "outer_exit": 0, "natural": True,
             "absence": observations, **{key: actor[key] for key in ("entry_root", "result", "uart", "qmp")}}
    R.owner_check(owner, chosen.selection, chosen.binding, A.boot_id(), time.monotonic_ns())
    A.read(work / "entry.json", 512 << 10, owner["entry_root"])
    files = R.result_files(work / "result.raw", owner["result_uuid"], owner["result"])
    uart = A.read(work / "uart.log", 256 << 10, owner["uart"])
    qmp = A.read(work / "qmp.ndjson", 256 << 10, owner["qmp"])
    R.join(files, chosen.selection, chosen.binding, owner, uart, qmp, C.candidate(chosen.stage["candidate.lock"]))
    seal = chosen.entry["retained_root"]["record"]
    need(R.same_seal(chosen.paths["sealed"] / A.ROOT_SEALED, seal) == chosen.seal_identity,
         "Frozen A stat identity changed")
    return owner


def check_qemu_identity(actor, argv):
    proof = actor["qemu_identity"]
    first, stable = proof["stable"]
    final = proof["last"]
    expected = C.pin(A.argv_bytes(argv))
    need(proof["start_ticks"] == actor["qemu"]["start_ticks"] and proof["expected_argv"] == expected
         and proof["executable"] is not None
         and all(row["executable"] == proof["executable"] and row["argv"] == expected and row["truncated"] is False
                 for row in (first, stable, final))
         and actor["started_ns"] <= first["at_ns"] <= stable["at_ns"] - A.IDENTITY_INTERVAL_NS
         and stable["at_ns"] <= final["at_ns"] <= proof["cont_requested_ns"] <= actor["qemu_exited_ns"]
         and "terminal" not in proof, "Missing stable exact QEMU identity before cont")


def reconcile_hold(args, plan, chosen, guards, legacy):
    """Reconcile only a proven submission after the selected owner scope stopped."""
    control = chosen.paths["output"] / "control"
    state = {"status": "HOLD", "capture": [], "nonce": plan["nonce"]}
    candidate = control / "create-entered.json"
    try:
        unit = A.scope(plan["nonce"])
        scope = guards["scope_state"](unit)
        need(scope.get("LoadState") == "not-found" and not scope.get("ControlGroup"),
             "Owner scope still present after host failure")
        docker = legacy["Docker"]()
        name = A.name(plan["nonce"])
        cidfile = control / "actor.cid"
        cid = legacy["saved_cid"](cidfile)
        if candidate.exists():
            submission = P.canonical(A.read(candidate, 4096))
            need(submission == {"nonce": plan["nonce"], "grant": args.authority_sha256},
                 "Unexpected pending Docker create")
            terminal = control / "outer-terminal.json"
            prior = P.canonical(A.read(terminal, 16 << 10)) if terminal.is_file() else {}
            if not prior.get("retirement_observations") or legacy["listed"](docker, "name", "^/" + name + "$"):
                _name, labels, binds, argv = invocation(args.plan, args.authority, chosen, args.authority_sha256, plan["nonce"])
                inspect = inspection(docker, legacy, name, labels, binds, argv)
                cid, _scans, _state = legacy["retire"](docker, name, cid, inspect, cidfile=cidfile,
                                                       create_uncertain=cid is None)
        for _ in range(2):
            need(guards["scope_state"](unit).get("LoadState") == "not-found"
                 and not legacy["listed"](docker, "name", "^/" + name + "$")
                 and (not cid or not legacy["listed"](docker, "id", cid))
                 and not guards["qemu_pids"](), "Scope, owned container or QEMU remains after HOLD")
            state["capture"].append({"at_ns": time.monotonic_ns(), "scope": False, "containers": [], "qemu": []})
            time.sleep(0.1)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        state["retirement_error"] = str(error)[:416]
    A.dump(control / "outer-hold.json", state)


def scope_command(command):
    with tempfile.TemporaryFile() as log:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                timeout=A.BUDGET, check=False)
        log.seek(0)
        return result.returncode, log.read(32 << 10)


def launch(args, plan, pin, authority, chosen, guards, legacy):
    output = chosen.paths["output"]
    unit = A.scope(plan["nonce"])
    A.grant(authority, plan, pin, A.boot_id(), int(time.time()))
    need(guards["scope_state"](unit).get("LoadState") == "not-found", "Desktop owner scope already exists")
    # The nonce is consumed even if later admission holds. No slot retries reuse output.
    output.mkdir(mode=0o700)
    (output / "control").mkdir(mode=0o700)
    (output / "actor").mkdir(mode=0o700)
    command = ["/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--collect",
               "--unit=" + unit.removesuffix(".scope"), "/usr/bin/python3", "-I", "-B", str(Path(__file__).resolve()),
               "scoped", "--plan", str(args.plan), "--plan-sha256", args.plan_sha256,
               "--authority", str(args.authority), "--authority-sha256", args.authority_sha256]
    try:
        code, logs = scope_command(command)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        state = guards["scope_state"](unit)
        record = output / "control/scope-start.json"
        if record.is_file():
            began = P.canonical(A.read(record, 4096))
            if state.get("InvocationID") and state["InvocationID"] == began["InvocationID"] and state["ControlGroup"] == began["ControlGroup"]:
                subprocess.run(["/usr/bin/systemctl", "--user", "stop", unit], timeout=20, check=False)
        reconcile_hold(args, plan, chosen, guards, legacy)
        raise
    outer = time.monotonic_ns()
    if code:
        reconcile_hold(args, plan, chosen, guards, legacy)
        raise ValueError("Guarded owner held: " + logs.decode(errors="replace")[:384])
    terminal = P.canonical(A.read(output / "control/outer-terminal.json", 16 << 10))
    observations = absent_twice(plan, terminal, guards, legacy)
    A.dump(output / "control/outer-absence.json", observations)
    owner = owner_evidence(plan, chosen, terminal, outer, observations)
    result = output / "owner.json"
    ref = A.dump(result, owner)
    print(A.encode({"status": "STOPPED_AWAITING_INDEPENDENT_ROOT_READBACK", "owner": {"path": str(result), "pin": ref},
                    "output": str(output), "authority": args.authority_sha256}).decode(), end="")
    return 0


def main():
    def stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "run", "scoped"))
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--authority", type=Path)
    parser.add_argument("--authority-sha256")
    args = parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and os.getuid() == os.geteuid() != 0,
         "Ordinary isolated local host owner required")
    args.plan = A.absolute(args.plan)
    plan, pin = A.records(args.plan, args.plan_sha256)
    paths = A.paths(plan)
    chosen = A.verify(plan, paths["output"].parent)
    need(Path(__file__).resolve().parent == paths["source"] / A.LANE
         and git(paths["source"], "rev-parse", "HEAD").decode().strip() == plan["revision"]
         and not git(paths["source"], "status", "--porcelain", "--untracked-files=normal"), "Selected private source differs")
    guards, legacy = owners(plan)
    if args.mode == "verify":
        need(args.authority is None and args.authority_sha256 is None and not paths["output"].exists(),
             "Offline verification expects an unissued unused output")
        print(A.encode({"status": "PASS_UNISSUED_SERVICE_HOST_PACKET", "plan": pin, "argv": plan["qemu"]["pin"],
                        "frozen_root_access": "STAT_ONLY", "authority": None, "execution": "NOT RUN"}).decode(), end="")
        return 0
    need(args.authority is not None, "Separately selected coordinator authority required")
    args.authority = A.absolute(args.authority)
    authority, _ = A.records(args.authority, args.authority_sha256, 16 << 10)
    A.grant(authority, plan, pin, A.boot_id(), int(time.time()))
    if args.mode == "scoped":
        return scoped(plan, chosen, authority, args.plan, args.authority, pin, args.authority_sha256, guards, legacy)
    return launch(args, plan, pin, authority, chosen, guards, legacy)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError,
            KeyboardInterrupt) as error:
        raise SystemExit(f"Desktop host owner HOLD: {str(error) or type(error).__name__}") from error
