# SPDX-License-Identifier: MIT
"""Collect independent outer retirement evidence for an already stopped, selected actor."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import NONCE, SHA, absolute, dump, json_file, need, pin, read, syncdir
import handoff

KIND = "ROOT_ASAHI629_GLIB_OUTER_OBSERVE_V1"
IMAGE = "sha256:52958d534193d739aeb6d3c9239ed31b97f8fb357a618e14391293068b28cd2a"
LABEL = "org.cachy-asahi.asahi629-glib."
TIMEOUT = 12


def validate(details, *, container, phase, nonce, binding):
    host, config, state = (details[k] for k in ("HostConfig", "Config", "State"))
    mounts = {m["Destination"]: m for m in details["Mounts"]}
    required = {"/out", "/src", "/inputs", "/sealed"}
    if phase == "A":
        required = {"/out", "/src", "/inputs/staging", "/inputs/control", "/inputs/control-boot",
                    "/inputs/seed/seed-root.img", "/inputs/transaction-kernel", "/inputs/forward-stage",
                    "/inputs/authority"}
    path = "/src/scripts/integration/asahi629_glib_recovery/"
    script = "run_forward.py" if phase == "A" else "cold_actor.py"
    arguments = config["Cmd"]
    need(config["Entrypoint"] == ["/usr/bin/python3"]
         and arguments[:3] == ["-I", "-B", path + script]
         and arguments.count("--authority-sha256") == 1
         and arguments[arguments.index("--authority-sha256") + 1] == binding,
         "Outer actor did not enter its selected Python runner")
    need(details["Id"] == container and details["Image"] == IMAGE
         and details["Name"] == "/asahi629-glib-" + phase.lower() + "-" + nonce
         and config["Labels"].get(LABEL + "nonce") == nonce
         and config["Labels"].get(LABEL + "phase") == phase
         and config["Labels"].get(LABEL + "binding") == binding
         and config["Labels"].get(LABEL + "uid") == str(os.getuid()), "Outer identity or ownership label differs")
    need(host["NetworkMode"] == "none" and host["ReadonlyRootfs"]
         and host["CapDrop"] == ["ALL"] and not host["CapAdd"] and not host["Privileged"]
         and not host["Devices"] and not host.get("DeviceRequests")
         and host["SecurityOpt"] == ["no-new-privileges"]
         and host["Memory"] == host["MemorySwap"] == 6 << 30
         and host["NanoCpus"] == 4_000_000_000 and host["PidsLimit"] == 256
         and host["PidMode"] == "" and host["IpcMode"] == "private"
         and set(mounts) == required
         and all(m["Type"] == "bind" and m["RW"] == (path == "/out") for path, m in mounts.items()),
         "Selected outer actor confinement differs")
    need(state["Status"] == "exited" and state["Running"] is False and state["Pid"] == 0
         and state["ExitCode"] == 0 and state["OOMKilled"] is False and not state["Error"],
         "Outer actor did not retire naturally")
    return mounts["/out"]["Source"]


def cmdline_census(token):
    hits = []
    deadline = time.monotonic() + 3
    with os.scandir("/proc") as rows:
        for count, row in enumerate(rows, 1):
            need(count <= 131072 and time.monotonic() < deadline, "QEMU census budget exceeded")
            if not row.name.isdecimal():
                continue
            try:
                path = Path(row.path)
                if path.stat().st_uid != os.getuid():
                    continue
                with (path / "cmdline").open("rb") as stream:
                    data = stream.read(131073)
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
            need(len(data) <= 131072, "QEMU process cmdline cap exceeded")
            if token in data.split(b"\0"):
                hits.append(int(row.name))
    return hits


def inner(phase, path, binding, nonce):
    value, _ = json_file(path, cap=2 << 20)
    need(value["authority_sha256"] == binding and value["nonce"] == nonce, "Actor report binding differs")
    if phase == "A":
        need(value["status"] == "PASS_DISPOSABLE_ASAHI_629_THREE_VERSION_REVERSE"
             and value["cleanup"]["qemu_absent_twice"] and value["pending_root"]["custody"] == "PENDING_OUTER_EXIT",
             "Lifetime A did not publish a successful pending root")
        qemu = value["qemu_process"]
        return ({key: qemu[key] for key in ("pid", "start_ticks", "pid_namespace")},
                qemu["started_ns"], qemu["exited_ns"], value["glib_forward"]["boot_id"], None)
    need(value["status"] == "STOPPED_AWAITING_INDEPENDENT_READBACK"
         and value["retirement"]["passed"] is True and value["cancelled"] is False,
         "Lifetime B did not complete the console lifecycle")
    return value["qemu"], value["started_ns"], value["exited_ns"], value["console"]["boot_id"], value["result_uuid"]


def collect(selection, selected_sha, result):
    need(sys.flags.isolated and sys.dont_write_bytecode and os.geteuid() != 0,
         "Ordinary isolated outer observer required")
    choice, _ = json_file(selection, selected_sha, cap=64 << 10)
    need(choice.keys() == {"kind", "issuer", "approval_status", "phase", "nonce", "binding_sha256", "container",
                           "output", "docker", "endpoint", "result_uuid"}
         and choice["kind"] == KIND and choice["issuer"] == "Root" and choice["approval_status"] == "UNAPPROVED"
         and choice["phase"] in ("A", "B") and NONCE.fullmatch(choice["nonce"])
         and SHA.fullmatch(choice["container"]) and SHA.fullmatch(choice["binding_sha256"]),
         "Exact separately issued outer observer selection required")
    phase, nonce, binding, container = (choice[k] for k in ("phase", "nonce", "binding_sha256", "container"))
    docker = absolute(choice["docker"]["path"])
    read(docker, choice["docker"]["pin"], cap=128 << 20)
    endpoint = absolute(choice["endpoint"])
    info = endpoint.lstat()
    need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(), "Expected owned local rootless Docker endpoint")

    def call(*argv):
        child = subprocess.run([str(docker), "--host", "unix://" + str(endpoint), *argv], check=True,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=TIMEOUT)
        need(len(child.stdout) <= 2 << 20, "Docker observation cap exceeded")
        return child.stdout

    options = json.loads(call("info", "--format", "{{json .SecurityOptions}}"))
    need("name=rootless" in options, "Independent collector requires rootless Docker")
    raw = call("inspect", "--type", "container", container)
    details, = json.loads(raw)
    actor_mount = validate(details, container=container, phase=phase, nonce=nonce, binding=binding)
    work = absolute(choice["output"])
    need(actor_mount == str(work), "Outer actor writable bind differs")
    qemu, started, exited, guest, result_uuid = inner(
        phase, work / ("asahi629/report.json" if phase == "A" else "cold/actor.json"), binding, nonce)
    observed = time.monotonic_ns()
    finished = datetime.fromisoformat(details["State"]["FinishedAt"].replace("Z", "+00:00"))
    need(exited <= observed and finished <= datetime.now(timezone.utc)
         and (result_uuid is None or result_uuid == choice["result_uuid"]), "Actor terminal timestamps or UUID differ")
    name = ("overlay583-" if phase == "A" else "asahi629-glib-b-") + nonce
    need(not cmdline_census(name.encode()), "A QEMU process for the selected owner still exists")
    # Remove only the validated exact container ID, which has already exited successfully.
    need(not os.path.lexists(result), "Observer output must be fresh")
    result.mkdir(mode=0o700)
    dump(result / "docker-inspect.json", details)
    call("rm", container)
    censuses = []
    for _ in range(2):
        containers = call("ps", "-aq", "--no-trunc", "--filter", "id=" + container).decode().splitlines()
        qemu_left = cmdline_census(name.encode())
        need(not containers and not qemu_left, "Selected outer scope is still present")
        censuses.append({"at_ns": time.monotonic_ns(), "containers": containers, "qemu": qemu_left})
        time.sleep(0.05)
    owner = {"nonce": nonce, "container": container,
             "host_boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
             "guest_boot": guest, "qemu": qemu, "started_ns": started, "exited_ns": exited,
             "outer_exited_ns": observed, "qemu_exit": 0, "outer_exit": 0, "natural": True,
             "absence": censuses, "binding_sha256": binding, "result_uuid": choice["result_uuid"]}
    handoff.owner(owner)
    dump(result / "owner.json", owner)
    syncdir(result)
    return pin((result / "owner.json").read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selection", type=Path, required=True)
    parser.add_argument("--selection-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(collect(args.selection, args.selection_sha256, absolute(args.out)), sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
