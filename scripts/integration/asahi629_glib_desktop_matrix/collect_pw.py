#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Collect a lossless PCM round trip on one owned private PipeWire graph."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import resource
from runpy import run_path
import signal
import subprocess
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
N = SimpleNamespace(**run_path(str(HERE / "collect_nm.py")))
C, A, V, PROC = N.C, N.A, N.V, N.PROC
UID = GID = 65534
KIND = "ASAHI629_PW_COLLECTOR_V1"
SWITCH = "cachy_asahi_glib_desktop_pw_binding"
MAX_FILE = 1 << 20


def authority(ids, groups, status):
    observed = {key: int(status[key], 16) for key in C.PW_CAPS}
    C.need(ids == (UID, UID, GID, GID) and groups == [] and not any(observed.values())
           and status["NoNewPrivs"].strip() == "1", "PipeWire needs unprivileged UID/GID 65534 with zero capabilities")
    return {"groups": groups, "no_new_privs": True, "capabilities": observed}


def guest(raw):
    status = dict(line.split(":", 1) for line in (PROC / "self/status").read_text().splitlines() if ":" in line)
    cred = authority((os.getuid(), os.geteuid(), os.getgid(), os.getegid()), os.getgroups(), status)
    C.need(os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
           and N.kernel_interfaces() == ["lo"], "Expected the selected offline AArch64/16 KiB guest")
    row = C.decode(raw)
    C.need(set(row) == {"kind", "nonce", "source_revision", "sealed_root_sha256", "helpers"}
           and row["kind"] == KIND and C.matches(row["nonce"], r"[0-9a-f]{32}")
           and C.matches(row["source_revision"], r"[0-9a-f]{40}")
           and C.matches(row["sealed_root_sha256"], r"[0-9a-f]{64}")
           and set(row["helpers"]) == C.NM_HELPERS and all(C.executable_pin(pin) for pin in row["helpers"].values()),
           "Invalid selected PipeWire binding")
    cmdline = (PROC / "cmdline").read_text().split()
    for key, value in ((N.BOOT_SWITCH, row["nonce"]), (SWITCH, C.pin(raw)["sha256"])):
        C.need([arg for arg in cmdline if arg.split("=", 1)[0] == key] == [key + "=" + value],
               "Kernel command line does not select the PipeWire binding")
    boot_id = (PROC / "sys/kernel/random/boot_id").read_text().strip()
    C.need(C.matches(boot_id, r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"), "Invalid live boot ID")
    run = {key: row[key] for key in ("nonce", "source_revision", "sealed_root_sha256")}
    return run | {"machine": "aarch64", "page_size": 16384, "boot_id": boot_id}, row["helpers"], cred


def stream_argv(nonce, role):
    properties = json.dumps({"node.name": f"asahi629-{role}-{nonce}", "node.autoconnect": False})
    operation = "--playback" if role == "source" else "--record"
    return ["/usr/bin/pw-cat", "--raw", "--target", "0", "--rate", "48000", "--channels", "1",
            "--channel-map", "MONO", "--format", "s16", "--latency", "256", operation, "--properties", properties, "-"]


def observe(work, nonce, row):
    C.need(work.is_absolute() and work.resolve(strict=True) == work and work.stat().st_uid == os.geteuid()
           and work.stat().st_mode & 0o777 == 0o700 and not any(work.iterdir()), "Expected empty private runtime")
    wire, bus_path = work / "pipewire-0", work / "bus"
    env = A.ENV | {key: str(work) for key in ("HOME", "TMPDIR", "XDG_RUNTIME_DIR", "PIPEWIRE_RUNTIME_DIR",
                                              "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME")}
    address = "unix:path=" + str(bus_path)
    env.update(DBUS_SESSION_BUS_ADDRESS=address, DBUS_SYSTEM_BUS_ADDRESS=address, PIPEWIRE_REMOTE="pipewire-0",
               PIPEWIRE_CONFIG_DIR="/usr/share/pipewire", WIREPLUMBER_CONFIG_DIR="/usr/share/wireplumber")
    conf = work / "bus.conf"
    conf.write_text(A.BUS_CONFIG.format(socket=bus_path))
    retired = row["retired"] = {}

    def snapshot():
        return C.pw_graph(C.decode(N.command(["/usr/bin/pw-dump"], env, limit=128 << 10)))

    def launch(stack, name, argv, **kwargs):
        log = stack.enter_context((work / (name + ".log")).open("xb"))
        return stack.enter_context(N.service(argv, env, retired, name, log, **kwargs))

    def peer(path, process):
        return N.peer(path, process.pid) if path.exists() else None

    try:
        with ExitStack() as stack:
            bus = launch(stack, "dbus", ["/usr/bin/dbus-daemon", "--nofork", "--nopidfile", "--config-file=" + str(conf)])
            row["bus_peer_pid"] = N.wait(lambda: peer(bus_path, bus), (bus,), 5, "private session bus")
            daemon = launch(stack, "daemon", ["/usr/bin/pipewire"])
            row["socket_peer_pid"] = N.wait(lambda: peer(wire, daemon), (bus, daemon), 8, "private PipeWire socket")
            policy = launch(stack, "policy", ["/usr/bin/wireplumber", "--profile=policy"])
            services = (bus, daemon, policy)
            payload = C.pcm(nonce)
            capture = work / "captured.s16le"

            with ExitStack() as clients:
                read_fd, write_fd = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
                source_input = clients.enter_context(os.fdopen(read_fd, "rb", buffering=0))
                source_writer = clients.enter_context(os.fdopen(write_fd, "wb", buffering=0))
                os.set_blocking(source_input.fileno(), True)
                output = clients.enter_context(capture.open("xb"))
                sink = launch(clients, "sink", stream_argv(nonce, "sink"), stdout=output)
                source = launch(clients, "source", stream_argv(nonce, "source"), stdin=source_input,
                                after_term=source_writer.close)
                source_input.close()
                runtime = (*services, sink, source)
                uid, gid = os.geteuid(), os.getegid()

                def ready():
                    seen = snapshot()
                    C.need(not C.pw_objects(seen, "Link"), "Private graph had a link before the selected connect")
                    out = C.pw_endpoint(seen, nonce, "source", source.pid, uid, gid)
                    inp = C.pw_endpoint(seen, nonce, "sink", sink.pid, uid, gid)
                    policy_joined = any(C.pw_client(item, policy.pid, uid, gid, "wireplumber")
                                        for item in C.pw_objects(seen, "Client"))
                    return (out, inp) if out and inp and policy_joined else None

                out, inp = N.wait(ready, runtime, 12, "owned software PCM ports")
                N.command(["/usr/bin/pw-link", "-w", str(out["port"]), str(inp["port"])], env)
                link = N.wait(lambda: C.pw_active(snapshot(), out, inp), runtime, 8, "negotiated active PCM link")
                sent = bytes(512) + payload + bytes(3072)
                C.need(source_writer.write(sent) == len(sent), "PipeWire source pipe did not accept the full PCM input")

                def receive():
                    with capture.open("rb") as file:
                        raw = file.read(C.PW_CAPTURE_MAX + 1)
                    offset = C.pcm_offset(raw, payload)
                    return (raw, offset) if offset is not None else None

                received, offset = N.wait(receive, runtime, 8, "exact captured PCM")
                observed = snapshot()
                C.need(C.pw_active(observed, out, inp) == link and C.pw_endpoint(observed, nonce, "source", source.pid, uid, gid) == out
                       and C.pw_endpoint(observed, nonce, "sink", sink.pid, uid, gid) == inp
                       and all(V.terminal(proc) is None for proc in runtime),
                       "PipeWire identities changed while transferring PCM")
                C.need(peer(wire, daemon) == daemon.pid and peer(bus_path, bus) == bus.pid,
                       "Private PipeWire or D-Bus peer changed")
                policy_objects = [item["id"] for item in C.pw_objects(observed, "Client")
                                  if C.pw_client(item, policy.pid, uid, gid, "wireplumber")]
                C.need(policy_objects, "Owned PipeWire policy client disappeared")
                selected = {0, out["id"], out["port"], inp["id"], inp["port"], link["id"], *policy_objects,
                            C.pw_properties(observed[out["id"]])["client.id"], C.pw_properties(observed[inp["id"]])["client.id"]}
                row.update(core_version=observed[0]["info"]["version"], source=out, sink=inp, link=link,
                           format=C.PW_FORMAT, sent_hex=payload.hex(), received_hex=received[offset:offset + 512].hex(),
                           capture_hex=received.hex(), capture_offset=offset,
                           graph=[observed[key] for key in sorted(selected)])

            def gone():
                seen = snapshot()
                absent = not C.pw_objects(seen, "Link") and not any(
                    C.pw_properties(node).get("node.name") in (out["name"], inp["name"]) for node in C.pw_objects(seen, "Node"))
                return True if absent else None

            row["graph_retired"] = N.wait(gone, services, 5, "retired nonce graph")
    finally:
        logs = row["service_logs"] = {}
        for role in ("dbus", "daemon", "policy", "source", "sink"):
            path = work / (role + ".log")
            if path.is_file():
                with path.open("rb") as log:
                    logs[role] = log.read(4096).decode("utf-8", "replace")
    row["socket_removed"] = not wire.exists() and not (work / "pipewire-0-manager").exists()
    row["bus_socket_removed"] = not bus_path.exists()


def collect(raw, raw_lock, row):
    run, helpers, cred = guest(raw)
    packages = C.candidate(raw_lock)
    expected = C.PW_BINARIES | helpers
    observed = {path: N.executable(Path(path), pin) for path, pin in expected.items()}
    row.update(run=run, lock=C.CANDIDATE, executables=observed, binding=C.pin(raw), uid=UID, gid=GID,
               credentials=cred, packages={name: packages[name] for name in C.PW_PACKAGES}, before=N.inventory(raw_lock))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # This limit also applies to ftruncate on PipeWire's shared-memory files.
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="asahi629-pw-") as work:
        observe(Path(work), run["nonce"], row)
    row["after"] = N.inventory(raw_lock)
    C.need(all(N.executable(Path(path), pin) == pin for path, pin in expected.items()),
           "PipeWire executable pins changed")
    C.pipewire(row, run, packages)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--candidate-lock", type=Path, required=True)
    args = parser.parse_args()
    row = {"status": "HOLD"}

    def stop(_sig, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    try:
        collect(C.read(args.binding, 4096), C.read(args.candidate_lock, C.CANDIDATE["bytes"]), row)
        row["status"] = "PASS"
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        row["failure"] = str(error)[:512] or type(error).__name__
    print(json.dumps(row, sort_keys=True))
    return 0 if row["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
