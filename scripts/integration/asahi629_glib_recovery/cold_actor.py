# SPDX-License-Identifier: MIT
"""Issued cap-zero actor for the serial-only Asahi629 cold recovery lifetime."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import re
from runpy import run_path
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from uuid import UUID as Uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from common import (NONCE, PACKET_SHA, ROOT_BYTES, ROOT_UUID, SHA, absolute, dump, encode, identity, json_file,
                    leaf, need, pin, read, syncdir, write)
from console import Qmp, ROLES, Stream, recover
import handoff

KIND = "ROOT_ASAHI629_GLIB_RECOVERY_COLD_V1"
GUEST_KIND = "ASAHI629_GLIB_RECOVERY_B_GUEST_V1"
BOUNDARY = {"source": Path("/src"), "inputs": Path("/inputs"), "sealed": Path("/sealed"), "output": Path("/out")}
GUEST_SOURCES = {
    "transaction.py": "scripts/integration/jbig_tiff_asahi629/transaction.py",
    "guest_entry.py": "scripts/integration/jbig_tiff_asahi629/guest_entry.py",
    "inputs.py": "scripts/integration/jbig_tiff_asahi629/inputs.py",
    "asahi-guest-base.py": "scripts/install/asahi_maintenance_trial/guest.py",
    "trial.py": "scripts/install/overlay583_trial/trial.py",
}
TOOLS = {"/usr/bin/" + name for name in ("cp", "debugfs", "e2fsck", "mke2fs", "qemu-system-aarch64")}
BUDGET = 1200
CAS = 1 << 30
ACTOR_IMAGE = "sha256:52958d534193d739aeb6d3c9239ed31b97f8fb357a618e14391293068b28cd2a"
PROC_CAP = 131072
ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}


def readonly(path):
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def boundary():
    need(sys.flags.isolated and sys.dont_write_bytecode and os.environ.get("CACHY_ASAHI629_GLIB_COLD_ACTOR") == "1"
         and Path("/.dockerenv").is_file(), "Expected explicit isolated recovery actor")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    need(all(int(status[key], 16) == 0 for key in ("CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"))
         and status["NoNewPrivs"].strip() == "1" and not Path("/dev/kvm").exists()
         and {name for _, name in socket.if_nameindex()} == {"lo"}, "Offline TCG actor boundary differs")
    need(all(absolute(path).is_dir() and readonly(path) == (name != "output") for name, path in BOUNDARY.items())
         and readonly(Path("/")) and HERE.is_relative_to(BOUNDARY["source"]),
         "Expected exact read-only input/source and writable actor output mounts")


def memory_snapshot():
    group = Path("/sys/fs/cgroup")
    raw = (group / "memory.events").read_text()
    events = {key: int(value) for key, value in map(str.split, raw.splitlines())}
    return {"memory": int((group / "memory.current").read_text()),
            "peak": int((group / "memory.peak").read_text()),
            "swap": int((group / "memory.swap.current").read_text()), "events": events}


def available():
    with Path("/proc/meminfo").open() as source:
        return int(next(row.split()[1] for row in source if row.startswith("MemAvailable:"))) << 10


def psi():
    with Path("/proc/pressure/memory").open() as source:
        return float(next(row.split()[1].split("=")[1] for row in source if row.startswith("full ")))


def resources(out):
    group = Path("/sys/fs/cgroup")
    quota, period = map(int, (group / "cpu.max").read_text().split())
    need(int((group / "memory.max").read_text()) == 6 * CAS
         and int((group / "memory.swap.max").read_text()) == 0
         and int((group / "pids.max").read_text()) == 256 and quota == period * 4,
         "Unqualified recovery actor cgroup")
    need(shutil.disk_usage(out).free >= 18 * CAS and available() >= 8 * CAS and psi() < 2,
         "Recovery actor disk or host-memory entry floor missed")
    return memory_snapshot()


def disk_uuid(nonce, role):
    return str(Uuid(bytes=sha256(f"{nonce}:ASAHI629_GLIB_{role}".encode()).digest()[:16]))


def parse_contract(value, nonce, auth):
    need(value.keys() == {"kind", "nonce", "root_uuid", "input_uuid", "result_uuid", "packet_sha256",
                          "challenges", "password_hash_sha256"}, "Unexpected guest contract fields")
    need(value["kind"] == GUEST_KIND and value["nonce"] == nonce and NONCE.fullmatch(nonce)
         and value["root_uuid"] == ROOT_UUID and value["packet_sha256"] == PACKET_SHA
         and value["input_uuid"] == disk_uuid(nonce, "INPUT") and value["result_uuid"] == disk_uuid(nonce, "RESULT"),
         "Guest contract inputs do not match the selected fixture")
    challenges = value["challenges"]
    need(challenges.keys() == set(ROLES) and len(set(challenges.values())) == len(ROLES)
         and all(NONCE.fullmatch(token) for token in challenges.values()), "Invalid per-role console challenges")
    need(re.fullmatch(rb"\$6\$[A-Za-z0-9./]{8,16}\$[A-Za-z0-9./]{86}\n", auth)
         and value["password_hash_sha256"] == pin(auth)["sha256"], "Expected selected SHA-512 crypt hash")
    return value


def qemu_args(out, kernel, nonce, guest_digest):
    need(NONCE.fullmatch(nonce) and SHA.fullmatch(guest_digest), "Exact QEMU guest binding required")
    paths = [out / name for name in ("root.raw", "inputs.raw", "result.raw", "serial.sock", "qmp.sock")] + [kernel]
    need(all(not any(c in str(path) for c in ",\n\r") for path in paths), "Unsafe QEMU operand pathname")
    boot = ("root=/dev/vda rootfstype=ext4 rw rootwait console=ttyAMA0,115200n8 "
            "init=/usr/lib/systemd/systemd fstab=no systemd.unit=multi-user.target "
            f"asahi629_glib_nonce={nonce} asahi629_glib_binding={guest_digest}")
    argv = ["/usr/bin/qemu-system-aarch64", "-machine", "virt", "-accel", "tcg,thread=multi",
            "-rtc", "base=utc,clock=host", "-cpu", "max", "-smp", "4", "-m", "4096", "-nodefaults",
            "-no-user-config", "-display", "none", "-monitor", "none", "-nic", "none", "-no-reboot",
            "-S", "-name", "asahi629-glib-b-" + nonce, "-kernel", str(kernel), "-append", boot,
            "-serial", f"unix:{out / 'serial.sock'},server=on,wait=off",
            "-qmp", f"unix:{out / 'qmp.sock'},server=on,wait=off",
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
    # The pinned virt machine enumerates these default MMIO devices in reverse order.
    for role, filename, mode in (("result", "result.raw", "off"), ("inputs", "inputs.raw", "on"),
                                 ("root", "root.raw", "off")):
        argv.extend(("-drive", f"if=none,id={role},file={out / filename},format=raw,readonly={mode}",
                     "-device", f"virtio-blk-device,drive={role}"))
    return argv


def action(argv, *, timeout):
    result = subprocess.run(argv, env=ENV, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, check=False)
    need(result.returncode == 0 and len(result.stdout) <= 1 << 20, "Actor tool failed: " + Path(argv[0]).name)
    return result.stdout


def filesystem(path, uuid, tree=None):
    with path.open("xb") as stream:
        stream.truncate(64 << 20)
    args = ["/usr/bin/mke2fs", "-q", "-t", "ext4", "-F", "-b", "4096", "-m", "0", "-O", "^orphan_file",
            "-E", "lazy_itable_init=0,lazy_journal_init=0", "-U", uuid]
    if tree is not None:
        args.extend(("-d", str(tree)))
    action([*args, str(path)], timeout=30)
    action(["/usr/bin/e2fsck", "-fn", str(path)], timeout=30)


def stage_media(packet, source, out, guest, auth):
    value, _ = json_file(packet / "PACKET.UNISSUED.json", PACKET_SHA)
    tree = out / "input-tree"
    tree.mkdir(mode=0o700)
    selected = {"PACKET.UNISSUED.json": read(packet / "PACKET.UNISSUED.json", PACKET_SHA)}
    for name, ref in value["files"].items():
        selected[name] = read(packet / leaf(name), ref)
    for name, path in GUEST_SOURCES.items():
        selected["code/" + name] = read(source / path, value["source"]["reference_files"][path])
    selected.update({"binding.json": encode(guest), "auth.sha512": auth})
    try:
        for name, raw in selected.items():
            dest = tree / leaf(name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            write(dest, raw)
        filesystem(out / "inputs.raw", guest["input_uuid"], tree)
        (out / "inputs.raw").chmod(0o400)
    finally:
        shutil.rmtree(tree)
    filesystem(out / "result.raw", guest["result_uuid"])


def connect(path, pid, deadline):
    while time.monotonic() < deadline:
        try:
            info = path.lstat()
        except FileNotFoundError:
            time.sleep(0.05)
            continue
        need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid(), "Expected private QEMU socket")
        stream = socket.socket(socket.AF_UNIX)
        try:
            stream.settimeout(1)
            stream.connect(str(path))
            peer_pid, uid, _ = struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            need(peer_pid == pid and uid == os.geteuid(), "QEMU socket does not belong to the selected process")
            return stream
        except BaseException:
            stream.close()
            raise
    raise TimeoutError("QEMU socket readiness deadline")


def pressure_guard(stop, done, initial, result):
    high = 0
    try:
        while not done.wait(1):
            current = memory_snapshot()
            high = high + 1 if psi() >= 3 else 0
            if (high >= 3 or available() < 2 * CAS or current["swap"] or current["peak"] > 5 * CAS
                    or any(current["events"][key] != initial["events"][key]
                           for key in ("max", "oom", "oom_kill", "oom_group_kill"))):
                result["guard"] = "Memory headroom, pressure, or cgroup event gate missed"
                stop.set()
                return
    except (OSError, ValueError, KeyError) as exc:
        result["guard"] = type(exc).__name__
        stop.set()


def run_vm(out, argv, guest, secret, initial, owned):
    done, stop = threading.Event(), threading.Event()
    output = {}
    started = time.monotonic_ns()
    deadline = time.monotonic() + BUDGET - 25
    owned["prepare"]()
    with ExitStack() as stack:
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous = signal.signal(sig, lambda _sig, _frame: stop.set())
            stack.callback(signal.signal, sig, previous)
        need(not stop.is_set(), "Recovery cancelled before launch")
        child = subprocess.Popen(argv, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        identity = {}
        conductor = guard = None

        def console_owner():
            qmp = uart = None
            with ExitStack() as connections:
                try:
                    qsock = connections.enter_context(connect(out / "qmp.sock", child.pid, time.monotonic() + 12))
                    qmp = Stream(qsock, deadline, 256 << 10, stop=stop)
                    monitor = Qmp(qmp)
                    monitor.command("qmp_capabilities")
                    sock = connections.enter_context(connect(out / "serial.sock", child.pid, time.monotonic() + 12))
                    uart = Stream(sock, deadline, 1 << 20, stop=stop)
                    monitor.command("cont")
                    output["console"] = recover(uart, guest["nonce"], guest["challenges"], secret)
                    output["shutdown"] = monitor.natural()
                except (OSError, ValueError, KeyError, EOFError) as exc:
                    output["conductor_failure"] = type(exc).__name__
                    if qmp is not None:
                        try:
                            qmp.send(b'{"execute":"quit","id":"abort"}\n')
                        except OSError:
                            pass
                finally:
                    output["uart"] = bytes(uart.data).replace(secret, b"[REDACTED]") if uart is not None else b""
                    output["qmp"] = bytes(qmp.data) if qmp is not None else b""

        try:
            pid, _, group, session, ticks = owned["_stat"](child.pid)
            need(pid == group == session == child.pid, "Expected exclusive QEMU child and session")
            identity = {"pid": pid, "start_ticks": ticks,
                        "pid_namespace": Path(f"/proc/{pid}/ns/pid").stat().st_ino}
            conductor = threading.Thread(target=console_owner, daemon=True)
            guard = threading.Thread(target=pressure_guard, args=(stop, done, initial, output), daemon=True)
            conductor.start()
            guard.start()
        finally:
            running = conductor is not None and conductor.ident is not None
            retirement = owned["supervise"](child, cap=BUDGET if running else 8,
                                             retirement=15 if running else 4, grace=2, max_output=1 << 20)
            exited = time.monotonic_ns()
            done.set()
            for thread in (conductor, guard):
                if thread is not None and thread.ident is not None:
                    thread.join(timeout=4)
            need(not any(thread is not None and thread.is_alive() for thread in (conductor, guard)),
                 "Owned observer threads failed to retire")
        report = {"retirement": retirement, "qemu": identity, "started_ns": started, "exited_ns": exited,
                  "cancelled": stop.is_set(), "memory_final": memory_snapshot(), **output}
    return report


def validate_a(row, nonce):
    need(row.keys() == {"packet_sha256", "owner", "sealed"} and row["packet_sha256"] == PACKET_SHA,
         "Expected independent Lifetime A observation")
    after = handoff.owner(row["owner"])
    handoff.root(row["sealed"])
    need(after < row["sealed"]["at_ns"] < time.monotonic_ns()
         and row["owner"]["nonce"] != nonce
         and row["owner"]["host_boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
         "Lifetime A custody/time/boot identity differs")


def admitted(authority_path, authority_sha, now):
    value, _ = json_file(authority_path, authority_sha, cap=128 << 10)
    need(value.keys() == {"kind", "issuer", "approval_status", "nonce", "not_before", "not_after",
                          "a_observation", "tools", "packet_sha256", "guest_contract", "sources"}
         and value["kind"] == KIND and value["issuer"] == "Root" and value["approval_status"] == "UNAPPROVED"
         and value["packet_sha256"] == PACKET_SHA and NONCE.fullmatch(value["nonce"])
         and type(value["not_before"]) is type(value["not_after"]) is int
         and value["not_before"] <= now <= value["not_after"] - BUDGET
         and value["not_after"] - value["not_before"] <= 6 * 3600,
         "Fresh scoped recovery authority with full operation budget required")
    return value


def source_pins(source, auth):
    paths = {path.name: path for path in (HERE / "cold_actor.py", HERE / "common.py", HERE / "console.py",
                                         HERE / "handoff.py", HERE / "raw_ext4.py")}
    paths["owned_process.py"] = source / "scripts/integration/arm16k_perl5423_vm/frozen/owned_process.py"
    need(auth["sources"].keys() == paths.keys() and auth["tools"].keys() == TOOLS, "Selected source/tool set differs")
    for name, path in paths.items():
        read(path, auth["sources"][name], cap=256 << 10)
    for path, digest in auth["tools"].items():
        selected = Path(path)
        read(selected, digest, cap=64 << 20, links=(selected.stat().st_nlink,))
    return paths


def run(authority_path, authority_sha):
    boundary()
    source, inputs, sealed, output = BOUNDARY.values()
    authority_path = absolute(authority_path)
    need(authority_path == inputs / "authority.json" and SHA.fullmatch(authority_sha), "Exact authority path required")
    authority = admitted(authority_path, authority_sha, int(time.time()))
    nonce = authority["nonce"]
    paths = source_pins(source, authority)
    observation, a_pin = json_file(inputs / "a-observation.json", authority["a_observation"])
    validate_a(observation, nonce)
    guest, guest_pin = json_file(inputs / "binding.json", authority["guest_contract"])
    auth = read(inputs / "auth.sha512", cap=256)
    parse_contract(guest, nonce, auth)
    secret_path = inputs / "password"
    secret = read(secret_path, cap=100)
    need(re.fullmatch(rb"[A-Za-z0-9_-]{32,96}", secret)
         and stat.S_IMODE(secret_path.lstat().st_mode) == 0o400, "Expected a private bounded serial credential")
    packet = inputs / "packet"
    value, _ = json_file(packet / "PACKET.UNISSUED.json", PACKET_SHA)
    kernel = inputs / "Image"
    read(kernel, value["inherited_inputs"]["transaction_kernel"]["pin"])
    read(inputs / "config", value["inherited_inputs"]["transaction_config"]["pin"])

    initial = resources(output)
    dump(output / f"claim-{nonce}.json", {"nonce": nonce, "authority_sha256": authority_sha, "a_observation": a_pin})
    syncdir(output)
    out = output / "cold"
    out.mkdir(mode=0o700)
    report = {"status": "HOLD", "nonce": nonce, "authority_sha256": authority_sha, "a_observation": a_pin,
              "guest_contract": guest_pin, "result_uuid": guest["result_uuid"],
              "memory_initial": initial, "desktop": "NOT_RUN"}
    frozen = sealed / "candidate.raw"
    try:
        image = frozen.lstat()
        expected_image = {k: observation["sealed"][k] for k in ("bytes", "sha256")}
        need(image.st_size == ROOT_BYTES and stat.S_ISREG(image.st_mode) and image.st_nlink == 1
             and stat.S_IMODE(image.st_mode) == 0o400 and image.st_dev == out.stat().st_dev
             and (image.st_dev, image.st_ino) == tuple(observation["sealed"][k] for k in ("dev", "inode")),
             "Frozen candidate inode or read-only mode differs")
        clone = out / "root.raw"
        action(["/usr/bin/cp", "--reflink=always", "--sparse=auto", "--", str(frozen), str(clone)], timeout=90)
        clone.chmod(0o600)
        readback = run_path(str(paths["raw_ext4.py"]))
        tools = {name: authority["tools"][name] for name in ("/usr/bin/debugfs", "/usr/bin/e2fsck")}
        entry = readback["observe"](clone, packet, phase="candidate", packet_sha256=PACKET_SHA, tools=tools,
                                    expected_image=expected_image, repository=source)
        ref = entry["root"]
        need(ref["state_sha256"] == observation["sealed"]["state_sha256"] and image.st_ino != ref["inode"]
             and identity(frozen.lstat()) == identity(image), "Preboot root does not match the independently sealed candidate")
        clone_before = clone.lstat()
        dump(out / "entry.json", entry)
        stage_media(packet, source, out, guest, auth)
        argv = qemu_args(out, kernel, nonce, guest_pin["sha256"])
        dump(out / "argv.json", argv)
        owned = run_path(str(paths["owned_process.py"]))
        admitted(authority_path, authority_sha, int(time.time()))
        resources(output)
        need(identity(clone.lstat()) == identity(clone_before)
             and identity(frozen.lstat()) == identity(image), "Selected image changed before QEMU attach")
        result = run_vm(out, argv, guest, secret, initial, owned)
        write(out / "serial.redacted", result.pop("uart", b""))
        write(out / "qmp.ndjson", result.pop("qmp", b""))
        write(out / "qemu.log", result["retirement"].pop("output"))
        report.update(result)
        terminal = result["memory_final"]
        need(result["retirement"]["passed"] and "console" in result and "shutdown" in result
             and "conductor_failure" not in result and "guard" not in result and not result["cancelled"]
             and terminal["peak"] <= 5 * CAS and terminal["swap"] == 0
             and all(terminal["events"][key] == initial["events"][key]
                     for key in ("max", "oom", "oom_kill", "oom_group_kill")),
             "Serial recovery failed or did not retire naturally")
        need(result["console"]["boot_id"] != observation["owner"]["guest_boot"]
             and identity(frozen.lstat()) == identity(image), "Distinct cold boot or frozen-root custody differs")
        fsck = action(["/usr/bin/e2fsck", "-fn", str(out / "result.raw")], timeout=30)
        write(out / "result-fsck.log", fsck)
        report["status"] = "STOPPED_AWAITING_INDEPENDENT_READBACK"
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report["failure"] = {"category": type(exc).__name__, "detail": str(exc)[:512]}
    finally:
        # The input image contains a one-time password hash. The sealed packet,
        # contract and signature evidence are independently retained.
        (out / "inputs.raw").unlink(missing_ok=True)
        for name in ("serial.sock", "qmp.sock"):
            item = out / name
            if item.is_socket():
                item.unlink()
        dump(out / "actor.json", report)
        syncdir(out)
    return 0 if report["status"] == "STOPPED_AWAITING_INDEPENDENT_READBACK" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authority", type=Path, required=True)
    parser.add_argument("--authority-sha256", required=True)
    args = parser.parse_args()
    return run(args.authority, args.authority_sha256)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise SystemExit(f"Recovery actor refused: {exc}") from exc
