#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cap-zero rootless-container actor for one admitted Asahi629 service guest."""

import argparse
from contextlib import ExitStack, contextmanager, suppress
import os
from pathlib import Path
from runpy import run_path
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "service_owner_plan.py")))
P, R, C, need = A.P, A.R, A.C, A.need
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
EVENTS = ("max", "oom", "oom_kill", "oom_group_kill")
IDENTITY_INTERVAL = A.IDENTITY_INTERVAL_NS / 1e9
IDENTITY_TIMEOUT = 4
ARGV_LIMIT = 16 << 10
BOOTSTRAP = {
    "asahi629-desktop-services.py": ("/usr/local/libexec/asahi629-desktop-services.py", 0o500),
    "asahi629-glib-desktop-services.service": ("/etc/systemd/system/asahi629-glib-desktop-services.service", 0o644),
}
LINK = "/etc/systemd/system/multi-user.target.wants/asahi629-glib-desktop-services.service"
TARGET = "../asahi629-glib-desktop-services.service"


def container_boundary():
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    readonly = lambda path: bool(os.statvfs(path).f_flag & os.ST_RDONLY)
    need(sys.flags.isolated and sys.dont_write_bytecode and os.getuid() == os.geteuid() == 0
         and os.environ.get("CACHY_ASAHI629_DESKTOP_ACTOR") == "1" and Path("/.dockerenv").is_file()
         and all(int(status[key], 16) == 0 for key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
         and status["NoNewPrivs"].strip() == "1" and {name for _, name in socket.if_nameindex()} == {"lo"}
         and not Path("/dev/kvm").exists() and readonly("/") and not readonly("/out")
         and all(readonly(path) for path in ("/src", "/stage", "/references", "/packet", "/kernel", "/sealed",
                                            "/plan.json", "/authority.json"))
         and str(HERE) == "/src/" + A.LANE.rstrip("/"), "Expected isolated offline rootless desktop actor")


def command(argv, timeout):
    # Only the pinned filesystem/clone tools use this path. QEMU uses the owned
    # bounded process supervisor, and debugfs reads use its existing fd reader.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        child = subprocess.run(argv, env=ENV, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                               timeout=timeout, check=False)
        stdout.seek(0)
        stderr.seek(0)
        body, errors = stdout.read((128 << 10) + 1), stderr.read((32 << 10) + 1)
    need(child.returncode == 0 and len(body) <= 128 << 10 and len(errors) <= 32 << 10,
         f"{Path(argv[0]).name} failed: {errors[:256]!r}")
    return body, errors


def fsck(image):
    return command(["/usr/bin/e2fsck", "-fn", str(image)], 40)


def filesystem(image, uuid, size, tree=None):
    need(size in (P.INPUT_BYTES, P.RESULT_BYTES), "Unexpected service media size")
    with image.open("xb") as stream:
        stream.truncate(size)
    opts = ["/usr/bin/mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-m", "0",
            "-O", "^orphan_file", "-E", "root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0", "-U", uuid]
    if tree is not None:
        opts += ["-d", str(tree)]
    command([*opts, str(image)], 30)
    fsck(image)


@contextmanager
def tree_reader(image, tree, capture):
    with ExitStack() as hold:
        image_fd = os.open(image, FLAGS)
        hold.callback(os.close, image_fd)
        tool_fd = os.open("/usr/bin/debugfs", FLAGS)
        hold.callback(os.close, tool_fd)
        deadline = time.monotonic() + 40
        yield tree(lambda query, limit: capture.command(C, tool_fd, image_fd, query, limit, deadline))


def owned_directory(tree, path, *, optional=False):
    row, _ = tree.path(path, optional=optional, owner=True)
    need(row is None or stat.S_ISDIR(row[1]) and row[2:4] == (0, 0) and not row[1] & 0o022,
         "Bootstrap ancestor is not a safe root-owned directory")
    return row


def bootstrap_plan(tree):
    missing = owned_directory(tree, "usr/local/libexec", optional=True) is None
    owned_directory(tree, "etc/systemd/system")
    owned_directory(tree, "etc/systemd/system/multi-user.target.wants")
    targets = [dst for name, (dst, _mode) in BOOTSTRAP.items() if not missing or name.endswith(".service")] + [LINK]
    for dst in targets:
        need(tree.path(dst[1:], owner=True, optional=True)[0] is None, "Clone bootstrap destination already exists")
    return missing


def bootstrap_commands(media, create_libexec):
    lines = ["mkdir /usr/local/libexec"] if create_libexec else []
    for name, (dst, mode) in BOOTSTRAP.items():
        path = A.absolute(media / name)
        need(not any(char.isspace() for char in str(path)) and '"' not in str(path) and '\\' not in str(path),
             "Unsafe debugfs bootstrap operand")
        lines += [f"write {path} {dst}", f"set_inode_field {dst} mode 0{stat.S_IFREG | mode:o}",
                  f"set_inode_field {dst} uid 0", f"set_inode_field {dst} gid 0"]
    lines += [f"symlink {LINK} {TARGET}"]
    return ("\n".join(lines) + "\n").encode("ascii")


def provision(clone, staged, entry, reader, capture, work):
    units = entry["clone_only"]
    need(units == {"install": {"clone-bootstrap/" + name: {"path": dst, "mode": f"{mode:04o}", "uid": 0, "gid": 0}
                               for name, (dst, mode) in BOOTSTRAP.items()},
                   "enable": {"path": LINK, "target": TARGET}}, "Selected clone bootstrap install paths differ")
    with tree_reader(clone, reader["Tree"], capture) as tree:
        make_libexec = bootstrap_plan(tree)
    commands = work / "bootstrap.debugfs"
    A.dump(commands, bootstrap_commands(staged, make_libexec))
    _stdout, errors = command(["/usr/bin/debugfs", "-w", "-f", str(commands), str(clone)], 30)
    need(errors.count(b"\n") == 1 and errors.startswith(b"debugfs "), "Bootstrap debugfs reported an error")
    with tree_reader(clone, reader["Tree"], capture) as tree:
        owned_directory(tree, "usr/local/libexec")
        for name, (dst, mode) in BOOTSTRAP.items():
            row, _ = tree.path(dst[1:], owner=True)
            ref = entry["files"]["clone-bootstrap/" + name]
            attrs, _ = tree.details(row)
            need(attrs == {"mode": mode, "uid": 0, "gid": 0, "links": 1}
                 and C.pin(tree.ordinary(row, ref["bytes"])) == ref, "Clone bootstrap inode or bytes differ")
        row, _ = tree.path(LINK[1:], owner=True)
        attrs, detail = tree.details(row)
        need(stat.S_ISLNK(row[1]) and attrs == {"mode": 0o777, "uid": 0, "gid": 0, "links": 1}
             and tree.symlink(row, detail) == TARGET, "Clone bootstrap enable link differs")
    fsck(clone)
    return {"commands": C.pin(commands.read_bytes()), "verified": True}


def media_inventory(reader, image, row, files):
    node = image.lstat()
    need(stat.S_ISREG(node.st_mode) and node.st_size == row["bytes"] and node.st_nlink == 1,
         "Selected small image has wrong inode or size")
    names = {name for name in files}
    directories = {str(part) for name in names for part in Path(name).parents if part != Path(".")}
    directories |= {".", "lost+found"}
    with reader(image, max_nodes=48, max_file_bytes=128 << 10) as disk:
        need(disk.uuid == row["uuid"] and not disk.incompat & 4 and disk.read(1024, 1024)[58:60] == b"\x01\x00",
             "Wrong clean filesystem or selected small media UUID")
        nodes = disk.inventory()["nodes"]
        need(set(nodes) == names | directories, "Wrong selected small image inode set")
        for name in directories:
            item = nodes[name]
            need(item["type"] == "directory" and item["uid"] == item["gid"] == 0
                 and (name == "lost+found" or item["mode"] == 0o755), "Unsafe selected image directory")
        for name, content in files.items():
            item = nodes[name]
            need(item["type"] == "file" and item["uid"] == item["gid"] == 0 and item["links"] == 1
                 and item["mode"] == 0o444 and {"bytes": item["size"], "sha256": item["sha256"]} == C.pin(content),
                 "Wrong selected image input bytes or permissions")


def stage_media(work, selected):
    with tempfile.TemporaryDirectory(prefix=".input-", dir=work) as folder:
        tree = Path(folder)
        tree.chmod(0o755)
        for name, raw in selected.stage.items():
            dst = tree / A.leaf(name)
            dst.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            A.dump(dst, raw)
            dst.chmod(0o444)
        row = A.media_profile(selected.entry)
        filesystem(work / "inputs.raw", row["input"]["uuid"], row["input"]["bytes"], tree)
    (work / "inputs.raw").chmod(0o400)
    filesystem(work / "result.raw", row["result"]["uuid"], row["result"]["bytes"])
    (work / "result.raw").chmod(0o600)
    reader = R.load_exact(R.RESULT_READER, R.RESULT_READER_SHA)["Ext4Reader"]
    media_inventory(reader, work / "inputs.raw", row["input"], selected.stage)
    media_inventory(reader, work / "result.raw", row["result"], {})


def inode(path):
    node = path.stat()
    return {"dev": node.st_dev, "inode": node.st_ino}


def check_child(pid, stat_proc, start_ticks, proof):
    terminal = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if terminal is not None:
        proof["terminal"] = {"code": terminal.si_code, "status": terminal.si_status}
        raise ValueError("Owned QEMU exited before cont")
    observed, state, group, session, ticks = stat_proc(pid)
    need((observed, group, session, ticks) == (pid, pid, pid, start_ticks) and state not in (b"Z", b"X", b"x"),
         "Owned QEMU session identity changed before cont")


def sample_identity(pid, stat_proc, expected, proof):
    check_child(pid, stat_proc, proof["start_ticks"], proof)
    proc = Path("/proc") / str(pid)
    with (proc / "cmdline").open("rb", buffering=0) as stream:
        before = after = None
        with suppress(FileNotFoundError):
            before = inode(proc / "exe")
        raw = stream.read(ARGV_LIMIT + 1)
        with suppress(FileNotFoundError):
            after = inode(proc / "exe")
    check_child(pid, stat_proc, proof["start_ticks"], proof)
    observed = {"at_ns": time.monotonic_ns(), "executable": before if before == after else None,
                "argv": C.pin(raw), "truncated": len(raw) > ARGV_LIMIT}
    proof["last"] = observed
    matched = observed["executable"] == proof["executable"] and raw == expected
    if not matched:
        offset = next((i for i, pair in enumerate(zip(raw, expected)) if pair[0] != pair[1]),
                      min(len(raw), len(expected))) if raw != expected else None
        mismatch = observed | {"argv_first_difference": offset, "argv_prefix_hex": raw[:4096].hex()}
        proof.setdefault("first_unmatched", mismatch)
        proof["last_unmatched"] = mismatch
    return matched


def capture_identity(pid, stat_proc, expected, proof, stop, deadline):
    # Popen can return while procfs still exposes the exec transition.
    first = None
    while not stop.is_set() and time.monotonic() < deadline:
        if sample_identity(pid, stat_proc, expected, proof):
            sample = proof["last"]
            if first is not None and sample["at_ns"] - first["at_ns"] >= A.IDENTITY_INTERVAL_NS:
                need(not stop.is_set() and time.monotonic() < deadline, "QEMU identity observation expired or cancelled")
                proof["stable"] = [first, sample]
                return
            if first is None:
                first = sample
        else:
            first = None
        stop.wait(min(IDENTITY_INTERVAL, max(0, deadline - time.monotonic())))
    need(not stop.is_set(), "Cancelled during QEMU identity observation")
    raise ValueError("Effective QEMU executable or argv did not match the selection before deadline")


def monitor(work, child, cold, outcome, stop, deadline, stat_proc, expected):
    qmp = uart = None
    with ExitStack() as links:
        try:
            sock = links.enter_context(cold["connect"](work / "qmp.sock", child.pid, min(deadline, time.monotonic() + 12)))
            qmp = cold["Stream"](sock, deadline, 256 << 10, stop=stop)
            broker = cold["Qmp"](qmp)
            broker.command("qmp_capabilities")
            sock = links.enter_context(cold["connect"](work / "serial.sock", child.pid, min(deadline, time.monotonic() + 12)))
            uart = cold["Stream"](sock, deadline, 256 << 10, stop=stop)
            proof = outcome["qemu_identity"]
            need(not stop.is_set() and sample_identity(child.pid, stat_proc, expected, proof) and not stop.is_set(),
                 "Effective QEMU identity changed before cont")
            proof["cont_requested_ns"] = time.monotonic_ns()
            broker.command("cont")
            while uart.receive():
                need(P.KIND.encode() + b" HOLD " not in uart.data and b"Kernel panic - not syncing:" not in uart.data,
                     "Selected guest refused or panicked")
            outcome["shutdown"] = broker.natural()
        except (OSError, ValueError, TypeError, KeyError, EOFError) as error:
            stop.set()
            outcome["monitor_failure"] = str(error)[:300]
            if qmp is not None:
                try:
                    qmp.send(b'{"execute":"quit","id":"abort"}\n')
                except OSError:
                    pass
        finally:
            outcome["uart"] = bytes(uart.data) if uart is not None else b""
            outcome["qmp"] = bytes(qmp.data) if qmp is not None else b""


def owned_vm(work, args, cold, initial, owned):
    outcome = {}
    stop, done = threading.Event(), threading.Event()
    deadline = time.monotonic() + A.PROBE - 25
    expected = A.argv_bytes(args)
    need(len(expected) <= ARGV_LIMIT, "Selected QEMU argv exceeds observation limit")
    proof = {"expected_argv": C.pin(expected), "executable": inode(Path(args[0]))}
    outcome["qemu_identity"] = proof
    owned["prepare"]()
    with ExitStack() as hold:
        for signum in (signal.SIGINT, signal.SIGTERM):
            old = signal.signal(signum, lambda *_: stop.set())
            hold.callback(signal.signal, signum, old)
        need(not stop.is_set(), "Cancellation before paused QEMU")
        started = time.monotonic_ns()
        child = subprocess.Popen(args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        threads = []
        try:
            pid, _, group, session, ticks = owned["_stat"](child.pid)
            need(pid == child.pid == group == session, "Expected owned QEMU session leader")
            proof["start_ticks"] = ticks
            capture_identity(pid, owned["_stat"], expected, proof, stop, time.monotonic() + IDENTITY_TIMEOUT)
            outcome["qemu"] = {"pid": pid, "start_ticks": ticks, "pid_namespace": Path(f"/proc/{pid}/ns/pid").stat().st_ino}
            for target, argv in ((monitor, (work, child, cold, outcome, stop, deadline, owned["_stat"], expected)),
                                 (cold["pressure_guard"], (stop, done, initial, outcome))):
                thread = threading.Thread(target=target, args=argv, daemon=True)
                thread.start()
                threads.append(thread)
        except (OSError, ValueError) as error:
            outcome["identity_failure"] = str(error)[:300]
        finally:
            outcome["retirement"] = owned["supervise"](child, cap=A.PROBE if threads else 8,
                                                        retirement=15 if threads else 4, grace=2, max_output=1 << 20)
            outcome["qemu_exited_ns"] = time.monotonic_ns()
            done.set()
            for thread in threads:
                thread.join(timeout=4)
            need(not any(thread.is_alive() for thread in threads), "Owned desktop observers did not retire")
    return outcome | {"started_ns": started, "cancelled": stop.is_set()}


def extract_boot(uart, nonce, binding):
    lines = [line.split() for line in uart.splitlines() if line.startswith(P.KIND.encode() + b" ")]
    need(len(lines) == 1 and len(lines[0]) == 6 and lines[0][:3] == [P.KIND.encode(), b"PASS", nonce.encode()]
         and lines[0][4] == C.pin(binding)["sha256"].encode(), "Missing or stale nonce-bound desktop UART marker")
    boot = lines[0][3].decode("ascii")
    need(C.matches(boot, r"[0-9a-f-]{36}"), "Invalid desktop UART boot identity")
    return boot


def actor(plan_sha, authority_sha):
    container_boundary()
    plan, selected_pin = A.records("/plan.json", plan_sha)
    authority, _ = A.records("/authority.json", authority_sha, 16 << 10)
    def admission(remaining=A.BUDGET):
        A.grant(authority, plan, selected_pin, A.boot_id(), int(time.time()), remaining=remaining)
    admission()
    chosen = A.verify(plan, Path("/out"), actor=True)
    reference = chosen.paths["references"]
    cold = run_path(str(reference / "cold_actor.py"))
    initial = cold["resources"](Path("/out"))
    need(list(Path("/out").iterdir()) == [], "Expected empty actor output")
    A.dump(Path("/out/claim.json"), {"nonce": plan["nonce"], "plan": selected_pin, "authority": authority_sha})
    work = A.ROOT_LIVE
    work.mkdir(mode=0o700)
    report = {"status": "HOLD", "nonce": plan["nonce"], "plan": selected_pin, "authority": authority_sha,
              "argv": plan["qemu"], "binding": C.pin(chosen.binding)}
    frozen = chosen.paths["sealed"] / A.ROOT_SEALED
    try:
        clone = work / "root.raw"
        command(["/usr/bin/cp", "--reflink=always", "--sparse=auto", "--", str(frozen), str(clone)], 90)
        clone.chmod(0o600)
        boot = chosen.entry["retained_root"]["record"]
        image = clone.lstat()
        need(image.st_dev == boot["dev"] and image.st_ino != boot["inode"] and image.st_nlink == 1
             and image.st_size == A.ROOT and R.same_seal(frozen, boot) == chosen.seal_identity,
             "Desktop reflink did not produce a separate exact-sized inode")
        reader = run_path(str(reference / "raw_ext4.py"))
        tools = {f"/usr/bin/{tool}": plan["tools"]["actor"][f"/usr/bin/{tool}"] for tool in ("debugfs", "e2fsck")}
        packet, repo = chosen.paths["packet"], chosen.paths["source"]
        entry = reader["observe"](clone, packet, phase="candidate", packet_sha256=plan["inputs"]["packet"]["sha256"],
                                  tools=tools, repository=repo, expected_image={k: boot[k] for k in ("bytes", "sha256")})
        binding = P.canonical(chosen.binding)
        R.root_candidate(entry, boot, chosen.selection, binding, chosen.a["state"])
        need((entry["root"]["dev"], entry["root"]["inode"]) == (image.st_dev, image.st_ino),
             "Independent clone entry identified another inode")
        report["entry_root"] = A.dump(work / "entry.json", entry)
        _expect, capture = reader["selection"](packet, plan["inputs"]["packet"]["sha256"], "candidate", repo)
        report["bootstrap"] = provision(clone, chosen.paths["stage"] / "clone-bootstrap", chosen.entry, reader, capture, work)
        stage_media(work, chosen)
        A.dump(work / "argv.json", chosen.argv)
        admission(A.PROBE + 140)
        cold["resources"](Path("/out"))
        after = clone.lstat()
        need((after.st_dev, after.st_ino, after.st_nlink, after.st_size) == (image.st_dev, image.st_ino, 1, A.ROOT)
             and R.same_seal(frozen, boot) == chosen.seal_identity, "Root inode changed before launch")
        stable = dict(mode=after.st_mode, inode=after.st_ino, dev=after.st_dev, size=after.st_size)
        report["clone"] = stable
        owned = run_path(str(repo / "scripts/integration/arm16k_perl5423_vm/frozen/owned_process.py"))
        state = owned_vm(work, chosen.argv, cold, initial, owned)
        uart, qmp = (state.pop(name, b"") for name in ("uart", "qmp"))
        report["uart"] = A.dump(work / "uart.log", uart)
        report["qmp"] = A.dump(work / "qmp.ndjson", qmp)
        report["qemu_log"] = A.dump(work / "qemu.log", state["retirement"].pop("output"))
        report.update(state)
        need("identity_failure" not in state, state.get("identity_failure"))
        term, memory = state["retirement"], cold["memory_snapshot"]()
        need(term["passed"] is True and term["group_census"] == "EMPTY_TWICE" and term["exit"] == 0
             and term["output_complete"] is True and not term["signals"] and not state["cancelled"]
             and "monitor_failure" not in state and "guard" not in state and "shutdown" in state
             and memory["swap"] == 0 and memory["peak"] <= 5 * A.GIB
             and all(memory["events"][key] == initial["events"][key] for key in EVENTS),
             "Desktop VM failed, needed intervention, or crossed its resource boundary")
        fsck(work / "result.raw")
        ref, _node = R.hash_result(work / "result.raw")
        result_uuid = chosen.entry["media"]["result"]["uuid"]
        files = R.result_files(work / "result.raw", result_uuid, ref)
        boot_id = extract_boot(uart, plan["nonce"], chosen.binding)
        owner = {"boot_id": boot_id, "result_uuid": result_uuid, "result": ref, "uart": report["uart"], "qmp": report["qmp"]}
        R.join(files, chosen.selection, chosen.binding, owner, uart, qmp, C.candidate(chosen.stage["candidate.lock"]))
        need(R.same_seal(frozen, boot) == chosen.seal_identity, "Frozen A stat identity changed")
        report.update(status="STOPPED_SERVICE_ACTOR", guest_boot=boot_id, result_uuid=result_uuid,
                      result=ref, memory=memory)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        report["failure"] = str(error)[:400]
    finally:
        A.dump(Path("/out/actor.json"), report)
    return 0 if report["status"] == "STOPPED_SERVICE_ACTOR" else 1


def main():
    def stop(_signum, _frame):
        # Container PID 1 must acknowledge cancellation during offline setup as
        # well as while the QEMU owner has its own stop-event handler installed.
        raise InterruptedError("Desktop actor cancelled")

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--authority-sha256", required=True)
    args = parser.parse_args()
    return actor(args.plan_sha256, args.authority_sha256)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Desktop actor HOLD: {error}") from error
