# SPDX-License-Identifier: MIT
"""Independently verify the stopped Documents-only Asahi629 commissioning result."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
from runpy import run_path
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import UUID


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
LANE = Path("scripts/integration/qt629_portal_fuse_probe")
A = SimpleNamespace(**run_path(str(REPO / "scripts/install/asahi629_trial/controller.py")))
C, T, G, O = A.C, A.T, A.G, A.O
CAPSULE = SimpleNamespace(**run_path(str(HERE / "capsule.py")))
READER = C.module(C.PERL / "frozen/independent_readback.py").Ext4Reader
RUNTIME = C.module(C.PERL / "runtime.py")
ACTOR = Path("/out/qt629")
CAP = 128 << 10
RECEIPT = "documents-portal.json"
RECEIPT_LIMIT = 4096
PRECEDING = {"bytes": 7685, "sha256": "fc727bb745bc16a917917b1e32a2aa3f7809e910ecc8db355562499361461ea3"}
PROTECTED = {"bytes": 88933, "sha256": "b4d84a4eacba5e57264bdaca91b68034e87cbd4d997975c55e1f2da3688218a7"}
CONTROL_BINDS = ("verified-candidate", "independent-readback-PASS.json", "assembly-only-receipt.json",
                 "independent-database-paths.txt", "independent-e2fsck.log")
DOCKER = Path.home() / "bin/docker"
DOCKER_SHA = "e966e0e6ea215b74fdbee17fbe7ed8bff15b65930bfc8e131652ceae4ed0210e"
need = T.need


def canonical(raw, label):
    row = T.decode(raw)
    need(type(row) is dict and T.encoded(row) == raw, "Expected canonical " + label)
    return row


def json_at(path, expected=None, *, digest=None, cap=CAP):
    raw = T.read(path, expected, cap=cap)
    pin = T.pin(raw)
    need(digest is None or pin["sha256"] == digest, "Externally selected digest differs: " + path.name)
    return canonical(raw, path.name), pin


def sealed_path(value):
    need(type(value) is str and str(Path(value)) == value, "Expected a canonical sealed path")
    return T.ordinary(Path(value))


def source_root(prep):
    root = sealed_path(prep["paths"]["source"])
    need(root.is_dir(), "Expected the sealed source directory")
    return root


def check_sources(prep):
    root = source_root(prep)
    for name, expected in prep["source"].items():
        leaf = Path(name)
        need(len(leaf.parts) > 1 and leaf.parts[0] == "scripts" and str(leaf) == name and ".." not in leaf.parts,
             "Unexpected reviewed source role")
        T.read(root / leaf, expected, cap=CAP, collect=False)


def load_validator(prep, plan, name):
    role = str(LANE / name)
    pin = prep["source"][role]
    need(plan["code"][role] == pin, "Receipt validator differs between reviewed source and guest plan")
    path = source_root(prep) / role
    raw = T.read(path, pin, cap=CAP)
    namespace = {"__file__": str(path)}
    exec(compile(raw, str(path), "exec"), namespace)
    return namespace


def selected(work, authority_path, authority_sha, prep_sha):
    need(work == work.parent / "live" and T.ordinary(work).is_dir()
         and authority_path == work.parent / "authority.ROOT.json", "Expected the selected live run and authority paths")
    authority, authority_pin = json_at(authority_path, digest=authority_sha)
    prep, prep_pin = json_at(work.parent / "PREPARATION.json", authority["preparation"], digest=prep_sha, cap=O.PLAN_LIMIT)
    nonce = prep["nonce"]
    need(authority["kind"] == "DOCUMENTS_PORTAL_ROOT_AUTHORITY_V1" and authority["issuer"] == "Root"
         and authority["nonce"] == nonce and type(nonce) is str and re.fullmatch(r"[0-9a-f]{32}", nonce)
         and prep["kind"] == "DOCUMENTS_PORTAL_PREPARATION_V1" and prep["authority"] is None,
         "Expected separately issued authority for the selected unissued preparation")
    plan, _ = json_at(work.parent / "guest-plan.json", prep["plan"], cap=O.PLAN_LIMIT)
    need(plan["nonce"] == nonce and plan["kind"] == G.BOOT and plan["manifest"] == prep["preview"]
         and T.pin(T.encoded(plan["media"])) == prep["preview"] and plan["documents_portal"]["kind"] == CAPSULE.KIND,
         "Selected Asahi629 guest plan, transport or Documents operation differs")
    pins = {name: dict(bytes=size, sha256=digest) for name, (size, digest) in CAPSULE.PINS.items()}
    need(prep["successor"] == pins and prep["preceding_authority"] == PRECEDING,
         "Selected FUSE successor or original Asahi629 provenance differs")
    previous, _ = json_at(Path(prep["paths"]["preceding_authority"]), PRECEDING)
    need(previous["nonce"] != nonce, "Documents invocation reused the predecessor nonce")
    T.read(Path(prep["paths"]["staging"]) / "manifest.json", prep["preview"], cap=O.PLAN_LIMIT, collect=False)
    receipt_path = str(LANE / "receipt.py")
    need(prep["source"].get(receipt_path) == plan["code"][receipt_path],
         "The shared Documents validator must appear in the reviewed host and guest source maps")
    check_sources(prep)
    for name in ("kernel", "config"):
        T.read(Path(prep["paths"]["successor_" + name]), pins[name], cap=pins[name]["bytes"], collect=False)
    return authority_pin, prep, prep_pin, plan


def expected_argv(prep, plan):
    nonce = prep["nonce"]
    partition = f"{int(nonce[:8], 16) or 1:08x}-01"
    base = C.qemu_argv(ACTOR, nonce, partition, prep["plan"]["sha256"], plan["code"]["asahi-guest.py"]["sha256"])
    digest = CAPSULE.argv_digest(base)
    argv = CAPSULE.derive(base, kind=CAPSULE.KIND, nonce=nonce, base_sha256=digest,
                          actor=CAPSULE.ACTOR, pins=CAPSULE.PINS)
    need(prep["base_qemu_sha256"] == digest and prep["qemu_sha256"] == CAPSULE.argv_digest(argv),
         "Prepared stock or successor argv digest differs from independent derivation")
    return argv, digest


def custody(terminal, invocation, live, scoped, *, nonce, authority, prep, argv,
            lane="documents", owner_pass="PASS_DOCUMENTS_OWNED_ACTOR"):
    digest = CAPSULE.argv_digest(argv)
    need(terminal["status"] == owner_pass and terminal["case"] == "live"
         and not {"failure", "cleanup_failure", "signals"} & terminal.keys()
         and terminal["nonce"] == nonce and terminal["authority"] == authority
         and terminal["preparation"] == prep and terminal["expected_argv_sha256"] == digest,
         "Expected terminal owner PASS for the selected live Documents command")
    need(invocation["case"] == "live" and invocation["nonce"] == nonce and invocation["authority"] == authority
         and invocation["preparation"] == prep and invocation["expected_qemu"] == argv,
         "Owned invocation differs from independently derived argv")
    container, systemd = terminal["container"], terminal["systemd"]
    cid, unit = container["id"], systemd["unit"]
    scope_group, actor_group = systemd["group"], live["actor_cgroup"]
    cgroup_root = f"/user.slice/user-{os.getuid()}.slice/"
    need(type(terminal["scope_exit"]) is type(terminal["attach_exit"]) is int
         and terminal["scope_exit"] == terminal["attach_exit"] == 0
         and all(group.startswith(cgroup_root) and ".." not in Path(group).parts
                 for group in (scope_group, actor_group))
         and scope_group.endswith("/" + unit) and actor_group.endswith("/docker-" + cid + ".scope")
         and re.fullmatch(r"[0-9a-f]{64}", cid)
         and container["name"] == f"caa-qt629-{lane}-live-{nonce}"
         and type(container["exit"]) is int and container["exit"] == 0 and container["oom_killed"] is False
         and unit == f"cachy-qt629-{lane}-live-{nonce}.scope"
         and re.fullmatch(r"[0-9a-f]{32}", systemd["invocation"]),
         "Expected the naturally exited owned container and exact scope")
    need(live["nonce"] == nonce and live["container_id"] == cid and live["systemd_invocation"] == systemd["invocation"]
         and live["argv"] == argv and live["argv_sha256"] == digest
         and all(type(live[key]) is int and live[key] > 0 for key in ("pid", "start_ticks", "observed_at_ns")),
         "Live host QEMU identity or argv differs")
    inner_samples = scoped["container_absence_at_ns"]
    samples = terminal["absence"]
    need(scoped["status"] == "ACTOR_STOPPED" and scoped["case"] == "live" and scoped["nonce"] == nonce
         and scoped["container"] == container and scoped["systemd"] == systemd and scoped["actor_cgroup"] == actor_group
         and scoped["live_argv"] == terminal["live_argv"] and type(scoped["attach_exit"]) is int
         and scoped["attach_exit"] == 0 and not {"failure", "cleanup_failure", "signals"} & scoped.keys()
         and type(inner_samples) is list and len(inner_samples) == 2
         and all(type(stamp) is int for stamp in inner_samples)
         and live["observed_at_ns"] < inner_samples[0] < inner_samples[1]
         and type(samples) is list and len(samples) == 2,
         "Expected exact scoped natural retirement and two ordered container observations")
    stamp = inner_samples[-1]
    for sample in samples:
        observed = sample["time_ns"]
        need(type(observed) is int and observed > stamp
             and sample == dict(time_ns=observed, scope=False, container=False, qemu=[])
             and sample["scope"] is sample["container"] is False,
             "Owned retirement observations are out of order or retained a resource")
        stamp = observed
    return unit, cid, scope_group, actor_group


def invocation_paths(invocation, work, prep, authority, authority_sha, *, actor="documents_actor", additional=None):
    paths = prep["paths"]
    roles = invocation["roles"]
    expected = {
        "/out": [str(work / "actor"), True],
        "/src": [paths["source"], False],
        "/inputs/staging": [paths["staging"], False],
        "/inputs/seed/seed-root.img": [paths["seed"], False],
        "/inputs/control-boot": [paths["control_boot"], False],
        "/inputs/preparation.json": [str(work.parent / "PREPARATION.json"), False],
        "/inputs/guest-plan.json": [str(work.parent / "guest-plan.json"), False],
        "/inputs/authority.json": [str(authority), False],
        "/inputs/preceding-authority.json": [paths["preceding_authority"], False],
        "/inputs/successor/Image": [paths["successor_kernel"], False],
        "/inputs/successor/config": [paths["successor_config"], False],
    }
    for role, target, leaves in (("control", "control", CONTROL_BINDS),
                                 ("transaction_kernel", "transaction-kernel", ("Image", "config"))):
        expected.update({f"/inputs/{target}/{leaf}": [str(Path(paths[role]) / leaf), False] for leaf in leaves})
    if additional is not None:
        expected.update(additional)
    argv = ["-I", "-B", f"/src/scripts/integration/qt629_portal_fuse_probe/{actor}.py", "live", authority_sha]
    need(invocation["actor_args"] == argv and roles == expected
         and all(type(pair) is list and len(pair) == 2 and pair[1] is (dest == "/out") for dest, pair in roles.items()),
         "Invoked actor command or exact bind roster differs")


def independent_absence(unit, cid, scope_group, actor_group, nonce, *, lane="documents"):
    runtime = f"/run/user/{os.getuid()}"
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(Path.home()), "XDG_RUNTIME_DIR": runtime,
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + runtime + "/bus"}

    def observe(argv):
        result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True)
        need(not result.stderr, "Independent retirement query returned a diagnostic")
        return result.stdout

    scope = subprocess.run(["/usr/bin/systemctl", "--user", "show", "--property=LoadState,ActiveState,ControlGroup", unit],
                           env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    need(scope.returncode in (0, 1) and not scope.stderr
         and set(scope.stdout.splitlines()) == {b"LoadState=not-found", b"ActiveState=inactive", b"ControlGroup="},
         "Owned scope is still present or could not be independently observed")
    need(all(not (Path("/sys/fs/cgroup") / group.lstrip("/")).exists() for group in (scope_group, actor_group)),
         "Owned scope or container cgroup is still present")
    prefix = [str(DOCKER), "--host", "unix://" + runtime + "/docker.sock",
              "container", "ls", "--all", "--no-trunc", "--format", "{{.ID}}"]
    for criterion in ("id=" + cid, f"name=^/caa-qt629-{lane}-live-{nonce}$"):
        need(not observe([*prefix, "--filter", criterion]).strip(), "Owned container is still present")
    needle = ("overlay583-" + nonce).encode()
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            with (proc / "cmdline").open("rb") as stream:
                args = stream.read(8192).split(b"\0")
        except (FileNotFoundError, ProcessLookupError):
            continue
        need(args[0].rsplit(b"/", 1)[-1] != b"qemu-system-aarch64" or needle not in args,
             "Exact owned QEMU is still present")


def read_ext4(path, pin, nonce, output, *, reader=READER, leaf=RECEIPT, limit=RECEIPT_LIMIT):
    need(pin["bytes"] == C.RESULT_SIZE, "Expected the exact Asahi629 raw result geometry")
    identity = T.identity(path.lstat())
    T.read(path, pin, cap=C.RESULT_SIZE, collect=False)
    expected_uuid = str(UUID(bytes=sha256((nonce + ":OV583_RESULT").encode("ascii")).digest()[:16]))
    directories = {".", "lost+found", "evidence"}
    required = G.NAMES | {leaf}
    allowed = required | set(G.GENERATED.values())
    with reader(path, max_nodes=64, max_file_bytes=G.INITRAMFS_LIMIT) as disk:
        need(disk.uuid == expected_uuid and T.identity(os.fstat(disk.fd)) == identity,
             "Stopped ext4 UUID or descriptor differs from the selected result")
        nodes = disk.inventory()["nodes"]
        need(directories <= nodes.keys() and all(nodes[name]["type"] == "directory" and
             nodes[name]["uid"] == nodes[name]["gid"] == 0 and not nodes[name]["xattrs"] for name in directories),
             "Unexpected result-disk directory identity")
        files = {name.removeprefix("evidence/"): nodes[name] for name in nodes.keys() - directories
                 if name.startswith("evidence/")}
        need(len(files) == len(nodes) - len(directories) and required <= files.keys() <= allowed
             and sum(row["size"] for row in files.values()) <= 32 << 20,
             "Expected the complete bounded Asahi629 and Documents ext4 evidence namespace")
        for name, row in files.items():
            cap = limit if name == leaf else G.evidence_limit(name)
            need(row["type"] == "file" and row["uid"] == row["gid"] == 0 and row["mode"] == 0o600
                 and row["links"] == 1 and not row["xattrs"] and row["size"] <= cap,
                 "Unexpected raw result member identity: " + name)
            fields, raw = disk.inode(row["inode"])
            body = b"".join(disk.chunks(fields, raw))
            need(fields | {"sha256": row["sha256"]} == row
                 and T.pin(body) == dict(bytes=row["size"], sha256=row["sha256"]),
                 "Raw result member changed during independent readback: " + name)
            with (output / name).open("xb") as stream:
                stream.write(body)
        need(T.identity(os.fstat(disk.fd)) == T.identity(path.lstat()) == identity,
             "Stopped result disk changed during readback")


def guest_result(output, plan, uart, validate, *, leaf=RECEIPT, limit=RECEIPT_LIMIT,
                 field="documents_portal", prefix="DOCUMENTS_PORTAL"):
    nonce = plan["nonce"]
    reviewed = A.review(output, plan, held=False)
    need(reviewed["phase"] is None, "Expected a complete Asahi629 transaction")
    raw = T.read(output / leaf, reviewed[field], cap=limit)
    result = validate(canonical(raw, leaf), nonce)
    tag = (prefix + " ").encode("ascii")
    marker = tag + f"{nonce} PASS {T.pin(raw)['sha256']}".encode("ascii")
    lines = uart.splitlines()
    need([line for line in lines if line.startswith(tag)] == [marker],
         "Missing, repeated or changed portal receipt in UART")
    C.serial_pass(uart, nonce, lifecycle=False)
    need(lines.index(marker) < lines.index(f"OVERLAY583 {nonce} PASS 16384".encode()),
         "Portal receipt appeared after the guest terminal marker")

    lock = T.read(output / "rollback.lock", O.lock_ref("rollback.lock"), cap=64 << 10)
    packages = T.canonical_lock(lock, 629)
    state, _ = json_at(output / "platform-state.json", reviewed["platform_state"], cap=2 << 20)
    need(set(state) == set(G.SHOW) and all(len(snapshot) == 362 and T.pin(T.encoded(snapshot)) == PROTECTED
                                            for snapshot in state.values()),
         "Asahi629 protected-platform snapshot differs from the 362-entry reference")
    return reviewed, result, len(packages)


def qemu_result(qemu, reported, argv):
    need(type(qemu["exit"]) is int and RUNTIME.natural(qemu) and qemu["argv"] == argv
         and qemu["command_cancelled"] == []
         and all(qemu[key] is False for key in ("command_timed_out", "original_budget_overrun", "emergency_retirement"))
         and all(key in qemu and qemu[key] == value for key, value in reported.items()),
         "Exact QEMU argv and natural process-group retirement required")


def verify(work, authority_path, authority_sha, prep_sha, terminal_sha):
    authority, prep, prep_pin, plan = selected(work, authority_path, authority_sha, prep_sha)
    nonce = prep["nonce"]
    argv, base_digest = expected_argv(prep, plan)
    terminal, terminal_pin = json_at(work / "owner-terminal.json", digest=terminal_sha)
    invocation, _ = json_at(work / "invocation.json", terminal["invocation"])
    live, _ = json_at(work / "LIVE-QEMU-ARGV.json", terminal["live_argv"])
    scoped, _ = json_at(work / "scoped.json", terminal["scoped"])
    owner = custody(terminal, invocation, live, scoped, nonce=nonce, authority=authority, prep=prep_pin, argv=argv)
    invocation_paths(invocation, work, prep, authority_path, authority_sha)
    need(T.read(DOCKER, cap=64 << 20, collect=False)["sha256"] == DOCKER_SHA,
         "Selected rootless Docker client differs")
    independent_absence(*owner, nonce)
    time.sleep(.2)
    independent_absence(*owner, nonce)

    actor = work / "actor/qt629"
    pins = terminal["raw"]
    need(pins.keys() == {"result", "qemu", "uart"}, "Unexpected owned raw evidence roles")
    qemu, _ = json_at(actor / "qemu.json", pins["qemu"])
    qemu_result(qemu, terminal["qemu"], argv)
    uart = T.read(actor / "qemu.stdout", pins["uart"], cap=1 << 20)
    report, report_pin = json_at(actor / "report.json", terminal["actor_report"], cap=O.PLAN_LIMIT)
    need(report["nonce"] == nonce and report["authority_sha256"] == authority_sha
         and report["status"] == report["transaction_status"] == G.PASS and report["originals_verified"] is True
         and report["base_qemu_sha256"] == base_digest and report["documents_successor"] == prep["successor"]
         and report["qemu"] == pins["qemu"] and report["serial"] == pins["uart"] and report["result_disk"] == pins["result"]
         and report["cleanup"]["qemu_absent_twice"] is True and report["cleanup"]["disposable_media_absent"] is True
         and not any(report.get(key) for key in ("failure", "cleanup_failure", "signals")),
         "Actor report differs from the selected stopped run")
    namespace = load_validator(prep, plan, "receipt.py")
    need(namespace["LEAF"] == RECEIPT and namespace["LIMIT"] == RECEIPT_LIMIT,
         "Documents validator export contract differs")
    validate = namespace["validate"]
    with TemporaryDirectory(prefix="asahi629-documents-readback-") as directory:
        output = Path(directory)
        read_ext4(actor / "result.raw", pins["result"], nonce, output)
        reviewed, documents, package_count = guest_result(output, plan, uart, validate)
    need(report["files"] == reviewed["files"] and report["documents_portal"] == reviewed["documents_portal"],
         "Actor evidence summary differs from independent raw stopped readback")
    return dict(status="PASS_INDEPENDENT_STOPPED_DOCUMENTS_COMMISSIONING", nonce=nonce, authority=authority,
                preparation=prep_pin, owner_terminal=terminal_pin, actor_report=report_pin,
                raw=pins, live_argv=terminal["live_argv"], argv_sha256=CAPSULE.argv_digest(argv),
                restored_packages=package_count, restored_inventory=O.lock_ref("rollback.lock"),
                protected_entries=362, protected_platform=PROTECTED, scope_container_qemu_absent_twice=True,
                guest_documents=documents, guest_documents_pin=reviewed["documents_portal"],
                screencast="NOT RUN", physical_m2="NOT RUN")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", required=True, type=Path)
    parser.add_argument("--authority", required=True, type=Path)
    for role in ("authority", "preparation", "owner-terminal"):
        parser.add_argument("--" + role + "-sha256", required=True)
    args = parser.parse_args()
    try:
        result = verify(args.live, args.authority, args.authority_sha256, args.preparation_sha256,
                        args.owner_terminal_sha256)
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as error:
        parser.exit(1, "Independent Documents readback held: " + str(error)[:512] + "\n")
    sys.stdout.buffer.write(T.encoded(result))


if __name__ == "__main__":
    main()
