#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stage, verify, and read one separately issued sequential Asahi629 actor."""

import argparse
from hashlib import sha256
from pathlib import Path
from runpy import run_path
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from uuid import NAMESPACE_OID, uuid5

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
S = run_path(str(HERE / "stage.py"))
T, O = S["T"], S["O"]
SOURCE = "scripts/install/asahi629_addon/"
VM = "scripts/integration/arm16k_perl5423_vm/"
ACTOR_IMAGE = "sha256:52958d534193d739aeb6d3c9239ed31b97f8fb357a618e14391293068b28cd2a"
ORDER = ("topmem", "fish-bang-bang")
MIB = 1 << 20
GIB = 1 << 30
INPUT_SIZE, RESULT_SIZE = 16 * MIB, 64 * MIB
ROOT_SIZE = 16 * GIB
PACKET = "actor-packet.UNISSUED.json"
AUTHORITY = "authority.UNISSUED.json"
DURATION = 900
SLOT_SECONDS = 2400
BOOTSTRAP = "/usr/lib/cachy-asahi-addon-init"
USR_MTIME = b"mtime: 0x6b0f0c07:5f5e1000"
USR_MTIME_NS = int("6b0f0c07", 16) * 10**9 + (int("5f5e1000", 16) >> 2)
BASE_DB = (1926, 11711845, "0481858d6bbf91266f94b9b766c935d56a872d11fc36b1023dfc755b5d6cc9fd")
SIGNING = S["pin"](16874, "3c596f40958e7af3e406b1bbb43f563ec86725f58765a188b98ee09fba28d259")
KERNEL = S["pin"](9019400, "36066ded2f5721fd9bb257cebb2e4cb32084f45c3717f4d7a45430fe3cdcc494")
PREDECESSOR = {
    "restored-b-observation.json": ("restored/b-observation.json", S["pin"](
        2227, "892a71f1a6e06ff7b3d9db089cbb8d55e2571bd7f625e72329baf0fa2470b2a2")),
    "restored-receipt.json": ("restored/receipt.json", S["pin"](
        1221, "d3dddfa5ca340dd648ad6aa1177e2a4d00139d294a45ccedd84bcc25aaa61aad")),
    "coordinator-pass.json": ("COORDINATOR-VERIFIED-PASS.json", S["pin"](
        356, "7485482d5b1c6208c44d92d8c4cd97ebf3007b1dacd4d3f6c6c24c9c1d2f8f9c")),
}
GUEST_SOURCES = {
    "guest.py": (SOURCE + "guest.py", "guest"), "probes.py": (SOURCE + "probes.py", "probes"),
    "addon-init.sh": (SOURCE + "addon-init.sh", "init"),
    "trial.py": ("scripts/install/overlay583_trial/trial.py", "trial"),
    "platform.py": ("scripts/install/asahi_maintenance_trial/guest.py", "platform_code"),
}
READER = VM + "frozen/independent_readback.py"
HOST_SOURCES = [
    SOURCE + "signed.py", SOURCE + "stage.py", SOURCE + "stopped.py",
    "scripts/install/asahi629_trial/operands.py", "scripts/install/overlay583_trial/trial.py", READER,
    "scripts/platform/independent_readback.py", "scripts/integration/jbig_tiff_asahi629/alpm_capture.py",
    VM + "runtime.py", VM + "contracts.py", VM + "frozen/owned_process.py",
]


def write(path, data, mode=0o400):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
    return T.pin(data)


def command(argv, seconds=90):
    result = subprocess.run(argv, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"},
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds)
    T.need(result.returncode == 0 and len(result.stdout) + len(result.stderr) <= 256 << 10,
           "Bounded host command failed: " + str(argv[0]) + ": " + result.stderr[-512:].decode(errors="replace"))
    return result.stdout


def mkfs(image, size, uuid, *, tree=None):
    with image.open("xb") as stream:
        stream.truncate(size)
    options = [] if tree is None else ["-d", str(tree)]
    command(["/usr/bin/mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-O", "^orphan_file", "-U", uuid,
             "-E", "root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0", *options, str(image)])
    command(["/usr/bin/e2fsck", "-fn", str(image)])
    return T.read(image, cap=size, collect=False)


def pin_input_image(path, uuid, contents):
    reader = run_path(str(REPO / READER))["Ext4Reader"]
    with reader(path, max_nodes=22, max_file_bytes=128 << 10) as image:
        inventory = image.inventory()
        nodes = inventory["nodes"]
        T.need(inventory["uuid"] == uuid and set(nodes) == contents.keys() | {".", "lost+found"}
               and nodes["."]["type"] == nodes["lost+found"]["type"] == "directory", "Input ext4 census differs")
        for leaf, pin in contents.items():
            row = nodes[leaf]
            T.need(row["type"] == "file" and row["links"] == 1 and row["mode"] == 0o444
                   and dict(bytes=row["size"], sha256=row["sha256"]) == pin, "Sealed ext4 input differs: " + leaf)


def predecessor(refs):
    observation, restored, coordinator = (T.decode(refs[name]) for name in PREDECESSOR)
    T.need(coordinator["original_receipt_sha256"] == T.pin(refs["restored-receipt.json"])["sha256"]
           and restored["b_observation"] == T.pin(refs["restored-b-observation.json"])
           and coordinator["both_exact_owners_retired"] is True and coordinator["restored_packages"] == 629
           and coordinator["protected_paths"] == 362 and coordinator["ephemeral_credentials_retired"] is True
           and observation["owner"]["natural"] is True and observation["stopped"]["fsck_exit"] == 0,
           "Exact independently stopped Asahi629 baseline required")
    row = observation["stopped"]
    T.need(row["uuid"] == O["UUID"] and row["bytes"] == ROOT_SIZE and row["nlink"] == 1, "Predecessor geometry differs")
    return {key: row[key] for key in ("bytes", "dev", "inode", "nlink", "sha256", "uuid")}


def root_identity(path, source, *, host=False):
    info = T.ordinary(path).lstat()
    T.need(stat.S_ISREG(info.st_mode) and info.st_nlink == source["nlink"] == 1
           and info.st_size == source["bytes"] == ROOT_SIZE, "Retained raw root identity differs")
    if host:
        T.need((info.st_dev, info.st_ino) == (source["dev"], source["inode"]),
               "Retained raw root device or inode differs")
    return info


def check_usr_time(root):
    raw = command(["/usr/bin/debugfs", "-R", "stat /usr", str(root)])
    T.need(any(line.strip().startswith(USR_MTIME + b" --") for line in raw.splitlines()),
           "Systemd-update hook timestamp differs from the selected original /usr")


def reviewed_signing(raw):
    value = T.decode(raw)
    T.need(T.pin(raw) == SIGNING and value["kind"] == "ASAHI629_ADDON_TEST_SIGNED_PREPARE_V1"
           and value["status"] == "PASS_TEST_SIGNED_PREPARE_ONLY" and value["authority"] is None
           and value["runtime_authorized"] is False
           and all(value["policy"][field] == "Required TrustedOnly" for field in ("SigLevel", "LocalFileSigLevel"))
           and value["capture"]["lock"] == O["lock_ref"]("rollback.lock")
           and value["retirement"]["signing_home_absent"] is True
           and value["retirement"]["signing_agent_not_live"] is True,
           "Exact signed private preparation required")
    key = value["key"]
    T.need(key["created_unix"] <= int(time.time()) < key["expires_unix"] - SLOT_SECONDS
           and key["path"] == "signed/addons-test.gpg" and re.fullmatch("[A-F0-9]{40}", key["fingerprint"]),
           "TEST package key cannot cover the complete allocated slot")
    return value


def actor_template(packet, manifest):
    return dict(kind="ASAHI629_ADDON_ACTOR_AUTHORITY_V1", issuer=None, nonce=packet["nonce"],
                packet=manifest, scope="disposable-offline-package-trial")


def stage(args):
    signed = T.ordinary(args.signing)
    prep_raw = T.read(signed / "signing.json", SIGNING, cap=128 << 10)
    prep = reviewed_signing(prep_raw)
    original = T.ordinary(args.predecessor)
    root = original / "b/actor/cold/root.raw"
    references = {leaf: T.read(original / path, pin, cap=65536) for leaf, (path, pin) in PREDECESSOR.items()}
    selected = predecessor(references)
    root_identity(root, selected, host=True)
    check_usr_time(root)
    image = T.read(original / "b/bundle/inputs/Image", KERNEL, cap=16 * MIB)
    nonce = secrets.token_hex(16)
    key = {k: prep["key"][k] for k in ("fingerprint", "created_unix", "expires_unix", "pin")}
    media = {"addons-test.gpg": T.read(signed / prep["key"]["path"], key["pin"], cap=65536)}
    plan = dict(kind="ASAHI629_ADDON_GUEST_PLAN_V1", nonce=nonce, packages={}, key=key, usr_mtime_ns=USR_MTIME_NS,
                input_uuid=str(uuid5(NAMESPACE_OID, nonce + ":inputs")),
                result_uuid=str(uuid5(NAMESPACE_OID, nonce + ":result")))
    for kind in ORDER:
        name = "cachy-asahi-" + kind
        definition = S["CANDIDATES"][name]
        packet = T.ordinary(args.addons) / kind
        packet_pin = S["verify"](name, definition, packet)
        selected_package = prep["packages"][name]
        manifest = T.decode(T.read(packet / S["PACKET"], packet_pin, cap=65536))
        leaf = definition["archive_name"]
        archive, signature = (selected_package[role] for role in ("archive", "signature"))
        T.need(archive["path"] == "signed/" + leaf and signature["path"] == "signed/" + leaf + ".sig"
               and archive["pin"] == definition["archive"], "Selected signer operand differs")
        media[leaf] = T.read(signed / archive["path"], archive["pin"], cap=65536)
        media[leaf + ".sig"] = T.read(signed / signature["path"], signature["pin"], cap=65536)
        added_name = manifest["profiles"]["restored"]["added_lock"]
        body = T.read(packet / added_name, manifest["files"][added_name], cap=65536)
        media[kind + ".added.lock"] = body
        plan["packages"][name] = dict(filename=leaf, version=definition["version"], archive=archive["pin"],
                                     signature=signature["pin"], added_lock=T.pin(body),
                                     payload=manifest["package"]["owned_payload"])
        for target, source, pin in (("rollback.lock", "restored.before.lock", O["lock_ref"]("rollback.lock")),
                                    ("protected-platform.json", "protected-platform.json", S["PLATFORM"])):
            raw = T.read(packet / source, pin, cap=128 << 10)
            T.need(target not in media or media[target] == raw, "Add-on baseline packets disagree")
            media[target] = raw
    plan.update(lock=T.pin(media["rollback.lock"]), platform=T.pin(media["protected-platform.json"]))
    for leaf, (path, role) in GUEST_SOURCES.items():
        media[leaf] = T.read(REPO / path, cap=128 << 10)
        plan[role] = T.pin(media[leaf])
    media["plan.json"] = T.encoded(plan)
    out = T.ordinary(args.output)
    out.mkdir(mode=0o700)
    tree = out / "input-tree"
    tree.mkdir(mode=0o755)
    pins = {leaf: write(tree / leaf, raw, 0o444) for leaf, raw in media.items()}
    input_pin = mkfs(out / "inputs.raw", INPUT_SIZE, plan["input_uuid"], tree=tree)
    pin_input_image(out / "inputs.raw", plan["input_uuid"], pins)
    (out / "inputs.raw").chmod(0o400)
    tree.chmod(0o555)
    files = {leaf: write(out / leaf, raw) for leaf, raw in references.items()}
    files.update({"inputs.raw": input_pin, "Image": write(out / "Image", image),
                  "signing.json": write(out / "signing.json", prep_raw)})
    revision = command(["/usr/bin/git", "-C", str(REPO), "rev-parse", "HEAD"]).decode("ascii").strip()
    T.need(re.fullmatch("[a-f0-9]{40}", revision), "Expected a pinned source revision")
    manifest = dict(kind="ASAHI629_ADDON_SIGNED_ACTOR_PACKET_V1", status="UNISSUED", nonce=nonce, issuer=None,
                    source_revision=revision, image=ACTOR_IMAGE, root=dict(selected, host_path=str(root)), plan=pins["plan.json"],
                    media=pins, files=files, sources={path: T.read(REPO / path, cap=128 << 10, collect=False)
                                                      for path in HOST_SOURCES})
    pin = write(out / PACKET, T.encoded(manifest))
    write(out / AUTHORITY, T.encoded(actor_template(manifest, pin)))
    out.chmod(0o555)
    return dict(packet=pin, plan=pins["plan.json"], nonce=nonce, authority="UNISSUED")


def check(bundle, packet_digest):
    bundle = T.ordinary(bundle)
    raw = T.read(bundle / PACKET, cap=128 << 10)
    packet, packet_pin = T.decode(raw), T.pin(raw)
    T.need(packet_pin["sha256"] == packet_digest and raw == T.encoded(packet)
           and packet["kind"] == "ASAHI629_ADDON_SIGNED_ACTOR_PACKET_V1" and packet["issuer"] is None
           and packet["status"] == "UNISSUED" and packet["image"] == ACTOR_IMAGE, "Exact unissued actor packet required")
    files = set(PREDECESSOR) | {"inputs.raw", "Image", "signing.json"}
    T.need(packet["files"].keys() == files and packet["sources"].keys() == set(HOST_SOURCES)
           and {leaf.name for leaf in bundle.iterdir()} == files | {"input-tree", AUTHORITY, PACKET},
           "Unexpected actor packet files")
    for leaf, pin in packet["files"].items():
        T.read(bundle / leaf, pin, cap=INPUT_SIZE, collect=False)
    for leaf, pin in packet["sources"].items():
        T.read(REPO / leaf, pin, cap=128 << 10, collect=False)
    T.need(T.decode(T.read(bundle / AUTHORITY, cap=4096)) == actor_template(packet, packet_pin),
           "Authority template was modified")
    stage_tree = bundle / "input-tree"
    T.need({leaf.name for leaf in stage_tree.iterdir()} == packet["media"].keys(), "Unexpected media tree files")
    for leaf, pin in packet["media"].items():
        T.read(stage_tree / leaf, pin, cap=128 << 10, collect=False)
    plan = T.decode(T.read(stage_tree / "plan.json", packet["plan"], cap=128 << 10))
    T.need(plan["nonce"] == packet["nonce"], "Wrong staged boot nonce")
    pin_input_image(bundle / "inputs.raw", plan["input_uuid"], packet["media"])
    return packet, packet_pin, plan


def qemu_argv(bundle, out, plan, pin):
    cmdline = ("root=/dev/vda rootfstype=ext4 rw rootwait console=ttyAMA0,115200n8 "
               f"init={BOOTSTRAP} asahi_addon_nonce=" + plan["nonce"]
               + " asahi_addon_plan=" + pin["sha256"] + " asahi_addon_guest=" + plan["guest"]["sha256"]
               + " asahi_addon_input=" + plan["input_uuid"] + " asahi_addon_result=" + plan["result_uuid"])
    argv = ["/usr/bin/qemu-system-aarch64", "-machine", "virt", "-accel", "tcg,thread=multi", "-cpu", "max",
            "-smp", "4", "-m", "4096", "-rtc", "base=utc,clock=host", "-nodefaults", "-no-user-config",
            "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
            "-name", "asahi629-addons-" + plan["nonce"], "-kernel", str(bundle / "Image"), "-append", cmdline,
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
    # MMIO declaration is reversed. The known R132 kernel enumerates root last declared as vda.
    for label, path, mode in (("result", out / "result.raw", "off"), ("inputs", bundle / "inputs.raw", "on"),
                              ("root", out / "scratch.raw", "off")):
        argv.extend(("-drive", f"if=none,id={label},file={path},format=raw,readonly={mode}",
                     "-device", f"virtio-blk-device,drive={label}"))
    return argv


def verify_authority(path, digest, packet, manifest):
    raw = T.read(path, cap=4096)
    T.need(T.pin(raw)["sha256"] == digest and raw == T.encoded(actor_template(packet, manifest) | {"issuer": "Root"}),
           "Execution requires a separate exact coordinator-issued authority")


def boundary(bundle, root, out):
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    T.need(Path("/.dockerenv").is_file() and os.environ.get("CACHY_ASAHI629_ADDON_ACTOR") == "1"
           and sys.flags.isolated and sys.dont_write_bytecode and not Path("/dev/kvm").exists()
           and all(int(status[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"))
           and status["NoNewPrivs"].strip() == "1" and set(os.listdir("/sys/class/net")) <= {"lo"},
           "Exact cap-zero offline disposable actor required")
    mount_flags = {Path(row.split()[4]): set(row.split()[5].split(","))
                   for row in Path("/proc/self/mountinfo").read_text().splitlines()}
    for path, mode in ((Path("/"), "ro"), (REPO, "ro"), (bundle, "ro"), (root, "ro"), (out, "rw")):
        mount = next(parent for parent in (path, *path.parents) if parent in mount_flags)
        T.need(mode in mount_flags[mount], "Unexpected actor mount flags")
    cg = Path("/sys/fs/cgroup")
    T.need((cg / "memory.max").read_text().strip() == str(6 * GIB)
           and (cg / "memory.swap.max").read_text().strip() == "0", "Expected 6 GiB actor without swap")


def memory():
    cgroup = Path("/sys/fs/cgroup")
    return dict(swap=int((cgroup / "memory.swap.current").read_text()),
                peak=int((cgroup / "memory.peak").read_text()),
                events={k: int(v) for k, v in (row.split() for row in (cgroup / "memory.events").read_text().splitlines())})


def rehash_root(path, expected, *, timeout=240):
    end = time.monotonic() + timeout
    digest = sha256()
    size = 0
    with os.fdopen(os.open(T.ordinary(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as stream:
        fd = stream.fileno()
        identity = T.identity(os.fstat(fd))
        T.need(identity == T.identity(path.lstat()) and stat.S_ISREG(os.fstat(fd).st_mode)
               and os.fstat(fd).st_nlink == 1 and os.fstat(fd).st_size == expected["bytes"], "Raw root changed")
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
        while data := stream.read(MIB):
            T.need(time.monotonic() < end and size + len(data) <= expected["bytes"], "Bounded root read exceeded")
            digest.update(data)
            os.posix_fadvise(fd, size, len(data), os.POSIX_FADV_DONTNEED)
            size += len(data)
        T.need(T.identity(os.fstat(fd)) == T.identity(path.lstat()) == identity, "Raw root changed during read")
    pin = S["pin"](size, digest.hexdigest())
    T.need(set(expected) == {"bytes"} or pin == expected, "Raw image pin differs")
    return pin


def run_actor(args):
    bundle, root, out = (T.ordinary(path) for path in (args.bundle, args.root, args.output))
    packet, manifest, plan = check(bundle, args.packet_sha256)
    verify_authority(args.authority, args.authority_sha256, packet, manifest)
    T.need((bundle, root, out, args.authority) == tuple(map(Path, (
        "/packet", "/origin/root.raw", "/out", "/authority/issued.json"))), "Expected fixed actor mount paths")
    boundary(bundle, root, out)
    reviewed_signing(T.read(bundle / "signing.json", SIGNING, cap=128 << 10))
    T.need(not any(out.iterdir()) and os.statvfs(out).f_bavail * os.statvfs(out).f_frsize >= 10 * GIB,
           "Fresh private output and 10 GiB free required for the reflink-only run")
    write(out / "claim.json", T.encoded(dict(nonce=plan["nonce"], authority_sha256=args.authority_sha256)))
    root_identity(root, packet["root"])
    expected = {key: packet["root"][key] for key in ("bytes", "sha256")}
    rehash_root(root, expected)
    scratch = out / "scratch.raw"
    command(["/usr/bin/cp", "--reflink=always", "--sparse=always", "--", str(root), str(scratch)])
    T.need(scratch.stat().st_ino != root.stat().st_ino, "Distinct owned reflink required")
    rehash_root(scratch, expected)
    init = bundle / "input-tree/addon-init.sh"
    instructions = out / "init.debugfs"
    write(instructions, (f"write {init} {BOOTSTRAP}\n"
                         f"set_inode_field {BOOTSTRAP} mode 0100755\n"
                         f"set_inode_field {BOOTSTRAP} uid 0\n"
                         f"set_inode_field {BOOTSTRAP} gid 0\n").encode())
    command(["/usr/bin/debugfs", "-w", "-f", str(instructions), str(scratch)])
    command(["/usr/bin/e2fsck", "-fn", str(scratch)])
    dumped = command(["/usr/bin/debugfs", "-R", "cat " + BOOTSTRAP, str(scratch)])
    T.need(T.pin(dumped) == plan["init"], "Bootstrap overwrite or byte drift")
    result_image = out / "result.raw"
    mkfs(result_image, RESULT_SIZE, plan["result_uuid"])
    reviewed_signing(T.read(bundle / "signing.json", SIGNING, cap=128 << 10))
    argv = qemu_argv(bundle, out, plan, packet["plan"])
    import importlib.util
    spec = importlib.util.spec_from_file_location("addon_runtime", REPO / (VM + "runtime.py"))
    runtime = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runtime)
    memory_before = memory()
    def guard():
        state = memory()
        T.need(state["swap"] == 0 and all(state["events"][key] == memory_before["events"][key]
                                          for key in ("max", "oom", "oom_kill")), "Actor hit its swap or memory guard")

    runtime.GUARD = guard
    runtime.command(argv, out, "qemu", seconds=DURATION, watched_tree=(out, 8 * GIB, 8 * GIB))
    guard()
    receipt = runtime.receipt(out / "qemu.json")
    serial = T.read(out / "qemu.stdout", cap=MIB)
    T.need(runtime.natural(receipt) and receipt["argv"] == argv
           and serial.replace(b"\r", b"").splitlines().count(f"ASAHI629-ADDON {plan['nonce']} PASS".encode()) == 1,
           "Guest PASS and natural owned QEMU exit required")
    for path in (result_image, scratch):
        command(["/usr/bin/e2fsck", "-fn", str(path)])
    actor = dict(kind="ASAHI629_ADDON_ACTOR_STOPPED_V1", nonce=plan["nonce"],
                 authority_sha256=args.authority_sha256, packet=manifest, plan=packet["plan"],
                 qemu=T.read(out / "qemu.json", cap=65536, collect=False), serial=T.pin(serial),
                 scratch=rehash_root(scratch, dict(bytes=ROOT_SIZE)),
                 result=T.read(result_image, cap=RESULT_SIZE, collect=False),
                 original=rehash_root(root, expected), result_uuid=plan["result_uuid"],
                 resource=dict(before=memory_before, after=memory()))
    return write(out / "actor-stopped.json", T.encoded(actor))


def readback(args):
    bundle, out = (T.ordinary(path) for path in (args.bundle, args.output))
    packet, manifest, plan = check(bundle, args.packet_sha256)
    verify_authority(args.authority, args.authority_sha256, packet, manifest)
    actor_raw = T.read(out / "actor-stopped.json", cap=65536)
    actor = T.decode(actor_raw)
    retirement = T.decode(T.read(args.retirement, cap=65536))
    T.need(actor["kind"] == "ASAHI629_ADDON_ACTOR_STOPPED_V1" and actor["nonce"] == plan["nonce"]
           and actor["packet"] == manifest and actor["plan"] == packet["plan"]
           and actor["authority_sha256"] == args.authority_sha256
           and actor["result_uuid"] == plan["result_uuid"]
           and actor["original"] == {k: packet["root"][k] for k in ("bytes", "sha256")},
           "Stopped actor is for another authority or source")
    T.need(retirement == dict(kind="ASAHI629_ADDON_HOST_RETIREMENT_V1", nonce=plan["nonce"],
                              authority_sha256=args.authority_sha256, actor=T.pin(actor_raw), container_exit=0,
                              absence=[{"containers": [], "qemu": []}, {"containers": [], "qemu": []}]),
           "Exact independent outer owner retirement needed before disk readback")
    qemu = T.decode(T.read(out / "qemu.json", actor["qemu"], cap=65536))
    runtime = run_path(str(REPO / (VM + "runtime.py")))
    serial = T.read(out / "qemu.stdout", actor["serial"], cap=MIB)
    T.need(runtime["natural"](qemu) and qemu["argv"] == qemu_argv(Path("/packet"), Path("/out"), plan, packet["plan"])
           and serial.replace(b"\r", b"").splitlines().count(f"ASAHI629-ADDON {plan['nonce']} PASS".encode()) == 1,
           "Retired actor arguments or guest PASS marker differ")
    root = out / "scratch.raw"
    rehash_root(root, actor["scratch"])
    stopped = run_path(str(HERE / "stopped.py"))
    result = stopped["read_result"](T, out / "result.raw", plan, packet["plan"], actor["result"], plan["result_uuid"])
    lock = T.read(bundle / "input-tree/rollback.lock", plan["lock"], cap=65536)
    platform = T.decode(T.read(bundle / "input-tree/protected-platform.json", plan["platform"], cap=128 << 10))
    leaves = set().union(*(row["payload"] for row in plan["packages"].values())) | {BOOTSTRAP.lstrip("/")}
    tool = T.read(Path("/usr/bin/debugfs"), cap=MIB, collect=False)
    T.need(tool["sha256"] == args.debugfs_sha256, "Independent stop reader requires an explicitly reviewed debugfs binary")
    last = stopped["audit_target"](T, root, lock, platform, leaves, expected_size=ROOT_SIZE,
                                   expected_uuid=packet["root"]["uuid"], debugfs_pin=tool)
    check_usr_time(root)
    database = last["database"]
    T.need((database["members"], database["bytes"], database["snapshot"]["sha256"]) == BASE_DB,
           "Stopped database metadata differs from the independently verified baseline")
    return dict(status="PASS_INDEPENDENT_STOPPED_SEQUENTIAL_ASAHI629_ADDONS", nonce=plan["nonce"], packet=manifest,
                actor=T.pin(actor_raw), guest=result, final=last, usr_mtime_ns=plan["usr_mtime_ns"], physical_m2="NOT RUN")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    staging = modes.add_parser("stage")
    for role in ("signing", "addons", "predecessor", "output"):
        staging.add_argument("--" + role, type=Path, required=True)
    for mode in ("verify", "actor", "readback"):
        item = modes.add_parser(mode)
        item.add_argument("--bundle", type=Path, required=True)
        item.add_argument("--packet-sha256", required=True)
        if mode != "verify":
            for role in ("authority", "output"):
                item.add_argument("--" + role, type=Path, required=True)
            item.add_argument("--authority-sha256", required=True)
        if mode == "actor":
            item.add_argument("--root", type=Path, required=True)
        if mode == "readback":
            item.add_argument("--retirement", type=Path, required=True)
            item.add_argument("--debugfs-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.action == "stage":
            data = stage(args)
        elif args.action == "verify":
            packet, pin, plan = check(args.bundle, args.packet_sha256)
            data = dict(status="VERIFIED_UNISSUED", packet=pin, plan=packet["plan"],
                        argv=qemu_argv(Path("/packet"), Path("/out"), plan, packet["plan"]))
        elif args.action == "actor":
            data = run_actor(args)
        else:
            data = readback(args)
        sys.stdout.buffer.write(T.encoded(data))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Signed add-on packet held: {error}\n")


if __name__ == "__main__":
    main()
