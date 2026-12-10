# SPDX-License-Identifier: MIT
"""Assemble a disposable rootless candidate portal actor and its exact QEMU task."""

import argparse
import hashlib
import os
from pathlib import Path
import re
from runpy import run_path
import shutil
import sys
import time
from types import SimpleNamespace
from uuid import UUID

HERE = Path(__file__).resolve().parent
S = SimpleNamespace(**run_path(str(HERE / "selection.py")))
C, need, pin, read = S.C, S.need, S.pin, S.read
RUNTIME = SimpleNamespace(**run_path(str(S.REPO / "scripts/integration/arm16k_perl5423_vm/runtime.py")))
L = run_path(str(S.REPO / "scripts/integration/qt612_r132_replacement/launch.py"))
READER = S.REPO / "scripts/integration/arm16k_perl5423_vm/frozen/independent_readback.py"
READER_SHA = "8fb8c2c32dc5a40998bf31cc5727768f88ce51e423b7090cfb702116bdc9b5d3"
AUTHORITY = "ASAHI629_CANDIDATE_GLIB_PORTAL_OWNER_GRANT_V1"
UNISSUED = "ASAHI629_CANDIDATE_GLIB_PORTAL_NO_BOOT_REPLAY_V1"
ACTOR_PASS = "PASS_ASAHI629_CANDIDATE_GLIB_PORTAL_ACTOR"
PREBOOT = "PASS_CANDIDATE_GLIB_PORTAL_PREBOOT_NO_GUEST"
RESULT_LEAF = "evidence/candidate-portal.json"
RESULT_SIZE = 64 << 20
OUT = S.OUT
STAGE = Path("/inputs/stage")
INPUTS = {"prep": Path("/inputs/preparation.json"), "root": Path("/inputs/candidate.raw"),
          "control": Path("/inputs/control.raw"), "authority": Path("/inputs/authority.json"),
          "documents": Path("/inputs/documents-stopped-pass.json"), "stage": STAGE, "output": OUT.parent}


def selection(preparation, stage, *, prepared_pin=None):
    prepared, observed = S.selected(preparation, prepared_pin, canonical=True)
    need(prepared["kind"] == S.PREPARATION and prepared["authority"] == "UNISSUED"
         and prepared["guest_launches"] == 0 and prepared["actor_image"] == S.CAPSULE.ACTOR
         and prepared["host_sources"] == S.host_sources() and prepared["control"]["pin"] == S.CONTROL,
         "Expected the selected unissued candidate portal recipe")
    plan, _ = S.selected(stage / "code/plan.json", prepared["plan"], canonical=True)
    previous = prepared["previous"]
    rebind = stage / S.REBIND_LEAF
    need(os.path.lexists(rebind) == (S.REBIND_LEAF in previous), "Candidate re-attestation is missing or unselected")
    rebound, _ = S.candidate_seal(stage / "candidate-observation.json", rebind if S.REBIND_LEAF in previous else None,
                                  previous.get(S.REBIND_LEAF))
    code = S.code_files(plan["profile"])
    need(plan["code"] == {leaf: pin(body) for leaf, body in code.items()}
         and plan["inputs"] == S.SERVICE_INPUTS and plan["nonce"] == prepared["nonce"]
         and plan["kind"] == S.guest_labels(plan["profile"])[0]
         and previous["preview_transport"]["sha256"] == S.preview_digest(plan["profile"])
         and previous["service"]["sha256"] == S.SERVICE_PASS
         and plan["candidate"] == rebound == prepared["root"]["seal"]
         and pin(read(stage / "boot-init.sh", 32 << 10)) == prepared["boot"]
         == pin(read(HERE / "boot-init.sh", 32 << 10)), "Staged guest inputs or source selection differ")
    for root, files in ((stage / "code", plan["code"]), (stage / "code/data", plan["inputs"]),
                        (stage / "archives", S.RUNTIME_FILES)):
        for leaf, ref in files.items():
            need(pin(read(root / leaf, ref["bytes"])) == ref, "Staged selected file differs: " + leaf)
    argv = S.qemu(plan, plan["code"][S.P.LANE + "guest.py"])
    need(argv == prepared["expected_qemu"] and S.CAPSULE.argv_digest(argv) == prepared["qemu_sha256"],
         "Selected QEMU vector changed")
    return prepared, observed, plan


def admitted(path, digest, case, prepared, preparation):
    authority, selected = S.selected(path, digest, canonical=True)
    required = {"kind", "phase", "nonce", "preparation", "qemu_sha256"}
    need(authority["nonce"] == prepared["nonce"] and authority["phase"] == case
         and authority["preparation"] == preparation and authority["qemu_sha256"] == prepared["qemu_sha256"],
         "Portal owner binding does not select this actor")
    if case == "live":
        now = int(time.time())
        need(authority.keys() == required | {"issuer", "not_before", "not_after"} and authority["kind"] == AUTHORITY
             and authority["issuer"] == "Root" and type(authority["not_before"]) is type(authority["not_after"]) is int
             and authority["not_before"] <= now < authority["not_after"] <= authority["not_before"] + 3600,
             "A short-lived exact issued grant is required before any guest work")
    else:
        need(authority.keys() == required and authority["kind"] == UNISSUED, "Expected the preboot-only binding")
    return selected


def disk_identity(path):
    return C.T.identity(path.lstat())


def disk_pin(path, expected=None):
    f = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    before = disk_identity(path)
    size = path.stat().st_size
    need(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1
         and 0 < size <= 16 << 30, "Ordinary bounded actor image required")
    with os.fdopen(os.open(path, f), "rb", buffering=0) as image:
        fd = image.fileno()
        need(C.T.identity(os.fstat(fd)) == before, "Actor image replaced before opening")
        digest = hashlib.sha256()
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
        for offset in range(0, size, 1 << 20):
            length = min(1 << 20, size - offset)
            data = image.read(length)
            need(len(data) == length, "Short actor image read")
            digest.update(data)
            os.posix_fadvise(fd, offset, length, os.POSIX_FADV_DONTNEED)
        need(disk_identity(path) == before == C.T.identity(os.fstat(fd)) and not image.read(1),
             "Actor image changed during read")
    result = {"bytes": size, "sha256": digest.hexdigest()}
    need(expected is None or result == expected, "Actor image digest differs: " + path.name)
    return result


def uuid_for(nonce, label):
    return str(UUID(bytes=hashlib.sha256(f"{nonce}:{label}".encode()).digest()[:16]))


def read_result(path, nonce, expected_pin):
    need(pin(read(READER, 128 << 10))["sha256"] == READER_SHA, "Stopped result reader differs")
    reader = run_path(str(READER))["Ext4Reader"]
    before = disk_identity(path)
    with reader(path, max_nodes=8, max_file_bytes=32 << 10) as disk:
        sb = disk.read(1024, 1024)
        need(disk.uuid == uuid_for(nonce, "OV583_RESULT") and not disk.incompat & 4 and sb[58:60] == b"\x01\x00"
             and disk_pin(path, expected_pin)["bytes"] == RESULT_SIZE, "Result disk is not the selected clean ext4")
        nodes = disk.inventory()["nodes"]
        need(set(nodes) == {".", "lost+found", "evidence", RESULT_LEAF}
             and all(nodes[name]["type"] == "directory" for name in (".", "lost+found", "evidence"))
             and nodes["evidence"]["uid"] == nodes["evidence"]["gid"] == 0
             and nodes["evidence"]["mode"] == 0o700, "Unexpected stopped result files")
        leaf = nodes[RESULT_LEAF]
        need(leaf["type"] == "file" and leaf["uid"] == leaf["gid"] == 0 and leaf["mode"] == 0o600
             and leaf["links"] == 1 and 0 < leaf["size"] <= 32 << 10, "Unexpected stopped receipt inode")
        fields, raw = disk.inode(leaf["inode"])
        report = b"".join(disk.chunks(fields, raw))
        need(pin(report) == {"bytes": leaf["size"], "sha256": leaf["sha256"]}, "Stopped result inode changed")
    need(before == disk_identity(path), "Stopped result image changed")
    return report


def uart_pass_digest(serial, nonce):
    prefix = b"ASAHI629_GLIB_PORTAL "
    rows = [line for line in serial.splitlines() if line.startswith(prefix)]
    need(len(rows) == 1, "Guest shutdown marker differs or is absent")
    stem = prefix + nonce.encode("ascii") + b" "
    held = re.fullmatch(re.escape(stem) + rb"HOLD (platform|storage|portal|export|retirement)", rows[0])
    if held:
        error = b"Candidate portal guest held: "
        details = [line[len(error):len(error) + 384].decode("ascii", "replace") for line in serial.splitlines()
                   if line.startswith(error)]
        raise ValueError(f"Guest HOLD during {held[1].decode('ascii')}: " + (details[-1] if details else "see saved UART"))
    confirmation = re.fullmatch(re.escape(stem) + rb"PASS ([0-9a-f]{64})", rows[0])
    need(confirmation is not None, "Guest shutdown marker differs or is absent")
    return confirmation[1].decode("ascii")


def exact_uart(serial, nonce, digest):
    need(uart_pass_digest(serial, nonce) == digest, "Guest UART and stopped result digests differ")


def runtime_manifest(archives, packed, files):
    aliases = {}
    for name, ref in C.runtime_payload(archives, packed / "runtime").items():
        if isinstance(ref, dict):
            files["runtime/" + name] = ref
        elif isinstance(ref, str):
            aliases["runtime/" + name] = ref
    dirs = {path.relative_to(packed).as_posix() for path in packed.rglob("*") if not path.is_symlink() and path.is_dir()}
    return files, aliases, dirs


def assemble(prepared, plan, deadline):
    out = OUT
    out.mkdir(mode=0o700)
    mounts = {"documents": INPUTS["documents"], "stage": STAGE, "roots": INPUTS["root"], "control": INPUTS["control"]}
    C.actor_boundary(mounts | {"output": out})
    documents = S.selected(INPUTS["documents"], S.CAPSULE.DOCUMENTS_STOPPED)[0]
    need(documents["status"] == "PASS_INDEPENDENT_STOPPED_DOCUMENTS_COMMISSIONING"
         and documents["scope_container_qemu_absent_twice"] is True and documents["nonce"] != plan["nonce"],
         "Independent stopped Documents prerequisite differs")
    sources = {role: STAGE / "successor" / role if role != "qemu" else Path("/usr/bin/qemu-system-aarch64")
               for role in S.CAPSULE.PINS}
    S.CAPSULE.verify_inputs(sources)
    for name, (size, sha) in C.PROVEN_TOOLS.items():
        need(RUNTIME.image_tool_pin(name) == {"bytes": size, "sha256": sha}, "Reviewed actor image tool differs")

    def command(role, name, *args, seconds=120):
        return RUNTIME.command(["/usr/bin/" + name, *(str(arg) for arg in args)], out, role,
                               seconds=seconds, deadline=deadline, watched_tree=(out, 24 << 30, 2 << 30))

    source, control = INPUTS["root"], INPUTS["control"]
    before = S.same_candidate(source, prepared["root"]["seal"], owner=False), disk_identity(control)
    scratch, baseline = out / "scratch.raw", out / "control-unpartitioned.raw"
    for role, src, dest, checked in (("clone-control", control, baseline, S.CONTROL),
                                     ("clone-candidate", source, scratch, S.SEALED_ROOT)):
        command(role, "cp", "--reflink=always", "--sparse=auto", "--", src, dest)
        dest.chmod(0o600)
        need(src.stat().st_ino != dest.stat().st_ino and src.stat().st_dev == dest.stat().st_dev,
             "The disposable reflink must have a distinct inode on the same filesystem")
        disk_pin(dest, checked)
    control_edits = out / "boot.debugfs"
    control_edits.write_text("".join(f"mkdir /{name}\n" for name in C.MOUNTPOINTS)
                             + f"write {STAGE / 'boot-init.sh'} /{C.BOOT}\nset_inode_field /{C.BOOT} mode 0100755\n"
                               f"set_inode_field /{C.BOOT} uid 0\nset_inode_field /{C.BOOT} gid 0\n", encoding="ascii")
    command("prepare-reference", "debugfs", "-w", "-f", control_edits, baseline)
    command("check-reference", "e2fsck", "-fn", baseline)
    raw = command("read-reference-init", "debugfs", "-R", f"cat /{C.BOOT}", baseline)
    # debugfs emits its version on stderr; the exact bytes are independently read from stdout.
    need(pin(read(out / "read-reference-init.stdout", 32 << 10)) == prepared["boot"] and raw,
         "Boot script bytes differ on the control clone")
    boot = out / "boot.raw"
    nonce = plan["nonce"]
    need(C.partition_boot(baseline, boot, nonce) == f"{int(nonce[:8], 16) or 1:08x}-01", "Control envelope differs")
    baseline.unlink()
    control_edits.unlink()

    packed = out / "input-tree"
    packed.mkdir(mode=0o755)
    files = {"code/" + name: ref for name, ref in plan["code"].items()}
    files.update({"code/data/" + name: ref for name, ref in plan["inputs"].items()})
    files["code/plan.json"] = prepared["plan"]
    for name, expected in files.items():
        path = packed / name
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        C.checked_copy(STAGE / name, path, expected)
    manifest = runtime_manifest(STAGE / "archives", packed, files)

    def filesystem(role, label, size, tree=None):
        image = out / (role + ".raw")
        with image.open("xb") as stream:
            stream.truncate(size)
        sources = [] if tree is None else ["-d", tree]
        command("make-" + role, "mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096", "-m", "0", "-O", "^orphan_file",
                "-U", uuid_for(nonce, label), "-L", label, "-E", "lazy_itable_init=0,lazy_journal_init=0", *sources, image)
        command("check-" + role, "e2fsck", "-fn", image)
        return image

    inputs = filesystem("inputs", "OV583_INPUT", 2 << 30, packed)
    need(pin(read(READER, 128 << 10))["sha256"] == READER_SHA, "Input image reader differs")
    C.verify_input(SimpleNamespace(**run_path(str(READER))), inputs, manifest)
    shutil.rmtree(packed)
    inputs.chmod(0o444)
    result = filesystem("result", "OV583_RESULT", RESULT_SIZE)
    kernel = out / "ScreenCast-Image"
    C.checked_copy(sources["kernel"], kernel, dict(zip(("bytes", "sha256"), S.CAPSULE.PINS["kernel"])))
    for image in (boot, inputs, kernel, scratch, result):
        with image.open("rb") as stream:
            os.fsync(stream.fileno())
            os.posix_fadvise(stream.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
    immutable = {path: disk_pin(path) for path in (boot, inputs, kernel)}
    return scratch, result, immutable, before, sources


def run(case, digest):
    C.actor_boundary(INPUTS)
    prepared, preparation, plan = selection(INPUTS["prep"], STAGE)
    authority = admitted(INPUTS["authority"], digest, case, prepared, preparation)
    nonce = plan["nonce"]
    deadline = time.monotonic() + (1300 if case == "live" else 370)
    scratch, result, immutable, before, sources = assemble(prepared, plan, deadline)
    stat = scratch.stat()
    checked = {"dev": stat.st_dev, "inode": stat.st_ino, "bytes": stat.st_size, "nlink": stat.st_nlink}
    need(checked["bytes"] == S.SEALED_ROOT["bytes"] and checked["nlink"] == 1, "Exact candidate clone required")
    clone = checked | {"pin": S.SEALED_ROOT, "observed_at_ns": time.monotonic_ns()}
    if case == "live":
        admitted(INPUTS["authority"], digest, case, prepared, preparation)
        budget = min(630, deadline - time.monotonic())
        RUNTIME.command(prepared["expected_qemu"], OUT, "qemu", seconds=budget, deadline=deadline,
                        watched_tree=(OUT, 24 << 30, 2 << 30))
        qemu = RUNTIME.receipt(OUT / "qemu.json")
        need(RUNTIME.natural(qemu) and qemu["argv"] == prepared["expected_qemu"], "Owned QEMU did not retire naturally")
        C.require_absence(nonce)
        serial = read(OUT / "qemu.stdout", 1 << 20)
        reported = uart_pass_digest(serial, nonce)
        result_pin = disk_pin(result)
        receipt = read_result(result, nonce, result_pin)
        need(reported == pin(receipt)["sha256"], "Guest UART and stopped result digests differ")
        proof = {"result_disk": result_pin, "qemu": pin(read(OUT / "qemu.json", 128 << 10)), "serial": pin(serial),
                 "guest_receipt": pin(receipt), "clone_before": clone}
    else:
        proof = {"clone_before": clone, "qemu_observation": "ABSENT", "guest_launches": 0}
        C.require_absence(nonce)
    for path, expected in immutable.items():
        disk_pin(path, expected)
        path.unlink()
    S.CAPSULE.verify_inputs(sources)
    need(before == (S.same_candidate(INPUTS["root"], prepared["root"]["seal"], owner=False), disk_identity(INPUTS["control"])),
         "Read-only original changed during owned actor")
    selection(INPUTS["prep"], STAGE, prepared_pin=preparation)
    if case != "live":
        scratch.unlink()
        result.unlink()
    report = {"status": ACTOR_PASS if case == "live" else PREBOOT, "nonce": nonce, "originals_verified": True,
              "authority": authority, "preparation": preparation,
              "cleanup": {"qemu_absent_twice": True, "readonly_media_absent": all(not name.exists() for name in immutable),
                          "scratch_retained_for_independent_stop": case == "live"}, **proof}
    data = L["C"].wire(report)
    L["M"]["put"](OUT / "report.json", data)
    sys.stdout.buffer.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("cold", "live"))
    parser.add_argument("binding_sha")
    args = parser.parse_args()
    run(args.case, args.binding_sha)


if __name__ == "__main__":
    main()
