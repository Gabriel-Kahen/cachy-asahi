# SPDX-License-Identifier: MIT
"""Exact unissued Asahi629 service host/actor envelope and separately selected slot."""

import hashlib
import os
from pathlib import Path
import re
from runpy import run_path
import stat
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
LANE = "scripts/integration/asahi629_glib_desktop_matrix/"
P = SimpleNamespace(**run_path(str(HERE / "service_protocol.py")))
R = SimpleNamespace(**run_path(str(HERE / "service_readback.py")))
C, need, pin, encode = P.C, P.need, P.pin, P.encode
PLAN = "ASAHI629_GLIB_DESKTOP_HOST_UNISSUED_V1"
GRANT = "ROOT_ASAHI629_GLIB_DESKTOP_SLOT_V1"
IMAGE = "sha256:52958d534193d739aeb6d3c9239ed31b97f8fb357a618e14391293068b28cd2a"
ACTOR_BINARIES = {"cp", "debugfs", "e2fsck", "mke2fs", "qemu-system-aarch64"}
HOST_BINARIES = {"systemd-run", "systemctl"}
ROOT = 16 << 30
BUDGET = 2050
PROBE = 540
IDENTITY_INTERVAL_NS = 25_000_000
GIB = 1 << 30
ROOT_LIVE = Path("/out/vm")
ROOT_SEALED = "candidate.raw"
ENTRY_SHA = "d9fce5c32aa8ce7c99c967450e5e9d638952b6b056edb03744b21371429f2554"
FROZEN_SHA = "37b49fac9a24d74bb141cdebce2c38ba19a2b84e64b9ad430d1c18a981cfad4a"
SERIAL_SHA = "455428cc8b4af33bbaf1ac3c0548baad67732013c75c0d3632e6ec17ebbde82f"
SHA = r"[0-9a-f]{64}"
SOURCE_FILES = {LANE + name for name in ("checkpoint.py", "service_protocol.py", "service_readback.py",
                                         "service_owner_plan.py", "service_host.py", "service_actor.py")} | {
    "scripts/integration/arm16k_perl5423_vm/frozen/owned_process.py",
    "scripts/integration/arm16k_perl5423_vm/frozen/independent_readback.py",
    "scripts/integration/jbig_tiff_asahi629/alpm_capture.py",
    "scripts/integration/jbig_tiff_asahi629/inputs.py",
}
REFERENCE_FILES = {"cold_actor.py", "console.py", "common.py", "handoff.py", "raw_ext4.py"}


def absolute(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path and not any(char in str(path) for char in ",\n\r\x00"),
         "Expected a canonical safe absolute pathname")
    return path


def leaf(name):
    need(isinstance(name, str) and all(re.fullmatch(r"[A-Za-z0-9_.+-]+", part) and part not in (".", "..")
                                      for part in name.split("/")), "Unexpected staged path")
    return Path(name)


def read(path, cap, ref=None):
    path = absolute(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as src:
        before = os.fstat(src.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= cap,
             f"Unexpected selected file type or size: {path.name}")
        raw = src.read(before.st_size + 1)
        need(len(raw) == before.st_size and R.stable(before) == R.stable(os.fstat(src.fileno())) == R.stable(path.lstat())
             and (ref is None or pin(raw) == ref), f"Selected file changed: {path.name}")
    return raw


def records(path, sha, cap=128 << 10):
    need(C.matches(sha, SHA), "Independent receipt digest required")
    raw = read(path, cap)
    need(pin(raw)["sha256"] == sha, f"Selected receipt digest differs: {Path(path).name}")
    return P.canonical(raw), pin(raw)


def dump(path, data):
    body = data if isinstance(data, bytes) else encode(data)
    fd = os.open(path, os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_CREAT | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(body)
        file.flush()
        os.fsync(file.fileno())
    return pin(body)


def file_ref(ref, limit=128 << 10):
    need(set(ref) == {"bytes", "sha256"} and C.positive(ref["bytes"]) and ref["bytes"] <= limit
         and C.matches(ref["sha256"], SHA), "Malformed finite file pin")
    return ref


def binary(path, ref):
    node = Path(path).stat()
    need(node.st_uid == node.st_gid == 0 and node.st_mode & 0o111 and not node.st_mode & 0o022
         and read(path, file_ref(ref, 64 << 20)["bytes"], ref).startswith(b"\x7fELF"), f"Wrong selected executable: {path}")


def paths(plan, actor=False):
    choices = plan["paths"]
    need(set(choices) == {"source", "stage", "references", "sealed", "packet", "kernel", "output"},
         "Wrong host path carrier")
    actual = {key: absolute(value) for key, value in choices.items()}
    output = actual["output"]
    source = [value for key, value in actual.items() if key != "output"]
    need(all(not output.is_relative_to(value) and not value.is_relative_to(output) for value in source),
         "Writable output overlaps a retained input")
    if actor:
        actual = {key: Path("/" + ("src" if key == "source" else "out" if key == "output" else key)) for key in actual}
    return actual


def qemu(nonce, cmdline):
    need(C.matches(nonce, r"[0-9a-f]{32}") and isinstance(cmdline, str) and "\n" not in cmdline,
         "Invalid exact QEMU boot selection")
    args = ["/usr/bin/qemu-system-aarch64", "-machine", "virt", "-accel", "tcg,thread=multi",
            "-rtc", "base=utc,clock=host", "-cpu", "max", "-smp", "4", "-m", "4096",
            "-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none", "-nic", "none",
            "-no-reboot", "-S", "-name", "asahi629-glib-desktop-" + nonce, "-kernel", "/kernel", "-append", cmdline,
            "-serial", f"unix:{ROOT_LIVE / 'serial.sock'},server=on,wait=off",
            "-qmp", f"unix:{ROOT_LIVE / 'qmp.sock'},server=on,wait=off",
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
    # R132 virt maps these default MMIO devices to vda/vdb/vdc in reverse declaration order.
    for role, name, flag in (("result", "result.raw", "off"), ("input", "inputs.raw", "on"), ("root", "root.raw", "off")):
        args += ["-drive", f"if=none,id={role},file={ROOT_LIVE / name},format=raw,readonly={flag}",
                 "-device", f"virtio-blk-device,drive={role}"]
    return args


def argv_bytes(argv):
    return b"".join(os.fsencode(word) + b"\0" for word in argv)


def staged_tree(directory, expected):
    need(directory.is_dir() and not directory.is_symlink() and 0 < len(expected) <= 64, "Expected bounded staged input tree")
    all_paths = {str(leaf(name)) for name in expected}
    dirs = {str(parent) for name in all_paths for parent in Path(name).parents if parent != Path(".")}
    seen = set()
    for parent, directories, files in os.walk(directory, followlinks=False):
        need(len(directories) + len(files) <= 64 and len(seen) <= 96, "Unexpected staged tree size")
        for name in directories + files:
            item = Path(parent) / name
            relative = str(item.relative_to(directory))
            need(not item.is_symlink() and relative in (dirs if item.is_dir() else all_paths), "Unexpected staged input")
            seen.add(relative)
    need(seen == dirs | all_paths, "Incomplete staged input tree")
    return {name: read(directory / leaf(name), file_ref(ref)["bytes"], ref) for name, ref in expected.items()}


def media_profile(entry):
    nonce = entry["nonce"]
    expected = {
        "input": {"device": "vdb", "uuid": P.media_uuid(nonce, "input"), "bytes": P.INPUT_BYTES,
                  "read_only": True, "tree": "guest-inputs", "mount": "/inputs"},
        "result": {"device": "vdc", "uuid": P.media_uuid(nonce, "result"), "bytes": P.RESULT_BYTES,
                   "read_only": False, "initial_files": ["lost+found"], "mount": "/run/asahi629-desktop-result"},
        "root": {"device": "vda", "uuid": P.ROOT_UUID, "bytes": ROOT, "candidate": FROZEN_SHA,
                 "attachment": "separate writable reflink only"},
    }
    need(entry["media"] == expected and len({row["uuid"] for row in expected.values()}) == 3,
         "Exact root, input and result device profiles differ")
    return expected


def verify(plan, root, actor=False):
    need(set(plan) == {"kind", "authority", "execution", "nonce", "revision", "image", "paths", "inputs", "tools",
                       "qemu", "source_files", "reference_files", "host_owner"} and plan["kind"] == PLAN
         and plan["authority"] is None and plan["execution"] == "NOT RUN" and plan["image"] == IMAGE
         and C.matches(plan["revision"], r"[0-9a-f]{40}") and C.matches(plan["nonce"], r"[0-9a-f]{32}"),
         "Wrong unissued host packet")
    bindings = paths(plan, actor)
    inputs = plan["inputs"]
    need(set(inputs) == {"entry", "serial", "packet", "raw_ext4", "kernel"}
         and inputs["entry"]["sha256"] == ENTRY_SHA and inputs["serial"]["pin"]["sha256"] == SERIAL_SHA,
         "Wrong selected service entry or independently verified recovery")
    entry_data = read(bindings["stage"] / "SERVICE-ENTRY.UNISSUED.json", 32 << 10, inputs["entry"])
    entry = P.canonical(entry_data)
    need(entry["kind"] == "ASAHI629_GLIB_DESKTOP_SERVICE_ENTRY_UNISSUED_V1"
         and entry["authority"] is None and entry["execution"] == "NOT RUN" and entry["nonce"] == plan["nonce"],
         "Unexpected service entry staging")
    media_profile(entry)

    def stage_file(name):
        return read(bindings["stage"] / leaf(name), 128 << 10, entry["files"][name])
    guests = {name.removeprefix("guest-inputs/"): ref for name, ref in entry["files"].items() if name.startswith("guest-inputs/")}
    staged = staged_tree(bindings["stage"] / "guest-inputs", guests)
    binding_data, select_data = (staged[name] for name in ("service.binding.json", "service-selection.json"))
    binding, selection = P.canonical(binding_data), P.canonical(select_data)
    P.selected(binding, selection, select_data)
    need(pin(binding_data) == entry["binding"] and entry["boot"]["command_line"] == P.cmdline(selection, binding_data)
         and entry["retained_root"] == selection["sealed_candidate"],
         "Exact service boot binding differs")
    seal = entry["retained_root"]["record"]
    retained = bindings["sealed"] / ROOT_SEALED
    need(seal["sha256"] == FROZEN_SHA and seal["bytes"] == ROOT
         and bindings["sealed"] == (Path("/sealed") if actor else Path(entry["retained_root"]["path"]).parent),
         "Wrong frozen A selection")
    seal_identity = R.same_seal(retained, seal)
    need(root.stat().st_dev == retained.stat().st_dev, "Selected output is not on the reflink filesystem")
    need(entry["boot"]["kernel_inputs"]["transaction_kernel"]["pin"] == inputs["kernel"],
         "Wrong inherited R132 kernel pin")
    read(bindings["kernel"], 12 << 20, inputs["kernel"])
    need(selection["receipts"]["packet"]["pin"] == inputs["packet"], "Signed recovery packet lineage differs")
    read(bindings["packet"] / "PACKET.UNISSUED.json", 128 << 10, inputs["packet"])
    if not actor:
        need(entry["independent_serial"]["pass_receipt"] == inputs["serial"], "Wrong serial admission receipt")
        serial = P.canonical(read(inputs["serial"]["path"], 64 << 10, inputs["serial"]["pin"]))
        need(serial["status"] == "PASS_EMULATED_ASAHI629_RETAINED_COLD_SERIAL_INVERSE_ONLY"
             and serial["candidate_a"] == selection["receipts"]["stopped_a"]["pin"], "Serial recovery is incomplete")
    raw_ext4 = selection["receipts"]["raw_ext4"]
    need(inputs["raw_ext4"] == raw_ext4, "Wrong frozen raw readback")
    if actor:
        raw_ext4 = {"path": "/sealed/raw-ext4.json", "pin": raw_ext4["pin"]}
    a = P.canonical(read(raw_ext4["path"], 512 << 10, raw_ext4["pin"]))
    need(a["root"] == seal and a["state"]["alpm"]["inventory"] == C.CANDIDATE,
         "Frozen candidate observation does not match A")
    need(set(plan["source_files"]) == SOURCE_FILES and set(plan["reference_files"]) == REFERENCE_FILES
         and plan["reference_files"]["raw_ext4.py"]["sha256"] == R.ROOT_READER_SHA,
         "Exact host/actor and recovery reader source closure required")
    for directory, refs in ((bindings["source"], plan["source_files"]), (bindings["references"], plan["reference_files"])):
        for name, ref in refs.items():
            read(directory / leaf(name), 128 << 10, file_ref(ref))
    role, names = ("actor", ACTOR_BINARIES) if actor else ("host", HOST_BINARIES)
    need(set(plan["tools"]) == {"actor", "host"} and set(plan["tools"][role]) == {"/usr/bin/" + name for name in names},
         "Wrong selected host or actor tool set")
    for path, ref in plan["tools"][role].items():
        binary(path, ref)
    bootstrap = {}
    for name in ("asahi629-desktop-services.py", "asahi629-glib-desktop-services.service"):
        key = "clone-bootstrap/" + name
        bootstrap[name] = stage_file(key)
    need(pin(bootstrap["asahi629-desktop-services.py"]) == binding["entry"]
         and pin(staged["source/" + LANE + "service_protocol.py"]) == binding["protocol"],
         "Clone bootstrap or staged protocol bytes differ")
    argv = qemu(plan["nonce"], entry["boot"]["command_line"])
    need(plan["qemu"] == {"argv": argv, "pin": pin(encode(argv))}, "Exact selected QEMU argv differs")
    return SimpleNamespace(paths=bindings, entry=entry, binding=binding_data, selection=selection,
                           stage=staged, bootstrap=bootstrap, a=a, seal_identity=seal_identity, argv=argv)


def grant(authority, plan, selected_pin, host_boot, now, *, remaining=BUDGET):
    need(set(authority) == {"kind", "issuer", "scope", "nonce", "plan", "host_boot", "not_before", "not_after"}
         and authority["kind"] == GRANT and authority["issuer"] == "Root"
         and authority["scope"] == "sole-local-networkmanager-pipewire" and authority["nonce"] == plan["nonce"]
         and authority["plan"] == selected_pin and authority["host_boot"] == host_boot
         and type(authority["not_before"]) is type(authority["not_after"]) is int
         and 0 < authority["not_after"] - authority["not_before"] <= 4 * 3600
         and authority["not_before"] <= now <= authority["not_after"] - remaining,
         "Fresh sole-slot Root authority bound to this host, exact packet and full budget required")


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def scope(nonce):
    return "asahi629-glib-desktop-owner-" + nonce + ".scope"


def name(nonce):
    return "caa-asahi629-glib-desktop-" + nonce
