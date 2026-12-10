# SPDX-License-Identifier: MIT
"""Prepare one candidate portal selection without granting or launching it."""

import argparse
import json
import os
from pathlib import Path
import re
from runpy import run_path
import secrets
import stat
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
P = SimpleNamespace(**run_path(str(HERE / "projection.py")))
G = SimpleNamespace(**run_path(str(HERE / "guest.py")))
PLATFORM = SimpleNamespace(**run_path(str(REPO / G.PLATFORM)))
CAPSULE = SimpleNamespace(**run_path(str(REPO / (P.FUSE + "screencast_capsule.py"))))
C = SimpleNamespace(**run_path(str(REPO / "scripts/install/overlay583_trial/controller.py")))
need, read, pin = PLATFORM.need, PLATFORM.read, PLATFORM.pin
PREPARATION = "ASAHI629_CANDIDATE_GLIB_PORTAL_PREPARATION_UNISSUED_V1"
CANDIDATE_REBIND = "ASAHI629_CANDIDATE_GLIB_PORTAL_DEVICE_REBIND_V1"
REBIND_LEAF = "candidate-device-rebind.json"
# The independently retained cold-generic control root used by Documents and ScreenCast.
CONTROL = {"bytes": 1610612736, "sha256": "825613f10f54f560f78fdd9829cecd93ef967c26e37d3a6f62dc260ec9028b1c"}
SEALED_ROOT = {"bytes": 16 << 30,
               "sha256": "37b49fac9a24d74bb141cdebce2c38ba19a2b84e64b9ad430d1c18a981cfad4a"}
SEALED_UUID = "725346d2-f127-47bc-b464-9dd46155e8d6"
SEALED_STATE = "194ee4321e48ae744481fd04c3ac40c6517c59b20a8ac23ed2a8b15347b6014f"
OBSERVATION = {"bytes": 1372, "sha256": "e7230d56f127e016a17e1290f44af19ef373daf8ba7c16db8020d919fad52165"}
SERVICE_PASS = "b027202de7eb1af711fd243838c19447445b3bda67b38708ce04266ed8d859e2"
PREVIEW = "ca7226387caad15508c2a1853a5a75c996f366cc824713e7b1095aef90a921f8"
NATIVE_PREVIEW = "ca1ebd5ac6360d68cbab801ebddd731c823692746d64cc0b4a5d20795f250ebe"
SERVICE_INPUTS = {
    "candidate.lock": {"bytes": 12346, "sha256": "3aeb313b24962fc55b50864f0e5409e8264d5cd30e708cbfa17859128da4fad7"},
    "platform.lock.json": {"bytes": 88933, "sha256": "b4d84a4eacba5e57264bdaca91b68034e87cbd4d997975c55e1f2da3688218a7"},
    "service.binding.json": {"bytes": 702, "sha256": "b8ba2110c09ec686bddea767510b501c59b27a4c518ac1635945a223d941c567"},
}
RUNTIME_FILES = {
    C.RUNTIME_PACKAGES[0]: {"bytes": 13588352, "sha256": "5e00dbb30ab55fd160d64205e1f3418c8bcf5b295ff07bf9af7ad4ab85bc6984"},
    C.RUNTIME_PACKAGES[1]: {"bytes": 93808, "sha256": "388611eba7f9b0dddcc03adb4f28bcb8fd2c42fbd8c930ca6b9b0f9e4ece0f1e"},
}
PRIOR = {"documents-stopped-pass.json": CAPSULE.DOCUMENTS_STOPPED, "candidate-observation.json": OBSERVATION}
GUEST_FILES = {P.LANE + "guest.py", G.PLATFORM}
PLATFORM_SHA = "c17692f2a2ac40dec82b39eaf3b5f2ada438525745b3774c3c60d97fb169bc76"
HOST_SOURCES = {
    *(P.LANE + name for name in ("actor.py", "owner.py", "projection.py", "rebind.py", "selection.py", "stopped.py")),
    "scripts/install/overlay583_trial/controller.py", "scripts/install/overlay583_trial/trial.py",
    *("scripts/integration/arm16k_perl5423_vm/" + name for name in (
        "contracts.py", "runtime.py", "helper-origin.json", "frozen/owned_process.py", "frozen/independent_readback.py")),
    *("scripts/integration/qt612_r132_replacement/" + name for name in (
        "launch.py", "controller.py", "receipt.py", "host_stage.py", "export.py")),
    "scripts/integration/asahi629_glib_recovery/raw_ext4.py",
}
OUT = Path("/out/qt629")


def wire(value):
    return (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode("ascii")


def unique(pairs):
    value = dict(pairs)
    need(len(value) == len(pairs), "Duplicate selection field")
    return value


def selected(path, expected=None, *, cap=128 << 10, canonical=False):
    data = read(path, cap)
    observed = pin(data)
    need(expected is None or observed == expected or observed["sha256"] == expected,
         "Selected file bytes differ: " + path.name)
    value = json.loads(data, object_pairs_hook=unique)
    need(not canonical or wire(value) == data, "Noncanonical selection: " + path.name)
    return value, observed


def write(path, body):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(body)
    path.chmod(0o444)


def stage_file(source, destination, ref):
    body = read(source, ref["bytes"])
    need(pin(body) == ref, "Selected input differs: " + source.name)
    write(destination, body)


def code_files(profile=P.COMBINED):
    output = P.project(REPO, profile)
    output.update({leaf: read(REPO / leaf, 128 << 10) for leaf in GUEST_FILES})
    if profile == P.NATIVE_ONLY:
        guest = P.LANE + "guest.py"
        output[guest] = P.native_guest(output[guest])
    need(pin(output[G.PLATFORM])["sha256"] == PLATFORM_SHA, "Frozen platform checker differs")
    return output


def guest_labels(profile):
    return (P.NATIVE_GUEST, P.NATIVE_STATUS) if profile == P.NATIVE_ONLY else G.REPORTS[profile]


def preview_digest(profile):
    return NATIVE_PREVIEW if profile == P.NATIVE_ONLY else PREVIEW


def host_sources():
    return {leaf: pin(read(REPO / leaf, 128 << 10)) for leaf in sorted(HOST_SOURCES)}


def same_candidate(path, seal, *, owner=True):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and stat.S_IMODE(info.st_mode) == 0o400 and (not owner or info.st_uid == os.getuid())
         and (info.st_dev, info.st_ino, info.st_size, info.st_nlink) ==
         (seal["dev"], seal["inode"], seal["bytes"], seal["nlink"]), "Sealed candidate inode changed")
    if "rebound_times" in seal:
        need({"mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns} == seal["rebound_times"],
             "Re-attested candidate timestamps changed")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def sealed_observation(path):
    value, _ = selected(path, OBSERVATION)
    seal = value["sealed"]
    need(all(seal[key] == wanted for key, wanted in SEALED_ROOT.items())
         and seal["uuid"] == SEALED_UUID and seal["state_sha256"] == SEALED_STATE
         and seal["fsck_exit"] == 0 and seal["nlink"] == 1 and value["owner"]["natural"] is True,
         "Sealed candidate provenance differs")
    return seal


def candidate_seal(observation, rebind=None, expected=None):
    seal = sealed_observation(observation)
    need((rebind is None) == (expected is None), "An independently approved candidate re-attestation digest is required")
    if rebind is None:
        return seal, None
    receipt, observed = selected(rebind, expected, cap=2048, canonical=True)
    need(type(receipt) is dict and receipt.keys() == {"kind", "historical_observation", "previous_device",
         "current_device", "inode", "body", "times"}, "Malformed candidate re-attestation")
    times = receipt["times"]
    dev = receipt["current_device"]
    need(receipt["kind"] == CANDIDATE_REBIND and receipt["historical_observation"] == OBSERVATION
         and type(receipt["previous_device"]) is int and receipt["previous_device"] == seal["dev"]
         and type(dev) is int and dev > 0 and dev != seal["dev"]
         and type(receipt["inode"]) is int and receipt["inode"] == seal["inode"]
         and receipt["body"] == SEALED_ROOT and type(times) is dict and times.keys() == {"mtime_ns", "ctime_ns"}
         and all(type(value) is int and value > 0 for value in times.values()), "Candidate re-attestation differs")
    return seal | {"dev": dev, "rebound_times": times}, observed


def qemu(plan, worker):
    nonce = plan["nonce"]
    part = f"{int(nonce[:8], 16) or 1:08x}-01"
    stock = C.qemu_argv(OUT, nonce, part, pin(wire(plan))["sha256"], worker["sha256"])
    return CAPSULE.derive(stock, kind=CAPSULE.KIND, nonce=nonce, base_sha256=CAPSULE.argv_digest(stock),
                          actor=CAPSULE.ACTOR, pins=CAPSULE.PINS)


def prepare(args):
    nonce = args.nonce or secrets.token_hex(16)
    need(re.fullmatch(r"[0-9a-f]{32}", nonce), "Expected an independent 128-bit nonce")
    rebind = args.candidate_rebind
    paths = [args.output, args.root, args.control, args.kernel, args.config, args.device_help,
             args.documents, args.observation, args.service, args.preview]
    if rebind is not None:
        paths.append(rebind)
    for path in paths:
        need(path.is_absolute() and re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(path)), "Expected literal absolute paths")
    need(args.output.parent.resolve(strict=True) == args.output.parent and not os.path.lexists(args.output),
         "Expected fresh private staging output")
    digest = args.candidate_rebind_sha256
    need(digest is None or re.fullmatch(r"[0-9a-f]{64}", digest), "Expected a lowercase candidate re-attestation SHA-256")
    seal, rebind_pin = candidate_seal(args.observation, rebind, digest)
    same_candidate(args.root, seal)
    need(args.control.resolve(strict=True) == args.control and args.control.is_file()
         and args.control.stat().st_size == CONTROL["bytes"], "Selected control root geometry differs")
    service, service_pin = selected(args.service / "COORDINATOR-STOPPED-READBACK.json", SERVICE_PASS)
    docs, _ = selected(args.documents, CAPSULE.DOCUMENTS_STOPPED)
    need(service["status"] == "PASS_STOPPED_ASAHI629_GLIB_SERVICES_ONLY"
         and service["run"]["sealed_root_sha256"] == SEALED_ROOT["sha256"]
         and service["stopped_root"]["state_sha256"] == SEALED_STATE and service["protected_entries"] == 362
         and service["checks"] == {"networkmanager": "PASS", "pipewire": "PASS"}
         and docs["status"] == "PASS_INDEPENDENT_STOPPED_DOCUMENTS_COMMISSIONING"
         and docs["scope_container_qemu_absent_twice"] is True
         and nonce not in (docs["nonce"], service["run"]["nonce"]), "Independent prerequisite provenance differs")
    preview, preview_pin = selected(args.preview / "manifest.json", preview_digest(args.profile), cap=512 << 10)
    need(all(preview["files"].get(name) == expected for name, expected in RUNTIME_FILES.items()),
         "The reviewed control runtime archive references differ")
    successors = {role: getattr(args, role) for role in ("kernel", "config", "device_help")}
    code = code_files(args.profile)
    plan = {"kind": guest_labels(args.profile)[0], "profile": args.profile, "nonce": nonce, "candidate": seal,
            "inputs": SERVICE_INPUTS,
            "code": {leaf: pin(body) for leaf, body in code.items()},
            "screencast_portal": {"kind": CAPSULE.KIND, "documents_stopped": CAPSULE.DOCUMENTS_STOPPED},
            "physical_m2": "NOT RUN", "composition_approval": "UNAPPROVED"}
    source = args.service / "entry/guest-inputs"
    boot = read(HERE / "boot-init.sh", 32 << 10)
    argv = qemu(plan, plan["code"][P.LANE + "guest.py"])
    args.output.mkdir(mode=0o700)
    stage = args.output / "stage"
    for leaf, body in code.items():
        write(stage / "code" / leaf, body)
    for leaf, ref in SERVICE_INPUTS.items():
        stage_file(source / leaf, stage / "code/data" / leaf, ref)
    for leaf, ref in RUNTIME_FILES.items():
        stage_file(args.preview / leaf, stage / "archives" / leaf, ref)
    for role, source_path in successors.items():
        size, digest = CAPSULE.PINS[role]
        stage_file(source_path, stage / "successor" / role, {"bytes": size, "sha256": digest})
    for leaf, source_path in (("documents-stopped-pass.json", args.documents), ("candidate-observation.json", args.observation)):
        stage_file(source_path, stage / leaf, PRIOR[leaf])
    previous = {"service": service_pin, "preview_transport": preview_pin, **PRIOR}
    if rebind_pin is not None:
        stage_file(rebind, stage / REBIND_LEAF, rebind_pin)
        previous[REBIND_LEAF] = rebind_pin
    write(stage / "code/plan.json", wire(plan))
    write(stage / "boot-init.sh", boot)
    prepared = {"kind": PREPARATION, "authority": "UNISSUED", "nonce": nonce, "plan": pin(wire(plan)),
                "root": {"path": str(args.root), "seal": seal}, "control": {"path": str(args.control), "pin": CONTROL},
                "previous": previous,
                "boot": pin(boot), "host_sources": host_sources(), "actor_image": CAPSULE.ACTOR, "expected_qemu": argv,
                "qemu_sha256": CAPSULE.argv_digest(argv), "guest_launches": 0}
    write(args.output / "preparation.json", wire(prepared))
    return pin(wire(prepared))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("device-help", "kernel", "config", "root", "control", "documents", "observation", "service", "preview", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--nonce")
    parser.add_argument("--candidate-rebind", type=Path)
    parser.add_argument("--candidate-rebind-sha256")
    parser.add_argument("--profile", choices=P.PROFILES, default=P.COMBINED)
    print(wire(prepare(parser.parse_args())).decode("ascii"), end="")


if __name__ == "__main__":
    main()
