# SPDX-License-Identifier: MIT
"""Independently verify the stopped ScreenCast and Documents Asahi629 result."""

import argparse
from pathlib import Path
import re
from runpy import run_path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
D = SimpleNamespace(**run_path(str(HERE / "stopped_readback.py")))
T, O, G, CAP, need = D.T, D.O, D.G, D.CAP, D.need
CAPSULE = SimpleNamespace(**run_path(str(HERE / "screencast_capsule.py")))
FIELD = "screencast_portal"
LEAF = "screencast-portal.json"
LIMIT = 16 << 10
VALIDATORS = ("receipt.py", "screencast_receipt.py")


def prior_documents(prep, nonce, validate_documents):
    need(prep["documents_stopped"] == CAPSULE.DOCUMENTS_STOPPED, "Expected the exact Documents acceptance pin")
    path = D.sealed_path(prep["paths"]["documents_stopped"])
    prior, pin = D.json_at(path, CAPSULE.DOCUMENTS_STOPPED)
    need(prior["status"] == "PASS_INDEPENDENT_STOPPED_DOCUMENTS_COMMISSIONING" and prior["nonce"] != nonce
         and prior["scope_container_qemu_absent_twice"] is True and prior["restored_packages"] == 629
         and prior["restored_inventory"] == O.lock_ref("rollback.lock") and prior["protected_entries"] == 362
         and prior["protected_platform"] == D.PROTECTED and prior["physical_m2"] == prior["screencast"] == "NOT RUN"
         and T.pin(T.encoded(prior["guest_documents"])) == prior["guest_documents_pin"],
         "Coordinator stopped Documents acceptance differs")
    validate_documents(prior["guest_documents"], prior["nonce"])
    return pin


def selected(work, authority_path, authority_sha, prep_sha):
    need(work == work.parent / "live" and T.ordinary(work).is_dir()
         and authority_path == work.parent / "authority.ROOT.json", "Expected the selected live run and authority paths")
    authority, authority_pin = D.json_at(authority_path, digest=authority_sha)
    prep, prep_pin = D.json_at(work.parent / "PREPARATION.json", authority["preparation"], digest=prep_sha)
    nonce = prep["nonce"]
    need(authority["kind"] == "SCREENCAST_PORTAL_ROOT_AUTHORITY_V1" and authority["issuer"] == "Root"
         and type(nonce) is str and re.fullmatch(r"[0-9a-f]{32}", nonce) and authority["nonce"] == nonce
         and prep["kind"] == "SCREENCAST_PORTAL_PREPARATION_V1" and prep["authority"] is None,
         "Expected a distinct issued ScreenCast authority and unissued preparation")
    plan, _ = D.json_at(work.parent / "guest-plan.json", prep["plan"], cap=O.PLAN_LIMIT)
    need(plan["kind"] == G.BOOT and plan["nonce"] == nonce and plan["manifest"] == prep["preview"]
         and T.pin(T.encoded(plan["media"])) == prep["preview"]
         and plan[FIELD] == {"kind": CAPSULE.KIND, "documents_stopped": CAPSULE.DOCUMENTS_STOPPED},
         "Prepared guest plan, transport or ScreenCast selection differs")
    pins = {name: dict(bytes=size, sha256=digest) for name, (size, digest) in CAPSULE.PINS.items()}
    need(prep["successor"] == pins and prep["preceding_authority"] == D.PRECEDING,
         "Prepared successor or original Asahi629 provenance differs")
    prior, _ = D.json_at(Path(prep["paths"]["preceding_authority"]), D.PRECEDING)
    need(prior["nonce"] != nonce, "ScreenCast invocation reused the original Asahi629 nonce")
    T.read(Path(prep["paths"]["staging"]) / "manifest.json", prep["preview"], cap=O.PLAN_LIMIT, collect=False)
    D.check_sources(prep)
    for name in ("kernel", "config", "device_help"):
        T.read(Path(prep["paths"]["successor_" + name]), pins[name], cap=pins[name]["bytes"], collect=False)
    return authority_pin, prep, prep_pin, plan


def load_validators(prep, plan):
    docs, screencast = (D.load_validator(prep, plan, name) for name in VALIDATORS)
    need(screencast["LEAF"] == LEAF and screencast["LIMIT"] == LIMIT, "ScreenCast receipt export contract differs")
    return docs["validate"], screencast["validate"]


def expected_argv(prep, plan):
    nonce = prep["nonce"]
    part = f"{int(nonce[:8], 16) or 1:08x}-01"
    base = D.C.qemu_argv(D.ACTOR, nonce, part, prep["plan"]["sha256"], plan["code"]["asahi-guest.py"]["sha256"])
    base_digest = CAPSULE.argv_digest(base)
    argv = CAPSULE.derive(base, kind=CAPSULE.KIND, nonce=nonce, base_sha256=base_digest,
                          actor=CAPSULE.ACTOR, pins=CAPSULE.PINS)
    need(prep["base_qemu_sha256"] == base_digest and prep["qemu_sha256"] == CAPSULE.argv_digest(argv),
         "Prepared stock or successor argv digest differs from independent derivation")
    return argv, base_digest


def verify(work, authority_path, authority_sha, prep_sha, terminal_sha):
    authority, prep, prep_pin, plan = selected(work, authority_path, authority_sha, prep_sha)
    nonce = prep["nonce"]
    validate_documents, validate_screen = load_validators(prep, plan)
    docs_pin = prior_documents(prep, nonce, validate_documents)
    argv, base_digest = expected_argv(prep, plan)

    terminal, terminal_pin = D.json_at(work / "owner-terminal.json", digest=terminal_sha)
    invocation, _ = D.json_at(work / "invocation.json", terminal["invocation"])
    live, _ = D.json_at(work / "LIVE-QEMU-ARGV.json", terminal["live_argv"])
    scoped, _ = D.json_at(work / "scoped.json", terminal["scoped"])
    owner = D.custody(terminal, invocation, live, scoped, nonce=nonce, authority=authority, prep=prep_pin,
                      argv=argv, lane="screencast", owner_pass="PASS_SCREENCAST_OWNED_ACTOR")
    D.invocation_paths(invocation, work, prep, authority_path, authority_sha, actor="screencast_actor", additional={
        "/inputs/documents-stopped-pass.json": [prep["paths"]["documents_stopped"], False],
        "/inputs/successor/device-help.log": [prep["paths"]["successor_device_help"], False],
    })
    need(T.read(D.DOCKER, cap=64 << 20, collect=False)["sha256"] == D.DOCKER_SHA,
         "Selected rootless Docker client differs")
    D.independent_absence(*owner, nonce, lane="screencast")
    time.sleep(.2)
    D.independent_absence(*owner, nonce, lane="screencast")

    actor = work / "actor/qt629"
    pins = terminal["raw"]
    need(pins.keys() == {"result", "qemu", "uart"}, "Unexpected owned raw evidence roles")
    qemu, _ = D.json_at(actor / "qemu.json", pins["qemu"])
    D.qemu_result(qemu, terminal["qemu"], argv)
    uart = T.read(actor / "qemu.stdout", pins["uart"], cap=1 << 20)
    report, report_pin = D.json_at(actor / "report.json", terminal["actor_report"], cap=O.PLAN_LIMIT)
    need(report["nonce"] == nonce and report["authority_sha256"] == authority_sha
         and report["status"] == report["transaction_status"] == G.PASS and report["originals_verified"] is True
         and report["base_qemu_sha256"] == base_digest and report["screencast_successor"] == prep["successor"]
         and report["qemu"] == pins["qemu"] and report["serial"] == pins["uart"] and report["result_disk"] == pins["result"]
         and report["cleanup"]["qemu_absent_twice"] is True and report["cleanup"]["disposable_media_absent"] is True
         and not any(report.get(key) for key in ("failure", "cleanup_failure", "signals")),
         "Actor report differs from the exact retired ScreenCast run")

    def validator(value, nonce):
        return validate_screen(value, nonce, validate_documents)

    with TemporaryDirectory(prefix="asahi629-screencast-readback-") as directory:
        output = Path(directory)
        D.read_ext4(actor / "result.raw", pins["result"], nonce, output, leaf=LEAF, limit=LIMIT)
        reviewed, result, count = D.guest_result(output, plan, uart, validator, leaf=LEAF, limit=LIMIT,
                                                 field=FIELD, prefix="SCREENCAST_PORTAL")
        lock = T.read(output / "rollback.lock", O.lock_ref("rollback.lock"), cap=64 << 10)
        packages = T.canonical_lock(lock, 629)
        need(all(packages.get(name) == version for inventory in (result["session"]["packages"], result["sdk"])
                 for name, version in inventory.items()), "ScreenCast vendor and SDK versions differ from the raw inventory")
    need(report["files"] == reviewed["files"] and report[FIELD] == reviewed[FIELD],
         "Actor evidence summary differs from independent raw stopped ScreenCast readback")
    return dict(status="PASS_INDEPENDENT_STOPPED_SCREENCAST_COMMISSIONING", nonce=nonce, authority=authority,
                preparation=prep_pin, owner_terminal=terminal_pin, actor_report=report_pin,
                documents_stopped=docs_pin, raw=pins, live_argv=terminal["live_argv"],
                argv_sha256=CAPSULE.argv_digest(argv), restored_packages=count,
                restored_inventory=O.lock_ref("rollback.lock"), protected_entries=362, protected_platform=D.PROTECTED,
                scope_container_qemu_absent_twice=True, guest_screencast=result, guest_screencast_pin=reviewed[FIELD],
                physical_m2="NOT RUN")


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
        parser.exit(1, "Independent ScreenCast readback held: " + str(error)[:512] + "\n")
    sys.stdout.buffer.write(T.encoded(result))


if __name__ == "__main__":
    main()
