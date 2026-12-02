# SPDX-License-Identifier: MIT
"""Run ScreenCast with the live Documents mount and helper under one supervisor."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
import shutil
import signal
import stat
import subprocess
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
DOC = SimpleNamespace(**run_path(str(HERE / "commission.py")))
CAPSULE = SimpleNamespace(**run_path(str(HERE / "screencast_capsule.py")))
RECEIPT = SimpleNamespace(**run_path(str(HERE / "screencast_receipt.py")))
PREFLIGHT = SimpleNamespace(**run_path(str(HERE.parent / "qt629_portal_probe/preflight.py")))
HANDOFF = SimpleNamespace(**run_path(str(HERE.parent / "qt629_portal_probe/handoff.py")))
T = DOC.TARGET
P = DOC.P
A = DOC.ATSPI
need = DOC.need
QT = "6.12.0-3"
RUNTIME_CAP = 16 << 10
SESSION_SECONDS = 210
LIFETIME = "scripts/integration/qt629_portal_fuse_probe/lifetime.py"
MATRIX = "scripts/integration/qt629_provider_matrix/checkpoints.py"
MATRIX_FIELD = "qt_provider_screencast"


def encoded_sha(raw):
    return hashlib.sha256(raw).hexdigest()


def copy_sources(stack, nonce, code):
    # The private /tmp is noexec. Stage executable witnesses only on
    # the already verified nosuid/nodev scratch clone.
    path = T / ("qt629-screencast-" + nonce)
    mask = os.umask(0o022)
    try:
        path.mkdir(mode=0o755)
        stack.callback(shutil.rmtree, path)
        for name in sorted(PREFLIGHT.SOURCES | {LIFETIME}):
            pin = code[name]
            raw = P.read(DOC.CODE / name, 128 << 10)
            need(pin == {"bytes": len(raw), "sha256": encoded_sha(raw)}, "ScreenCast source differs: " + name)
            destination = path / name
            destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with destination.open("xb") as stream:
                stream.write(raw)
            destination.chmod(0o444)
        pins = PREFLIGHT.build(HANDOFF, path, cleanup=DOC.L.reap_group)
    finally:
        os.umask(mask)
    return "/" + path.relative_to(T).as_posix(), pins


def run_session(nonce, runtime, documents_probe, bus, store, documents, connector, source, pins,
                *, qt_version=QT, request_nonce=None):
    path = DOC.as_guest(HANDOFF.SEAT_SOCKET)
    need(not os.path.lexists(path), "The private seat socket already exists")
    retired = {}

    def socket_ready():
        if not path.exists():
            return None
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISSOCK(info.st_mode) and info.st_uid == info.st_gid == A.USER,
             "Selected private seatd socket differs")
        return True

    argv = DOC.CHROOT + [str(HANDOFF.SEATD), "-u", "nobody", "-g", "nobody"]
    with DOC.preserving_stack("Seatd retirement also held") as owners:
        seat = owners.enter_context(A.owned(argv, A.ENV | {"SEATD_VTBOUND": "0"}, retired, "seatd",
                                           cleanup=DOC.L.reap_group))
        A.wait(socket_ready, (seat,), 8, "private guest seatd")
        ordinary = HANDOFF.probe_argv(DOC.CHROOT, source, nonce, *CAPSULE.MODE, qt_version,
                                      {name: row["sha256"] for name, row in pins.items()}, seat.pid, False)
        ordinary += ["--documents-runtime", str(runtime), "--documents-bus-pid", str(bus),
                     "--documents-permission-store-pid", str(store), "--documents-pid", str(documents),
                     "--documents-supervisor-pid", str(os.getpid()), "--documents-probe", str(documents_probe),
                     "--documents-probe-sha256", encoded_sha(P.read(DOC.as_guest(documents_probe), 128 << 10))]
        if request_nonce is not None:
            ordinary += ["--request-nonce", request_nonce]
        try:
            done = A.command(ordinary, A.ENV, seconds=SESSION_SECONDS, limit=RUNTIME_CAP, cleanup=DOC.L.reap_group)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            raise ValueError("Ordinary ScreenCast helper held: " + str(error)) from error
        need(done.returncode == 0,
             "Guest ScreenCast held: " + (done.stderr[:768].decode("utf-8", "replace") or f"exit {done.returncode}"))
        need(seat.poll() is None, "The private seatd exited during ScreenCast")
        proof = json.loads(done.stdout, object_pairs_hook=A.unique)
        need(proof["nonce"] == (request_nonce or nonce) and proof["status"] == "PASS" and proof["connector"] == connector
             and proof["physical_m2"] == "NOT RUN", "Incomplete selected shared ScreenCast session")
    path.unlink(missing_ok=True)
    need(not os.path.lexists(path), "The staged seat socket did not retire")
    return proof, retired["seatd"]


def checkpoint(selection, nonce, phase):
    need(selection["nonce"] == nonce, "Selected ScreenCast boot nonce differs")
    if phase is None:
        need(MATRIX_FIELD not in selection and selection["screencast_portal"] == {
            "kind": CAPSULE.KIND, "documents_stopped": CAPSULE.DOCUMENTS_STOPPED},
            "Expected the separately sealed vendor ScreenCast plan")
        return CAPSULE.KIND, QT, None

    need("screencast_portal" not in selection and "documents_portal" not in selection,
         "Qt phase requires a single joined ScreenCast selection")
    raw = P.read(DOC.CODE / MATRIX, 128 << 10)
    need(selection["code"][MATRIX] == {"bytes": len(raw), "sha256": encoded_sha(raw)},
         "Qt phase selector differs from the guest source pin")
    matrix = {"__file__": str(DOC.CODE / MATRIX)}
    exec(compile(raw, str(DOC.CODE / MATRIX), "exec"), matrix)
    need(selection[MATRIX_FIELD] == matrix["plan_selection"](nonce, CAPSULE.DOCUMENTS_STOPPED)
         and phase in selection[MATRIX_FIELD]["phases"], "Expected both exact Qt parity ScreenCast phases")
    provider, version = matrix["PROVIDERS"][phase]
    profile = selection["qt_replacement"]["parity_profile"]
    need(profile["project_version"] == matrix["PROJECT"][1] and profile["official_version"] == QT,
         "Qt phase requires the signed mixed-version profile")
    need((provider, version) in RECEIPT.PROVIDERS, "Unrecognized ScreenCast provider")
    return RECEIPT.PHASE_KIND, version, matrix["phase_nonce"](nonce, phase)


def run(nonce, pin, phase=None):
    # The guest transaction and this supervisor independently reopen the same
    # read-only, nonce-bound worker plan before staging any mount or device.
    plan_raw = P.read(DOC.CODE / "plan.json", 512 << 10)
    need(encoded_sha(plan_raw) == pin, "Selected ScreenCast guest plan changed")
    selection = json.loads(plan_raw, object_pairs_hook=A.unique)
    kind, version, request_nonce = checkpoint(selection, nonce, phase)
    code = selection["code"]
    outcome = {}

    def stage(stack):
        need(A.executable(DOC.as_guest(HANDOFF.SEATD)) == HANDOFF.SEATD_PIN, "Selected ALARM seatd differs")
        card, connector, render = HANDOFF.DEVICES.gpu()
        keyboard = HANDOFF.DEVICES.keyboard()
        need(len(render) == 1, "ScreenCast requires the selected virtio render node")
        nodes = (card, *render, keyboard)
        HANDOFF.add_nodes(stack, nodes)
        HANDOFF.add_shm(stack)
        source, pins = copy_sources(stack, nonce, code)
        outcome.update(binaries=pins, sdk=PREFLIGHT.SDK, devices=[f"{n.relative}={n.major}:{n.minor}" for n in nodes])

        def continuation(nonce, runtime, witness, bus, store, documents, ready):
            proof, retired = run_session(nonce, runtime, witness, bus, store, documents, connector, source, pins,
                                         qt_version=version, request_nonce=request_nonce)
            need(proof["documents"] == {"before": ready, "after": ready, "bus_pid": bus, "permission_store_pid": store},
                 "ScreenCast did not keep the observed Documents mount live through session close")
            outcome.update(session=proof, private_seat=retired)

        return continuation

    documents = DOC.run(nonce, {leaf: code[leaf]["sha256"] for leaf in DOC.SOURCES},
                        binding=CAPSULE.boot_binding, stage_session=stage)
    return dict(kind=kind, status=RECEIPT.STATUS, nonce=request_nonce or nonce,
                documents=documents, screen_cast_staged_retired=True, physical_m2="NOT RUN", **outcome)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--qt-phase", choices=("replacement", "restoration"))
    args = parser.parse_args()

    def interrupted(_signal, _frame):
        raise InterruptedError("ScreenCast supervisor interrupted")

    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        need(re.fullmatch(r"[0-9a-f]{32}", args.nonce) and re.fullmatch(r"[0-9a-f]{64}", args.plan_sha256),
             "Expected the selected guest nonce and plan digest")
        print(json.dumps(run(args.nonce, args.plan_sha256, args.qt_phase), sort_keys=True, allow_nan=False))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, "ScreenCast commissioning held: " + str(error)[:1024] + "\n")


if __name__ == "__main__":
    main()
