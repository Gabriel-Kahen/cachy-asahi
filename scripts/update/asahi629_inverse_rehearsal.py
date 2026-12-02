#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rehearse the exact Asahi629 inverse with a private package database."""

import argparse
import os
from pathlib import Path
import re
from runpy import run_path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
PLAN = SimpleNamespace(**run_path(str(HERE / "asahi629_inverse_preview.py")))
R = SimpleNamespace(**run_path(str(HERE / "asahi629_recovery_rehearsal.py")))
T, E, O, G = PLAN.T, PLAN.E, PLAN.O, PLAN.LEGACY.G
PRINT = ("--print-format", "TARGET %n %v %h %l")


def boundary():
    mapping = Path("/proc/self/uid_map").read_text().split()
    T.need(os.getuid() == os.geteuid() == 0
           and len(mapping) == 3 and mapping[0] == "0" and mapping[1].isdigit()
           and int(mapping[1]) > 0 and mapping[2] == "1",
           "Use a private user namespace mapped from an unprivileged account")
    T.need(socket.if_nameindex() == [(1, "lo")], "Use a private network namespace with only loopback")
    return int(mapping[1])


def target_rows(raw, work, expected):
    selected = {f"TARGET {name} {version} {digest} {(work / leaf).as_uri()}"
                for name, (version, leaf, digest) in expected.items()}
    rows = [row for row in raw.decode().splitlines() if row.startswith("TARGET ")]
    T.need(len(rows) == len(selected) and set(rows) == selected,
           "Prepared ALPM targets differ from the selected version, hash or file URL")
    return sorted(rows)


def read_inventory(work, env, conf, count):
    raw = R.query(work, env, conf, "-Q")
    return raw, T.canonical_lock(raw, count)


def write_record(path, value):
    raw = T.encoded(value)
    with path.open("xb") as out:
        out.write(raw)
    return T.pin(raw)


def run(capture, stage, stage_sha256, preview, protected_reference, workspace):
    uid = boundary()
    paths = tuple(T.ordinary(path) for path in (capture, stage, preview, protected_reference, workspace))
    capture, stage, preview, protected_reference, workspace = paths
    owner = workspace.stat()
    T.need(workspace.is_dir() and owner.st_uid == 0 and owner.st_mode & 0o077 == 0
           and re.fullmatch(r"/[A-Za-z0-9_.\-/]+", str(workspace))
           and all(not workspace.is_relative_to(path) for path in paths[:-1]),
           "Expected an owned private work parent with an unambiguous file URL")
    selected, generation = PLAN.RUNNER.pinned_stage(T, stage, stage_sha256)
    # GnuPG agent sockets need a short path. The temporary home contains only public keys.
    with (TemporaryDirectory(prefix="inverse-", dir=workspace) as directory,
          TemporaryDirectory(prefix="asahi629-inverse-trust-", dir="/tmp") as public):
        work, public = Path(directory), Path(public)
        env = dict(R.A["ENV"], HOME=str(work))
        try:
            receipt = transact(capture, stage, preview, protected_reference, work, public, env, selected, generation)
        finally:
            trust = public / "trust"
            if trust.is_dir():
                subprocess.run(["/usr/bin/gpgconf", "--homedir", trust, "--kill", "all"],
                               env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True)
    T.need(not work.exists() and not public.exists(), "Disposable database or trust home retirement failed")
    return receipt | {"disposable_root_absent": True, "mapped_host_uid": uid, "network": ["lo"]}


def transact(capture, stage, preview, protected_reference, work, public, env, selected, generation):
    for name, pin in selected["files"].items():
        destination = work / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        R.A["stage_file"](stage / name, pin, destination)
    signatures = E.authentication(T, O, G, public, work, selected)
    root = work / "root"
    local = root / R.DB / "local"
    cache = work / "cache"
    cache.mkdir()
    original = R.copy_capture(capture, local, O.lock_ref("rollback.lock"))
    conf = R.config(work, public / "trust")
    _, original_rows = read_inventory(work, env, conf, 629)

    def pacman(config, *args):
        return R.pacman(work, env, config, *args).stdout

    def snapshot():
        return T.local_database_snapshot(local, count=633)

    bootstrap = E.archives(work, selected, "bootstrap")
    targets = b"".join(f"{name} {version}\n".encode() for name, version in sorted(E.BOOTSTRAP.items()))
    T.need(R.query(work, env, conf, "-Up", "--print-format", "%n %v", *bootstrap) == targets,
           "Expected the four exact runtime package records")
    pacman(conf, "-U", "--dbonly", "--noscriptlet", *bootstrap)
    before, before_rows = read_inventory(work, env, conf, 633)
    inventories = selected["inventories"]
    T.need(PLAN.inventory(before) == inventories["before"], "Exact bootstrap inventory differs")
    before_db = snapshot()
    R.unchanged_rows(original, before_db, original_rows, before_rows, E.BOOTSTRAP)
    reasons = R.query(work, env, conf, "-Qqe")

    candidate_config = R.config(work, public / "trust", "candidate")
    pacman(candidate_config, "-Sy")
    forward_targets = target_rows(pacman(candidate_config, "-Sup", *PRINT), work,
                                  E.expected_preview(selected, O, "candidate"))
    pacman(candidate_config, "-Su", "--dbonly", "--noscriptlet")
    candidate, candidate_rows = read_inventory(work, env, conf, 633)
    candidate_db = snapshot()
    T.need(PLAN.inventory(candidate) == inventories["candidate"]
           and R.query(work, env, conf, "-Qqe") == reasons, "Exact candidate checkpoint differs")
    R.unchanged_rows(before_db, candidate_db, before_rows, candidate_rows, O.REVERSED)

    reference = PLAN.canonical_json(T.read(protected_reference, PLAN.POLICY.PROTECTED, cap=1 << 20))
    projected = work / "projected-protected.json"
    protected = write_record(projected, reference["rollback"])
    observed_lock = work / "observed-candidate.lock"
    observed_lock.write_bytes(candidate)
    checkpoint = dict(kind=PLAN.CHECKPOINT, state="candidate-verified",
                      generation=generation, inventory=T.pin(candidate), protected=protected)
    log = work / "pacman.log"
    forward_log = T.read(log, cap=256 << 10)
    sync = root / R.DB / "sync"
    sync_before = sorted(path.name for path in sync.iterdir())

    def prepare(path, digest):
        return PLAN.prepare(stage, generation["sha256"], preview, observed_lock,
                            protected_reference, projected, path, digest)

    refusals = {}
    for state in ("commit-started", "post-commit-unverified"):
        path = work / (state + ".json")
        ref = write_record(path, checkpoint | {"state": state})
        try:
            prepare(path, ref["sha256"])
        except ValueError as error:
            T.need("unverified or interrupted" in str(error), "Wrong interruption refusal")
            refusals[state] = str(error)
        else:
            raise ValueError("Interrupted candidate checkpoint was accepted")
        T.need(snapshot() == candidate_db and T.read(log, cap=256 << 10) == forward_log
               and sorted(path.name for path in sync.iterdir()) == sync_before,
               "Interrupted checkpoint changed the disposable ALPM database or journal")

    path = work / "verified-candidate.json"
    checkpoint_pin = write_record(path, checkpoint)
    plan = prepare(path, checkpoint_pin["sha256"])
    T.need(plan["authority"] is None and plan["repository"] == "recovery"
           and plan["generation"] == generation and plan["candidate"] == inventories["candidate"]
           and plan["predecessor"] == inventories["before"]
           and plan["targets"] == sorted(O.REVERSED), "Unexpected unissued inverse plan")

    recovery_config = R.config(work, public / "trust", "recovery")
    pacman(recovery_config, "-Sy")
    inverse_targets = target_rows(pacman(recovery_config, "-Sp", *PRINT, *plan["targets"]), work, plan["tuples"])
    T.need(snapshot() == candidate_db, "Inverse preview changed the local candidate database")
    pacman(recovery_config, "-S", "--dbonly", "--noscriptlet", *plan["targets"])
    restored, restored_rows = read_inventory(work, env, conf, 633)
    restored_db = snapshot()
    T.need(restored == before and R.query(work, env, conf, "-Qqe") == reasons,
           "Inverse failed to restore the exact inventory and package install reasons")
    R.unchanged_rows(before_db, restored_db, before_rows, restored_rows, O.REVERSED)
    R.check_namespace(root)
    T.need(T.local_database_snapshot(capture / "local", count=629) == original,
           "Retained ALPM capture changed")
    log_body = T.read(log, cap=256 << 10)
    actions = E.verify_alpm_actions(T, O, log_body)
    return dict(kind="ASAHI629_EXACT_INVERSE_REHEARSAL_V1", status="PASS_DATABASE_ONLY",
                authority=None, generation=generation, signatures=signatures, plan=plan,
                inventories=dict(before=PLAN.inventory(before), candidate=PLAN.inventory(candidate),
                                 restored=PLAN.inventory(restored)),
                databases=dict(original=T.pin(original), before=T.pin(before_db), candidate=T.pin(candidate_db),
                               restored=T.pin(restored_db), unselected_records_unchanged=630),
                explicit_install_reasons=T.pin(reasons), forward_targets=forward_targets, inverse_targets=inverse_targets,
                interruption_controls=refusals, interruption_local_database_unchanged=True,
                alpm_log=T.pin(log_body), actions=actions, protected_observation="retained projection",
                payload_transactions=0, scriptlets="NOT RUN", hooks="NOT RUN",
                installed_updater="NOT RUN", boot_session_recovery="NOT RUN")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "stage", "preview", "protected-reference", "workspace"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--stage-sha256", required=True)
    os.umask(0o077)
    try:
        result = run(**vars(parser.parse_args()))
    except (KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Asahi629 inverse rehearsal refused: {error}\n")
    sys.stdout.buffer.write(T.encoded(result))


if __name__ == "__main__":
    main()
