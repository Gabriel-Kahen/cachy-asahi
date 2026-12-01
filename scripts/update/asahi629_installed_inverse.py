#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Apply a reviewed Asahi629 database inverse inside an owned disposable namespace."""

import argparse
import fcntl
from itertools import islice
import os
from pathlib import Path
from runpy import run_path
import socket
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
PLAN = SimpleNamespace(**run_path(str(HERE / "asahi629_inverse_preview.py")))
ALPM = SimpleNamespace(**run_path(str(HERE / "asahi629_inverse_alpm.py")))
R = SimpleNamespace(**run_path(str(HERE / "asahi629_recovery_rehearsal.py")))
T, E, O = PLAN.T, PLAN.E, PLAN.O
JOURNAL = "inverse.json"
STATE = "cachy-asahi-update-recover"


def private_directory(path):
    info = path.lstat()
    T.need(path == T.ordinary(path) and stat.S_ISDIR(info.st_mode)
           and info.st_uid == 0 and not info.st_mode & 0o022,
           "Expected an owned ordinary target directory")
    return info


def boundary(workspace, root):
    mapped = Path("/proc/self/uid_map").read_text().split()
    T.need(os.getuid() == os.geteuid() == 0 and len(mapped) == 3
           and mapped[0] == "0" and int(mapped[1]) > 0 and mapped[2] == "1"
           and socket.if_nameindex() == [(1, "lo")],
           "An unprivileged mapped root and an isolated loopback network are required")
    T.need(root == workspace / "root" and not private_directory(workspace).st_mode & 0o077,
           "Use a private workspace containing only an owned target root")
    for relative, names in ((".", {"var"}), ("var", {"lib"}), ("var/lib", {"pacman", STATE})):
        path = root / relative
        private_directory(path)
        found = {entry.name for entry in path.iterdir()}
        T.need(found == names or relative == "var/lib" and found == {"pacman"},
               "Expected a database-only target with no package payload")
    db = root / "var/lib/pacman"
    private_directory(db)
    private_directory(db / "local")
    T.need({entry.name for entry in db.iterdir()} <= {"local", "sync", "db.lck"},
           "Unexpected target package database entry")
    return db, root / "var/lib" / STATE


def absent_journal(state):
    if not os.path.lexists(state):
        return
    private_directory(state)
    T.need(not any(state.iterdir()),
           "Existing inverse journal or conflicting state must be independently reconciled")


def sync_path(path, *, directory=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags | (os.O_DIRECTORY if directory else 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def durable_write(state, data, *, previous=None):
    """Publish commit intent without replacing an existing journal; retain it on failure."""
    path = state / JOURNAL
    raw = T.encoded(data)
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if previous is None:
            with path.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        else:
            T.need(T.read(path, T.pin(T.encoded(previous)), cap=64 << 10) == T.encoded(previous),
                   "Commit completed with a conflicting journal")
            with NamedTemporaryFile(prefix=".complete-", dir=state, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        os.fsync(fd)
    finally:
        os.close(fd)
    return T.pin(raw)


def lock_body(rows):
    return "".join(f"{name} {rows[name]}\n" for name in sorted(rows)).encode("ascii")


def database_snapshot(local, versions, transaction):
    """Hash an exact local database while the caller holds ALPM's lock."""
    transaction.check_lock()
    entries = {f"{name}-{version}" for name, version in versions.items()}
    format_file = local / "ALPM_DB_VERSION"
    T.need({item.name for item in islice(local.iterdir(), 635)} == entries | {format_file.name},
           "Expected the exact locked local package database namespace")
    seen = {str(local): T.identity(local.lstat())}
    pins = {format_file.name: T.read(format_file, cap=1024, collect=False, observed=seen)}
    remaining = (128 << 20) - pins[format_file.name]["bytes"]
    for leaf in sorted(entries):
        package = local / leaf
        seen[str(package)] = T.identity(private_directory(package))
        members = list(islice(package.iterdir(), 17))
        T.need(2 <= len(members) <= 16 and {"desc", "files"} <= {member.name for member in members},
               "Invalid locked local package record")
        for member in members:
            T.need(T.NAME.fullmatch(member.name), "Invalid locked local database member")
            pin = T.read(member, cap=min(8 << 20, remaining), collect=False, observed=seen)
            pins[str(member.relative_to(local))] = pin
            remaining -= pin["bytes"]
    T.unchanged(seen)
    transaction.check_lock()
    return T.encoded(pins)


def apply_once(workspace, root, stage, stage_sha256, preview, protected_reference, observed_protected,
               checkpoint, checkpoint_sha256):
    db, state = boundary(workspace, root)
    absent_journal(state)
    inputs = (stage, preview, protected_reference, observed_protected, checkpoint)
    T.need(all(not T.ordinary(path).is_relative_to(workspace) for path in inputs),
           "Use reviewed input locations outside the disposable workspace")
    observed, _ = PLAN.read_checkpoint(checkpoint, checkpoint_sha256)
    T.need(type(observed["generation"]) is dict and observed["generation"].get("sha256") == stage_sha256,
           "Checkpoint belongs to a different updater generation")
    selected, generation = PLAN.RUNNER.pinned_stage(T, stage, stage_sha256)
    with (TemporaryDirectory(prefix="inverse-inputs-", dir=workspace) as directory,
          TemporaryDirectory(prefix="asahi629-recover-", dir="/tmp") as public):
        work, public = Path(directory), Path(public)
        trust = public / "trust"
        env = E.ENV | {"HOME": str(work)}
        try:
            return transact(root, db, state, selected, generation, stage, preview, work, public, protected_reference,
                            observed_protected, checkpoint, checkpoint_sha256)
        finally:
            if trust.is_dir():
                subprocess.run(["/usr/bin/gpgconf", "--homedir", trust, "--kill", "all"],
                               env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True)


def transact(root, db, state, selected, generation, stage, preview, work, public, protected_reference,
             observed_protected, checkpoint, checkpoint_sha256):
    frozen = work / "stage"
    for leaf, ref in selected["files"].items():
        dest = frozen / leaf
        dest.parent.mkdir(parents=True, exist_ok=True)
        R.A["stage_file"](stage / leaf, ref, dest)
    (frozen / E.MANIFEST).write_bytes(T.read(stage / E.MANIFEST, generation, cap=64 << 10))
    signatures = E.authentication(T, O, PLAN.LEGACY.G, public, frozen, selected)
    state.mkdir(mode=0o700, exist_ok=True)
    private_directory(state)
    sync_path(state.parent, directory=True)
    log = state / "alpm.log"
    with ALPM.locked(root, public / "trust", log) as transaction:
        absent_journal(state)
        before, reasons = transaction.inventory()
        local = db / "local"
        initial = database_snapshot(local, before, transaction)
        observed_lock = work / "observed.lock"
        observed_lock.write_bytes(lock_body(before))
        plan = PLAN.prepare(frozen, generation["sha256"], preview, observed_lock, protected_reference,
                            observed_protected, checkpoint, checkpoint_sha256)
        targets = {name: (version, frozen / leaf) for name, (version, leaf, _) in plan["tuples"].items()}
        transaction.prepare(targets)
        T.need(transaction.inventory() == (before, reasons)
               and database_snapshot(local, before, transaction) == initial,
               "Target changed before inverse commit")
        intent = dict(kind="ASAHI629_EXACT_INVERSE_JOURNAL_V1", phase="commit-started",
                      generation=generation, checkpoint=plan["checkpoint"],
                      candidate=plan["candidate"], predecessor=plan["predecessor"],
                      reasons=T.pin(T.encoded(reasons)), protected_reference=plan["protected"],
                      before_database=T.pin(initial), targets=plan["targets"])
        durable_write(state, intent)
        transaction.commit()
        final, final_reasons = transaction.inventory()
        restored = database_snapshot(local, final, transaction)
        T.need(PLAN.inventory(lock_body(final)) == plan["predecessor"] and final_reasons == reasons,
               "Committed inverse failed the exact predecessor or install reason readback")
        E.same_unselected(T, initial, restored, before, final, targets)
        raw_log = T.read(log, cap=128 << 10)
        sync_path(log)
        actions = raw_log.decode("utf-8").splitlines()
        actual = [line.split("[ALPM] ", 1)[1] for line in actions if E.LOG_ACTION.search(line.encode())]
        expected = [f"downgraded {name} ({before[name]} -> {final[name]})" for name in sorted(targets)]
        T.need(sorted(actual) == expected
               and sum(line.endswith("[ALPM] transaction started") for line in actions) == 1
               and sum(line.endswith("[ALPM] transaction completed") for line in actions) == 1,
               "Committed inverse failed the exact ALPM action readback")
        for name in targets:
            path = local / f"{name}-{final[name]}"
            for member in path.iterdir():
                sync_path(member)
            sync_path(path, directory=True)
        sync_path(local, directory=True)
        completed = intent | {"phase": "completed", "after_database": T.pin(restored),
                              "actions": expected, "alpm_log": T.pin(raw_log)}
        journal = durable_write(state, completed, previous=intent)
    return dict(status="PASS_INSTALLED_EXACT_INVERSE_DATABASE_ONLY", authority=None,
                generation=generation, candidate=plan["candidate"], predecessor=plan["predecessor"],
                reasons=completed["reasons"], unchanged_package_records=630, actions=expected,
                protected_observation="retained projection", journal=journal, verified_signatures=signatures)


def main():
    parser = argparse.ArgumentParser(prog="cachy-asahi-update-recover", description=__doc__)
    parser.add_argument("operation", choices=["apply-db-only"])
    for name in ("workspace", "root", "stage", "preview", "protected-reference", "observed-protected", "checkpoint"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("stage-sha256", "checkpoint-sha256"):
        parser.add_argument("--" + name, required=True)
    args = vars(parser.parse_args())
    del args["operation"]
    os.umask(0o077)
    try:
        receipt = apply_once(**args)
    except (KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Asahi629 installed inverse refused: {error}\n")
    sys.stdout.buffer.write(T.encoded(receipt))


if __name__ == "__main__":
    main()
