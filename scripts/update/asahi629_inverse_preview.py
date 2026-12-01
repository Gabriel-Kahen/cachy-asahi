#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Plan the exact Asahi629 maintenance inverse from an externally pinned checkpoint."""

import argparse
from pathlib import Path
from runpy import run_path
import sys
import time
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
RUNNER = SimpleNamespace(**run_path(str(HERE / "asahi629_guest_runner.py")))
LEGACY = RUNNER.J.S.legacy()
POLICY = SimpleNamespace(**run_path(str(HERE / "asahi629_guest_policy.py")))
T, O, E = LEGACY.T, LEGACY.O, RUNNER.E
CHECKPOINT = "ASAHI629_UPDATER_CANDIDATE_CHECKPOINT_V1"


def canonical_json(raw):
    value = T.decode(raw)
    T.need(type(value) is dict and T.encoded(value) == raw, "Expected canonical JSON object")
    return value


def inventory(raw):
    return T.pin(raw) | {"packages": 633}


def read_checkpoint(path, digest):
    raw = T.read(path, cap=4096)
    ref = T.pin(raw)
    T.need(ref["sha256"] == digest, "Checkpoint digest differs")
    record = canonical_json(raw)
    T.need(record.keys() == {"kind", "state", "generation", "inventory", "protected"}
           and record["kind"] == CHECKPOINT, "Invalid candidate checkpoint")
    T.need(record["state"] == "candidate-verified",
           "Candidate checkpoint is unverified or interrupted; reconcile the disposable target")
    return record, ref


def prepare(stage, stage_sha256, preview, observed_lock, protected_reference, observed_protected,
            checkpoint, checkpoint_sha256, *, now=None):
    """Bind a three-package explicit sync plan. The caller owns checkpoint authenticity."""
    observed, checkpoint_pin = read_checkpoint(checkpoint, checkpoint_sha256)
    T.need(type(observed["generation"]) is dict and observed["generation"].get("sha256") == stage_sha256,
           "Checkpoint belongs to a different updater generation")
    stage = T.ordinary(stage)
    preview = T.ordinary(preview)
    selected, stage_pin = RUNNER.pinned_stage(T, stage, stage_sha256)
    T.need(observed["generation"] == stage_pin, "Checkpoint generation pin differs")
    media = canonical_json(T.read(preview / "manifest.json", selected["preview"], cap=O.PLAN_LIMIT))
    O.check_manifest(T, media)
    now = int(time.time()) if now is None else now
    O.check_current_trust(T, media, now)
    test = selected["test"]
    T.need(test["fingerprint"] not in O.HISTORICAL_TEST | {row["fingerprint"] for row in media["keys"].values()},
           "Updater TEST signer must be distinct from Preview trust")
    LEGACY.G.current_test(T, test, now, remaining=LEGACY.G.TIMEOUT)

    predecessor = preview / "rollback.lock"
    rows, _ = POLICY.P["inventories"](dict(before=predecessor, recovery=predecessor,
                                         candidate=preview / "forward.lock"))
    T.need(not rows["before"].keys() & E.BOOTSTRAP.keys(), "Bootstrap package identity overlaps Preview")
    expected = {}
    for name, packages in rows.items():
        joined = packages | E.BOOTSTRAP
        raw = "".join(f"{package} {joined[package]}\n" for package in sorted(joined)).encode("ascii")
        T.canonical_lock(raw, 633)
        expected[name] = inventory(raw)
    T.need(selected["inventories"] == expected, "Stage inventories differ from exact Preview and bootstrap locks")

    actual = T.read(observed_lock, observed["inventory"], cap=64 << 10)
    T.canonical_lock(actual, 633)
    actual_pin = inventory(actual)
    T.need(actual_pin != expected["recovery"], "Target is already at the exact predecessor")
    T.need(actual_pin == expected["candidate"], "Target is outside the exact candidate generation")

    policy = canonical_json(T.read(stage / "policy/packet.json", selected["files"]["policy/packet.json"], cap=1 << 20))
    T.need(policy["preview"] == selected["preview"] and policy["protected_paths"] == POLICY.PROTECTED
           and policy["policy"]["platform_roles"] == POLICY.ROLES, "Stage protected policy differs")
    protected_packages = {name for names in POLICY.ROLES.values() for name in names}
    T.need(not protected_packages & O.REVERSED.keys()
           and all(rows["candidate"][name] == rows["before"][name] for name in protected_packages),
           "Protected package changes require separate coordination")
    reference = canonical_json(T.read(protected_reference, POLICY.PROTECTED, cap=1 << 20))
    paths = reference["rollback"]
    T.need(reference.keys() == {"baseline", "forward", "rollback"}
           and reference["baseline"] == reference["forward"] == paths and len(paths) == 362,
           "Invalid protected-state reference")
    raw = T.read(observed_protected, observed["protected"], cap=1 << 20)
    T.need(raw == T.encoded(paths), "Observed protected paths differ from the predecessor")

    tuples = E.expected_preview(selected, O, "recovery")
    for name, (_, leaf, _) in tuples.items():
        upstream = "rollback/" + Path(leaf).name
        T.need(media["packages"]["rollback"][name] ==
               dict(archive=upstream, scope="vendor", signer=E.ALARM)
               and all(selected["files"][leaf + suffix] == media["files"][upstream + suffix]
                       for suffix in ("", ".sig")), "Recovery archive or vendor signature differs from Preview")
    database = "recovery/recovery.db"
    return dict(kind="ASAHI629_EXACT_INVERSE_PLAN_V1", status="UNISSUED_PREVIEW_ONLY", authority=None,
                generation=stage_pin, checkpoint=checkpoint_pin, candidate=actual_pin,
                predecessor=expected["recovery"], protected=T.pin(raw), repository="recovery",
                database={leaf: selected["files"][leaf] for leaf in (database, database + ".sig")},
                targets=sorted(tuples), tuples=tuples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stage", "preview", "observed-lock", "protected-reference", "observed-protected", "checkpoint"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("stage-sha256", "checkpoint-sha256"):
        parser.add_argument("--" + name, required=True)
    try:
        plan = prepare(**vars(parser.parse_args()))
    except (KeyError, TypeError, OSError, ValueError) as error:
        parser.exit(1, f"Asahi629 inverse preview refused: {error}\n")
    sys.stdout.buffer.write(T.encoded(plan))


if __name__ == "__main__":
    main()
