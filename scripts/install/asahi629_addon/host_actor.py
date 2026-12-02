# SPDX-License-Identifier: MIT
"""Enter the sealed signed actor with the reviewed GNU cp option correction."""

import argparse
from hashlib import sha256
from pathlib import Path
from runpy import run_path
import sys
import time
from types import FunctionType


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
HELPER_ORIGIN = REPO / "scripts/integration/arm16k_perl5423_vm/helper-origin.json"
ROOT = Path("/origin/root.raw")
OUTPUT = Path("/out")
BUNDLE = Path("/packet")
AUTHORITY = Path("/authority/issued.json")
OLD_CLONE = ["/usr/bin/cp", "--reflink=always", "--sparse=always", "--", str(ROOT), str(OUTPUT / "scratch.raw")]


def clone_args(argv):
    if argv[0] != "/usr/bin/cp":
        return argv
    if argv != OLD_CLONE:
        raise ValueError("Unexpected signed-actor clone request")
    return [*argv[:2], "--sparse=auto", *argv[3:]]


def slot_current(start, end, *, now=None):
    observed = time.time() if now is None else now
    if not 0 < start <= observed < end:
        raise ValueError("No current exclusive slot at signed actor entry")


def read_hash(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Bounded actor control required")
    return sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("packet", "authority", "source", "helper-origin"):
        parser.add_argument("--" + field + "-sha256", required=True)
    for field in ("start", "end"):
        parser.add_argument("--slot-" + field + "-unix", type=int, required=True)
    args = parser.parse_args()
    try:
        slot_current(args.slot_start_unix, args.slot_end_unix)
        if (read_hash(Path(__file__), 128 << 10) != args.source_sha256
                or read_hash(HELPER_ORIGIN, 128 << 10) != args.helper_origin_sha256):
            raise ValueError("Add-on actor adapter or frozen helper index differs")
        signed = run_path(str(HERE / "signed.py"))
        command = signed["command"]
        check_signing = signed["reviewed_signing"]

        def in_slot(raw):
            slot_current(args.slot_start_unix, args.slot_end_unix)
            return check_signing(raw)

        def adapted(argv, **kwargs):
            return command(clone_args(argv), **kwargs)

        actor = signed["run_actor"]
        guarded = FunctionType(actor.__code__, actor.__globals__ | {"command": adapted, "reviewed_signing": in_slot}, actor.__name__)
        args.bundle, args.root, args.output, args.authority = BUNDLE, ROOT, OUTPUT, AUTHORITY
        sys.stdout.buffer.write(signed["T"].encoded(guarded(args)))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Guarded add-on actor held: {error}\n")


if __name__ == "__main__":
    main()
