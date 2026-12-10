# SPDX-License-Identifier: MIT
"""Re-attest the same sealed portal candidate after its mount device changes."""

import argparse
import os
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
A = SimpleNamespace(**run_path(str(HERE / "actor.py")))
S = A.S


def observe(root, observation):
    historic = S.sealed_observation(observation)
    dev = root.lstat().st_dev
    S.need(dev != historic["dev"], "The candidate device is unchanged")
    current = historic | {"dev": dev}
    before = S.same_candidate(root, current)
    body = A.disk_pin(root, S.SEALED_ROOT)
    S.need(S.same_candidate(root, current) == before, "Candidate changed during offline re-attestation")
    return {"kind": S.CANDIDATE_REBIND, "historical_observation": S.OBSERVATION, "previous_device": historic["dev"],
            "current_device": dev, "inode": historic["inode"], "body": body,
            "times": dict(zip(("mtime_ns", "ctime_ns"), before[-2:], strict=True))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "observation", "receipt"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    S.need(args.receipt.is_absolute() and args.receipt.parent.resolve(strict=True) == args.receipt.parent
           and not os.path.lexists(args.receipt), "Expected fresh absolute candidate re-attestation receipt")
    data = S.wire(observe(args.root, args.observation))
    S.write(args.receipt, data)
    print(S.wire(S.pin(data)).decode("ascii"), end="")


if __name__ == "__main__":
    main()
