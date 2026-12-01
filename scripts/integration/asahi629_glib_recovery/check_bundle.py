#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reopen only the small B-guest packet inputs and pinned existing Python sources."""
import argparse
import json
from pathlib import Path
from runpy import run_path
from shutil import copyfile
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("repo", type=Path)
    cli.add_argument("packet", type=Path)
    args = cli.parse_args()
    B = run_path(str(HERE / "guest_b.py"))
    with TemporaryDirectory(dir=HERE) as temp:
        medium = Path(temp)
        for name in ("PACKET.UNISSUED.json", "evidence/glib-payloads.json", "evidence/platform.lock.json",
                     "evidence/original-boot-artifacts.json", "evidence/original.lock", "evidence/candidate.lock"):
            dest = medium / name
            dest.parent.mkdir(exist_ok=True)
            copyfile(args.packet / name, dest)
        code = medium / "code"
        code.mkdir()
        provider = args.repo / "scripts/integration/jbig_tiff_asahi629"
        for name, path in {
            "transaction.py": provider / "transaction.py",
            "guest_entry.py": provider / "guest_entry.py",
            "inputs.py": provider / "inputs.py",
            "asahi-guest-base.py": args.repo / "scripts/install/asahi_maintenance_trial/guest.py",
            "trial.py": args.repo / "scripts/install/overlay583_trial/trial.py",
        }.items():
            copyfile(path, code / name)
        B["Runtime"].__init__.__globals__["INPUT"] = medium
        runtime = B["Runtime"]()
        assert len(runtime.trial.canonical_lock(runtime.candidate, 629)) == 629
        assert len(runtime.trial.canonical_lock(runtime.original, 629)) == 629
        assert all(len(scope) == 13 for scope in runtime.payload.values())
        assert len(runtime.platform) == 362
        (code / "transaction.py").write_text("'altered source'\n")
        try:
            B["Runtime"]()
        except ValueError as error:
            assert "Selected file changed: transaction.py" in str(error)
        else:
            raise AssertionError("unpinned transaction source accepted")
        print(json.dumps({"candidate_rows": 629, "original_rows": 629, "platform_paths": 362,
                          "matched_sonames": 6, "wrong_source_rejected": True, "guest_executed": False}))


if __name__ == "__main__":
    main()
