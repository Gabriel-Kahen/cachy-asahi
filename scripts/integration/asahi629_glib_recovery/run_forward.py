# SPDX-License-Identifier: MIT
"""Enter the issued retained-forward Asahi629 actor."""
import argparse
from pathlib import Path
from runpy import run_path

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ("authority", "stage", "selection"):
        parser.add_argument("--" + role, type=Path, required=True)
    for role in ("authority", "selection"):
        parser.add_argument("--" + role + "-sha256", required=True)
    args = parser.parse_args()
    phase = run_path(str(HERE / "forward.py"))
    legacy = phase["S"].legacy()
    return phase["run"](legacy, **vars(args))


if __name__ == "__main__":
    main()
