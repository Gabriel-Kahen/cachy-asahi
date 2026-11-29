#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify or stage the signed Weston fixture for an offline XWayland probe."""

from pathlib import Path
from runpy import run_path


KIND = "QT629_XWAYLAND_WESTON_FIXTURE_VERIFIED_V1"
BASE = Path(__file__).resolve().parents[1] / "qt612_r132_replacement/weston_fixture.py"


def fixture_scope():
    # Each run_path execution has its own globals. Configure this instance only.
    scope = run_path(str(BASE))["verify"].__globals__
    pin = scope["pin"]
    files = scope["FILES"] | {
        "usr/lib/libweston-15/xwayland.so": pin(
            133424, "6db72207ccde3964882c3fba436c6d5674f421e294f845c8195b3096f77a2b4f"),
        "usr/lib/libweston-15/gl-renderer.so": pin(
            198840, "bf45c4c9d3cedcac33300c6c960d18102c3d28ab887f825e58905c5ab0f92ec4"),
    }
    scope.update(FILES=files, KIND=KIND, __doc__=__doc__)
    return scope


FIXTURE = fixture_scope()
ARCHIVE = FIXTURE["ARCHIVE"]
verify, stage = FIXTURE["verify"], FIXTURE["stage"]


if __name__ == "__main__":
    FIXTURE["main"]()
