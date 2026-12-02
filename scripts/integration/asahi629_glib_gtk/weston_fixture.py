# SPDX-License-Identifier: MIT
"""Authenticate the established Weston fixture and its separate capture client."""

from pathlib import Path
from runpy import run_path

BASE = Path(__file__).resolve().parents[1] / "qt612_r132_replacement/weston_fixture.py"
SCREENSHOT = "usr/bin/weston-screenshooter"
scope = run_path(str(BASE))["verify"].__globals__
scope.update(KIND="ASAHI629_GLIB_GTK_WESTON_FIXTURE_V1", FILES=scope["FILES"] | {
    SCREENSHOT: scope["pin"](68168, "ff67121c2b27630e848d63c3b697a71f9440fa3aefc939a75d6e538548797aee")
})
ARCHIVE, verify, stage = (scope[name] for name in ("ARCHIVE", "verify", "stage"))
