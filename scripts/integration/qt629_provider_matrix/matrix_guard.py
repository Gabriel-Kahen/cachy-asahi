# SPDX-License-Identifier: MIT
"""Select the matrix replay lane in the pinned attempt-08 owner source."""

from hashlib import sha256
from pathlib import Path


ORIGINAL_PIN = {"bytes": 26801, "sha256": "ac1b7f932c8a822352d8b5ab1330f97de1a4398dc4e9a62821590b6101cf9b0f"}
LANE = "qt629-provider-matrix"
ACTOR_ENTRY = "/src/scripts/integration/qt629_provider_matrix/matrix_actor.py"
REPLAY_CASES = ("cold", "warm")

SOURCE_SELECTOR = rb'''HERE = Path(__file__).resolve().parent
SOURCE_NAME = os.environ.get("CACHY_SCREENCAST_SOURCE", "source")
if re.fullmatch(r"source(?:-[0-9]{2})?", SOURCE_NAME) is None:
    raise ValueError("Expected an exact private ScreenCast source selection")
SOURCE = HERE / SOURCE_NAME
if SOURCE.resolve(strict=True) != SOURCE or not SOURCE.is_dir():
    raise ValueError("ScreenCast source must be a canonical private sibling directory")
'''


def render(raw, source_root):
    """Render a deterministic, cold/warm-only owner while preserving its guards."""
    if type(raw) is not bytes or {"bytes": len(raw), "sha256": sha256(raw).hexdigest()} != ORIGINAL_PIN:
        raise ValueError("Attempt 08 owner source pin differs")
    if not (source_root.is_absolute() and source_root.resolve(strict=True) == source_root and source_root.is_dir()):
        raise ValueError("Canonical matrix source directory required")
    selection = (f"SOURCE = Path({str(source_root)!r})\n"
                 "if SOURCE.resolve(strict=True) != SOURCE or not SOURCE.is_dir():\n"
                 "    raise ValueError('Canonical matrix source directory required')\n").encode()
    replacements = (
        (SOURCE_SELECTOR, selection),
        (b'CASES = ("cold", "warm", "live")', f"CASES = {REPLAY_CASES!r}".encode()),
        (b'HOLD = "HOLD_SCREENCAST_OWNER"', b'HOLD = "HOLD_QT629_PROVIDER_MATRIX_OWNER"'),
        (b'tail = f"qt629-screencast-{case}-{nonce}"', f'tail = f"{LANE}-{{case}}-{{nonce}}"'.encode()),
        (b'entry = "/src/scripts/integration/qt629_portal_fuse_probe/screencast_actor.py"',
         f"entry = {ACTOR_ENTRY!r}".encode()),
        (b'"org.cachy-asahi.qt629.phase": "screencast-" + case',
         f'"org.cachy-asahi.qt629.phase": "{LANE}-" + case'.encode()),
        (b'env=os.environ | {"CACHY_SCREENCAST_SOURCE": SOURCE.name}', b'env=os.environ'),
    )
    for before, after in replacements:
        if raw.count(before) != 1:
            raise ValueError("Expected one exact attempt 08 owner selection seam")
        raw = raw.replace(before, after, 1)
    compile(raw, "matrix-owner.py", "exec")
    return raw
