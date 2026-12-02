# SPDX-License-Identifier: MIT
"""Map frozen Qt phase implementations to their existing guest source roles."""

from pathlib import Path


FUSE = "scripts/integration/qt629_portal_fuse_probe/"
RECEIPT = FUSE + "screencast_receipt.py"
PINS = {
    RECEIPT: {
        "bytes": 8546, "sha256": "cf38e1a0cc44a7604b6daf19a3b68c2b6a3c23c9a1be82bcb192acdeab569ab5",
    },
    FUSE + "screencast_supervisor.py": {
        "bytes": 9373, "sha256": "b09e97e735ab3f21ec4bbc7ecd5a5fb994d8b1a0ac58c22bb4263438fa8b0c6b",
    },
    "scripts/integration/qt629_portal_probe/session.py": {
        "bytes": 31091, "sha256": "2ce6a2d360802d92a9c0e20728c27b13c0ee30eed62aebde1bfde1634735b9f0",
    },
}


def paths(lane):
    return {leaf: lane / "frozen" / Path(leaf).name for leaf in PINS}
