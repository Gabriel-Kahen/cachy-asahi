#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read the archived installer source from Git objects without a checkout."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryFile


HERE = Path(__file__).resolve().parent
SOURCE = "a113f522e6f17ac86daf82193442485e88b69316"
PACKET = "scripts/ci/development/packet.lock.json"
PACKET_SHA = "6892cec93380a9773ecd8b4905227fa5aefb4b3796f68271025166d7a6d5d7e3"
ARCHIVE_REF = "refs/tags/archive/installer-preflight-source-2026-12-03"
ARCHIVE_TAG = "68ce95659551b92ade5145f341a7648821f5bb0f"
ARCHIVE_TIP = "d60a851b3548abd940c0dcbdfacf152629a6532c"
OID = re.compile(rb"[0-9a-f]{40}")
CAP = 8 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git(repository, *arguments):
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_COUNT="0",
                       GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    with TemporaryFile() as output:
        process = subprocess.run(
            ["/usr/bin/git", "--no-optional-locks", "--no-replace-objects", "-c", "protocol.allow=never",
             "-C", repository, *arguments],
            env=environment, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, timeout=15,
        )
        require(process.returncode == 0, "Missing or unreadable Git object for " + " ".join(arguments))
        output.seek(0)
        body = output.read(CAP + 1)
    require(len(body) <= CAP, "Read-only Git output exceeded its bound")
    return body


def digest(body):
    return hashlib.sha256(body).hexdigest()


def archive(repository):
    tag = git(repository, "rev-parse", "--verify", ARCHIVE_REF + "^{tag}").strip()
    require(tag == ARCHIVE_TAG.encode(), "Annotated archive tag changed")
    target = git(repository, "cat-file", "tag", ARCHIVE_TAG).splitlines()
    require(target[:3] == [f"object {ARCHIVE_TIP}".encode(), b"type commit",
                           f"tag {ARCHIVE_REF.removeprefix('refs/tags/')}".encode()],
            "Archived installer tag object changed")
    headers = git(repository, "cat-file", "commit", ARCHIVE_TIP).split(b"\n\n", 1)[0].splitlines()
    require([line for line in headers if line.startswith(b"parent ")] == [f"parent {SOURCE}".encode()],
            "The archive commit no longer directly retains the installer Source")
    return {"tag": ARCHIVE_REF, "object": ARCHIVE_TAG, "tip": ARCHIVE_TIP}


def audit(repository, *, verify_tag=False):
    require(git(repository, "cat-file", "-t", SOURCE) == b"commit\n", "Installer Source must be a Git commit")
    with (HERE / "packet.lock.json").open("rb") as stream:
        raw = stream.read(CAP + 1)
    require(len(raw) <= CAP and digest(raw) == PACKET_SHA, "Local installer registration packet changed")
    packet = json.loads(raw)
    source = packet["source_files"]
    metadata = packet["metadata_pins"]
    require(len(source) == 265 and len(metadata) == 12, "Installer packet inventory changed")
    expected = ({path: (0o644, pin) for path, pin in metadata.items()} |
                {path: (row["mode"], row["sha256"]) for path, row in source.items()} |
                {PACKET: (0o644, PACKET_SHA)})
    for path, pin in metadata.items():
        require(expected[path][1] == pin, f"Installer metadata and source pins disagree for {path}")

    wanted = {name.encode(): value for name, value in expected.items()}
    observed = set()
    for line in git(repository, "ls-tree", "-rz", "--full-tree", SOURCE).split(b"\0"):
        attributes, _, name = line.partition(b"\t")
        if name not in wanted:
            continue
        mode, kind, oid = attributes.split(b" ")
        expected_mode, pin = wanted[name]
        require(name not in observed and mode == f"100{expected_mode:o}".encode()
                and kind == b"blob" and OID.fullmatch(oid), f"Unexpected Git type or mode for {name.decode()}")
        require(digest(git(repository, "cat-file", "blob", oid.decode())) == pin,
                f"Archived installer bytes differ for {name.decode()}")
        observed.add(name)
    require(observed == set(wanted), "Missing selected installer Git paths")
    return {"status": "PASS_ARCHIVED_INSTALLER_SOURCE",
            "source_commit": SOURCE, "packet_sha256": PACKET_SHA, "source_rows": len(source),
            "metadata_pins": len(metadata), "verified_git_blobs": len(observed),
            "archive": archive(repository) if verify_tag else None,
            "authority": None, "installation": "NOT RUN", "hardware_validation": "NOT RUN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=HERE.parents[2])
    parser.add_argument("--verify-tag", action="store_true", help="Also verify the locally retained annotated archive tag")
    args = parser.parse_args()
    try:
        report = audit(args.repository.resolve(strict=True), verify_tag=args.verify_tag)
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Archived installer source refused: {error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
