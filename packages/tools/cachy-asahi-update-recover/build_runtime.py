#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate or assemble the finite installed Asahi629 inverse runtime."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

ARCHIVE = "runtime.tar.gz"
MANIFEST = "runtime-pins.json"
COMMAND = "cachy-asahi-update-recover"
ENTRY = "scripts/update/asahi629_installed_inverse.py"


def pin(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def members(recipe):
    paths = (recipe / "runtime-members.txt").read_text().splitlines()
    if (sorted(set(paths)) != paths or ENTRY not in paths
            or any(not re.fullmatch(r"scripts/(?:[\w.-]+/)+[\w.-]+\.(?:py|sh)", path)
                   or {"..", "."}.intersection(path.split("/")) for path in paths)):
        raise ValueError("Expected the sorted, finite runtime source list")
    return paths


def generate(recipe, checkout, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Require the full source commit")
    def git(*args):
        return subprocess.check_output(["git", "-C", checkout, *args])
    if git("rev-parse", "--verify", f"{revision}^{{commit}}").decode().strip() != revision:
        raise ValueError("Source revision is not the selected commit")

    pins = {}
    payload = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=payload, mtime=0) as gzip_file:
        with tarfile.open(fileobj=gzip_file, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name in members(recipe):
                tree = git("ls-tree", revision, "--", name).decode().strip().split(maxsplit=3)
                if len(tree) != 4 or tree[0] not in ("100644", "100755") or tree[1] != "blob" or tree[3] != name:
                    raise ValueError(f"Expected a tracked ordinary source: {name}")
                body = git("cat-file", "blob", tree[2])
                if not body or len(body) > 256 << 10 or b"SPDX-License-Identifier: MIT" not in body[:1024]:
                    raise ValueError(f"Unexpected runtime source bytes or license: {name}")
                pins[name] = pin(body)
                info = tarfile.TarInfo(name)
                info.mode = 0o644
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
    raw = payload.getvalue()
    (recipe / ARCHIVE).write_bytes(raw)
    (recipe / MANIFEST).write_bytes(encode({"archive": pin(raw), "files": pins, "source_commit": revision}))


def assemble(recipe, prefix):
    manifest = (recipe / MANIFEST).read_bytes()
    selection = json.loads(manifest)
    payload = (recipe / ARCHIVE).read_bytes()
    if (selection.keys() != {"archive", "files", "source_commit"}
            or not re.fullmatch(r"[0-9a-f]{40}", selection["source_commit"])
            or encode(selection) != manifest
            or list(selection["files"]) != members(recipe)
            or pin(payload) != selection["archive"]):
        raise ValueError("Runtime manifest or archive differs")
    runtime = prefix / "lib/cachy-asahi/update-recover"
    runtime.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        manifest_files = selection["files"]
        entries = archive.getmembers()
        if [entry.name for entry in entries] != list(manifest_files):
            raise ValueError("Runtime archive membership differs")
        for entry in entries:
            expected = manifest_files[entry.name]
            if not entry.isfile() or entry.mode != 0o644 or entry.size != expected["bytes"] or entry.size > 256 << 10:
                raise ValueError(f"Unexpected runtime archive member: {entry.name}")
            data = archive.extractfile(entry).read()
            if pin(data) != expected:
                raise ValueError(f"Runtime archive pin differs: {entry.name}")
            destination = runtime / entry.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            destination.chmod(0o644)
    manifest_path = runtime / MANIFEST
    manifest_path.write_bytes(manifest)
    manifest_path.chmod(0o644)
    launcher = (recipe / "launcher.py.in").read_text()
    token = "@RUNTIME_PINS_SHA256@"
    if launcher.count(token) != 1:
        raise ValueError("Expected a single manifest pin in the launcher")
    command = prefix / "bin" / COMMAND
    command.parent.mkdir(parents=True, exist_ok=True)
    command.write_text(launcher.replace(token, pin(manifest)["sha256"]))
    command.chmod(0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    verbs = parser.add_subparsers(dest="verb", required=True)
    producer = verbs.add_parser("generate")
    producer.add_argument("--checkout", type=Path, required=True)
    producer.add_argument("--revision", required=True)
    materializer = verbs.add_parser("assemble")
    materializer.add_argument("--prefix", type=Path, required=True)
    for verb in (producer, materializer):
        verb.add_argument("--recipe", type=Path, required=True)
    args = parser.parse_args()
    if args.verb == "generate":
        generate(args.recipe, args.checkout, args.revision)
    else:
        assemble(args.recipe, args.prefix)


if __name__ == "__main__":
    main()
