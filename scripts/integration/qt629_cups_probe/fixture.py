#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stage the exact ALARM CUPS scheduler and libpaper for an offline raw queue."""

import argparse
from hashlib import sha256
import io
import json
import lzma
import os
from pathlib import Path
from runpy import run_path
import shutil
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory


INTEGRATION = Path(__file__).resolve().parents[1]
A = run_path(str(INTEGRATION / "qt612_vulkan_md4c_successor/arm16k_inputs.py"))
need, pin = A["need"], A["pin"]
CUPS = "cups-2:2.4.20-2-aarch64.pkg.tar.xz"
PAPER = "libpaper-2.2.8-1-aarch64.pkg.tar.xz"
SCOPE = {
    CUPS: (pin(5339188, "d84f8f98060cc6020b66c101cdc463788be69271e49d60ad4926fc1f2f743908"),
           pin(566, "a00c9c115323f19f3d22088c2910a2fbbea5a88fd0d58b81e10cab2d052abac9")),
    PAPER: (pin(49912, "b5ef8ad6e73e2667365a45fe947ef11099553cd8fc456ba55ae85e6cc79d1438"),
            pin(566, "eee883f935d049dc1167171c158f5cc2b1520bae0bb7e7ae23db22faca89c4cc")),
}
SELECTED = {
    CUPS: {"usr/bin/cupsd": 0o700, "usr/bin/lpadmin": 0o755, "usr/bin/cupsaccept": 0o755,
           "usr/share/cups/mime/mime.types": 0o444, "usr/share/cups/mime/mime.convs": 0o444},
    PAPER: {"usr/lib/libpaper.so.2.2.8": 0o755},
}
LINKS = {CUPS: {"usr/bin/cupsdisable": "cupsaccept"},
         PAPER: {"usr/lib/libpaper.so.2": "libpaper.so.2.2.8"}}
PAYLOAD = {
    "usr/bin/cupsaccept": pin(67672, "095467a4886bee29c0f47ba1e496ffea35678226b0b0ade7e72552c527ee3706"),
    "usr/bin/cupsd": pin(527008, "b561628fccc3132da0e2129eab169f9f10c6e5c18c6ac364cf653bd8c5347a4a"),
    "usr/bin/lpadmin": pin(67672, "f45a1aa200b4f9ef8b6c11bed3f348caf8ece1c3070efa10bff0095f2f9e2497"),
    "usr/lib/libpaper.so.2.2.8": pin(67576, "80770e73019150d78ef186712a89b56dccf07faa4ac3ac32f80146b083263c03"),
    "usr/share/cups/mime/mime.convs": pin(1563, "a69d96d4d54efceecb698aac80c5951674d67b1f6bb8fa53d4a33dd90795fce5"),
    "usr/share/cups/mime/mime.types": pin(6251, "ad4cb75ad665b865693aaace4b6d0861429a43c58beeae521e0cc74529d395e0"),
}
TAR_BUDGET = 48 << 20
MEMBER_BUDGET = 1 << 20


def members(archive, name):
    expected, links = SELECTED[name], LINKS[name]
    contents = {}
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 << 20)
    raw = decoder.decompress(archive, max_length=TAR_BUDGET + 1)
    need(0 < len(raw) <= TAR_BUDGET and decoder.eof and not decoder.unused_data,
         "CUPS fixture archive exceeds the selected format or size")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for member in tar:
            path = member.name
            if path not in expected and path not in links:
                continue
            need(path not in contents and (member.uid, member.gid) == (0, 0) and not member.pax_headers,
                 "Duplicate or unexpected owner of fixture payload")
            if path in links:
                need(member.issym() and member.linkname == links[path], "Unexpected fixture symlink target")
                contents[path] = links[path]
            else:
                need(member.isfile() and member.mode == expected[path] and 0 < member.size <= MEMBER_BUDGET,
                     "Unexpected fixture payload mode, type or size")
                with tar.extractfile(member) as stream:
                    body = stream.read(member.size + 1)
                need(pin(len(body), sha256(body).hexdigest()) == PAYLOAD[path], "CUPS fixture archive payload changed")
                contents[path] = body
    need(set(contents) == set(expected) | set(links), "Incomplete CUPS fixture payload")
    return contents


def verify_archives(directory, public_key):
    key_data = A["read"](public_key, A["KEY"])
    selected, signed = {}, {}
    with TemporaryDirectory(prefix="qt629-cups-keyring-") as temporary:
        home = Path(temporary)
        keyring = home / "alarm.gpg"
        keyring.write_bytes(key_data)
        for name, (archive_pin, sig_pin) in SCOPE.items():
            archive, signature = directory / name, directory / (name + ".sig")
            refs = dict(filename=name, signer=A["FINGERPRINT"], archive=dict(path=archive, **archive_pin),
                        signature=dict(path=signature, **sig_pin))
            A["verify_signature"](refs, home, keyring)
            selected.update(members(A["read"](archive, archive_pin), name))
            signed[name] = dict(archive=archive_pin, signature=sig_pin, signer=A["FINGERPRINT"])
    return selected, signed


def stage(directory, public_key, output):
    selected, signed = verify_archives(directory, public_key)
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
         and output.parent.stat().st_uid == os.geteuid() and not output.parent.stat().st_mode & 0o022,
         "Expected a protected owned CUPS fixture parent")
    output.mkdir(mode=0o755)
    metadata = {}
    try:
        for name, body in sorted(selected.items()):
            target = output / name
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            if type(body) is str:
                target.symlink_to(body)
                metadata[name] = dict(target=body)
            else:
                with target.open("xb") as stream:
                    stream.write(body)
                mode = next(group[name] for group in SELECTED.values() if name in group)
                target.chmod(mode)
                metadata[name] = dict(mode=mode, **pin(len(body), sha256(body).hexdigest()))
        (output / "usr/lib/cups").mkdir(mode=0o755)
        check_staged(output, os.geteuid())
    except BaseException:
        shutil.rmtree(output)
        raise
    return dict(kind="QT629_PRIVATE_CUPS_FIXTURE_V1", archives=signed, members=metadata)


def check_staged(root, owner=0):
    files = {path: mode for group in SELECTED.values() for path, mode in group.items()}
    links = {path: target for group in LINKS.values() for path, target in group.items()}
    dirs = {parent for leaf in (*files, *links, "usr/lib/cups/service") for parent in Path(leaf).parents}
    need(root.is_absolute() and set(root.rglob("*")) == {root / leaf for leaf in (*files, *links, *(dirs - {Path(".")}))},
         "CUPS fixture directory contains unexpected paths")
    for leaf in dirs:
        path = root / leaf
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and info.st_uid == owner
             and not info.st_mode & 0o022, "CUPS fixture directory custody changed")
    for leaf, mode in files.items():
        path = root / leaf
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == mode, "CUPS fixture member changed: " + leaf)
        A["verify"](path, PAYLOAD[leaf])
    for leaf, target in links.items():
        path = root / leaf
        need(path.is_symlink() and path.lstat().st_uid == owner and os.readlink(path) == target,
             "CUPS fixture link changed: " + leaf)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive-directory", "public-key", "destination"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(stage(args.archive_directory, args.public_key, args.destination), sort_keys=True))
    except (OSError, ValueError, KeyError, lzma.LZMAError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Private CUPS fixture refused: {error}\n")


if __name__ == "__main__":
    main()
