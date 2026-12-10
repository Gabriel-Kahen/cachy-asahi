# SPDX-License-Identifier: MIT
"""Inspect the exact Asahi629 TIFF 4.7.2-1.3 viewer candidate archive as data."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent.parent / "checks")]

from baseline import JBIG_PROVIDER, verify_codecs
from compare import verify_inventory
from materialize import need, read, sha
from prepare import verify_recipe
from verify_packages import (
    LIBRARIES, bind_artifact, check_library, check_notices, check_sources,
    member_bytes, package, parse_elf,
)


SOURCE_RECEIPT = "523eb9c6aa0547b6ed3ff4c72b6b136179a5d56e99c5b0c6565a3f7034c1ad81"
JBIG_ARCHIVE = {"bytes": 143352, "sha256": "98636579a9653b64987646ab2066fb0e4d9763ae44d52984c7d4677827a2af97"}
ALARM_SIGNER = "68B3537F39A313B3E574D06777193F152BDBE6A6"
# These signed archives supply the graphics versions named in the source receipt.
GRAPHICS = {
    "freeglut": ("3.8.0-1", 179092,
                 "e1c520135c3180aab2d41181479307a0cd59e92fd1e40a6d565819b1e5a3a03a",
                 "ed44dfdc1c54ff5e1ee2a0e1cd4aad358b4bd2054e52e4d0826b81511c5781a5"),
    "glu": ("9.0.3-3", 168104,
             "11681b09efcadbdcec919b86ebf1a936a9b4b8b5daeeded0bd716151c2354f40",
             "5240b9f0e3e361a26b079c8834c6cc346885c59cda6ae2fbbdebe5434cf2fe67"),
    "libglvnd": ("1.7.0-3", 315240,
                 "5a163e41583346b55f25de580e10c2edb31f5c8662667531d0e476b7b1336338",
                 "1069fbce37b23197fee87c8f30ce4e867a350388723a4160adfa017cc2c7b48d"),
    "mesa": ("1:26.2.4-1", 12639708,
             "b03b498ba04ef5217299a81a1ef4c1c3582a250fab74848a443b85ba4a352fbd",
             "70b68b0ad743f13cb4e1a3d53e8c7a041a13ab3f387ef830d0735c0883e0cb03"),
}
VIEWER = "usr/bin/tiffgt"
VIEWER_NEEDED = {"libtiff.so.6", "libGL.so.1", "libglut.so.3", "libc.so.6"}
BUILD_EPOCH = "1782568888"


def no_check(_label):
    pass


def pin(body):
    return {"bytes": len(body), "sha256": sha(body)}


def review_source(directory, receipt):
    body = read(receipt, 16 * 1024, no_check)
    need(sha(body) == SOURCE_RECEIPT, "exact viewer source receipt pin")
    source = json.loads(body)
    need(source["kind"] == "ASAHI629_TIFF_VIEWER_SOURCE_V1"
         and source["package"] == "cachy-asahi-libtiff" and source["version"] == "4.7.2-1.3",
         "viewer source identity")
    need(source["asahi_gl_selection"] == {name: row[0] for name, row in GRAPHICS.items()},
         "viewer source graphics selection")
    plan = {"outputs": [{"package": "libtiff", "filename": name, "mode": 0o644, **facts}
                        for name, facts in source["files"].items()]}
    return verify_recipe(directory, "libtiff", plan)


def review_inventory(path, expected):
    lock = read(path, 128 * 1024, no_check)
    need(sha(lock) == expected, "reviewed TIFF builder lock pin")
    verify_inventory(path)
    need(read(path, 128 * 1024, no_check) == lock, "TIFF builder lock changed during review")
    rows = dict(line.split() for line in lock.decode("ascii").splitlines())
    needed = {**{name: facts[0] for name, facts in GRAPHICS.items()}, JBIG_PROVIDER[0]: JBIG_PROVIDER[1]}
    need(set(needed.items()) <= set(rows.items()) and "jbigkit" not in rows,
         "TIFF builder lock lacks selected graphics or exact project JBIG")
    return rows


def check_buildinfo(buildinfo, rows):
    need(buildinfo.get("builddate") == [BUILD_EPOCH] and buildinfo.get("pkgarch") == ["aarch64"]
         and buildinfo.get("buildtool") == ["makepkg"], "TIFF BUILDINFO epoch, architecture or tool")
    entries = buildinfo.get("installed", [])
    installed = []
    for entry in entries:
        nv, _, architecture = entry.rpartition("-")
        need(architecture in {"aarch64", "any"}, "TIFF BUILDINFO package architecture")
        installed.append(nv)
    need(sorted(installed) == sorted(f"{name}-{version}" for name, version in rows.items()),
         "TIFF BUILDINFO differs from the reviewed builder lock")
    providers = GRAPHICS.keys() | {JBIG_PROVIDER[0]}
    need({f"{name}-{rows[name]}-aarch64" for name in providers} <= set(entries),
         "TIFF BUILDINFO graphics or project JBIG architecture differs")


def verify_graphics(cache, keyring):
    files = {}
    for name, (version, size, digest, signature) in GRAPHICS.items():
        archive = f"{name}-{version}-aarch64.pkg.tar.xz"
        files[archive] = {"bytes": size, "sha256": digest}
        files[archive + ".sig"] = {"bytes": 566, "sha256": signature}
    verify_codecs(cache, keyring, {"codec_files": files, "signer_fingerprint": ALARM_SIGNER})
    return {"signer": ALARM_SIGNER, "files": files}


def verify_jbig(archive, signature, keyring, signer):
    need(re.fullmatch(r"[0-9A-F]{40}", signer), "reviewed project JBIG signer fingerprint")
    archive_body = read(archive, JBIG_ARCHIVE["bytes"], no_check)
    need(pin(archive_body) == JBIG_ARCHIVE, "exact project JBIG archive pin")
    signature_body = read(signature, 4096, no_check)
    need(signature_body, "project JBIG detached signature required")
    with tempfile.TemporaryDirectory(prefix="tiff-viewer-verify-") as home:
        result = subprocess.run(
            ["gpgv", "--homedir", home, "--keyring", str(keyring.resolve(strict=True)),
             "--status-fd", "1", str(signature.absolute()), str(archive.absolute())],
            capture_output=True, text=True, timeout=10,
        )
    signers = [line.split()[2] for line in result.stdout.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    need(result.returncode == 0 and signers == [signer], "project JBIG detached signature verification")
    need(read(archive, JBIG_ARCHIVE["bytes"], no_check) == archive_body
         and read(signature, 4096, no_check) == signature_body, "project JBIG input changed during verification")
    return {"signer": signer, "archive": JBIG_ARCHIVE, "signature": pin(signature_body)}


def check_viewer(archive, members):
    member = members.get(VIEWER, {})
    need(member.get("type") == "0" and member.get("mode") == 0o755,
         "ordinary executable tiffgt package member required")
    elf = parse_elf(member_bytes(archive, VIEWER, member))
    need(elf and elf["classification"] == "aarch64-loadable-elf" and elf["type"] in (2, 3)
         and elf["interpreter"] == "/lib/ld-linux-aarch64.so.1" and elf["soname"] is None,
         "native AArch64 tiffgt executable required")
    needed = set(elf["needed"])
    need(VIEWER_NEEDED <= needed and len(needed) == len(elf["needed"])
         and elf["rpath"] is None and elf["runpath"] is None,
         "tiffgt TIFF/GL/GLUT linkage or loader path differs")
    return {"path": VIEWER, "sha256": member["sha256"], "interpreter": elf["interpreter"],
            "needed": sorted(needed)}


def inspect_archive(archive, expected, recipe, review, rows):
    body = read(archive, 16 * 1024 * 1024, no_check)
    need(body and sha(body) == expected, "reviewed TIFF viewer archive pin")
    with tempfile.TemporaryDirectory(prefix="tiff-viewer-archive-") as scratch:
        snapshot = Path(scratch) / archive.name
        snapshot.write_bytes(body)
        result = package(snapshot)
        need(not result["errors"], f"TIFF viewer package checks: {result['errors']}")
        need(result["sha256"] == expected, "TIFF viewer archive snapshot changed")
        inputs = review["input_sha256"]
        errors = bind_artifact(review["metadata"], result, inputs["PKGBUILD"])
        need(not errors, f"TIFF viewer archive and recipe differ: {errors}")
        check_buildinfo(result["metadata"][".BUILDINFO"], rows)
        members = result["members"]
        check_notices(recipe, "libtiff", members, inputs)
        return {
            "archive_sha256": result["sha256"], "recipe_inputs": inputs,
            "corresponding_source_files": check_sources(snapshot, "libtiff", members, inputs),
            "libraries": {soname: check_library(snapshot, soname, members, required)
                          for soname, required in LIBRARIES["libtiff"].items()},
            "viewer": check_viewer(snapshot, members),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("archive", "recipe", "source-receipt", "builder-lock", "graphics-cache",
                   "alarm-keyring", "jbig", "jbig-signature", "project-keyring"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("archive-sha256", "builder-lock-sha256", "project-signer"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    try:
        review = review_source(args.recipe, args.source_receipt)
        rows = review_inventory(args.builder_lock, args.builder_lock_sha256)
        graphics = verify_graphics(args.graphics_cache, args.alarm_keyring)
        jbig = verify_jbig(args.jbig, args.jbig_signature, args.project_keyring, args.project_signer)
        result = inspect_archive(args.archive, args.archive_sha256, args.recipe, review, rows)
        result.update(status="PASS_PASSIVE_TIFF_VIEWER_ARCHIVE_INSPECTION",
                      source_receipt_sha256=SOURCE_RECEIPT, project_jbig=jbig, graphics_inputs=graphics,
                      builder_lock={"sha256": args.builder_lock_sha256, "rows": len(rows)})
        print(json.dumps(result, indent=2, sort_keys=True))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, tarfile.TarError) as error:
        parser.exit(1, f"TIFF viewer archive inspection failed: {error}\n")


if __name__ == "__main__":
    main()
