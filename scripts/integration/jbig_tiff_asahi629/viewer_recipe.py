# SPDX-License-Identifier: MIT
"""Stage a viewer-enabled successor of the exact Asahi629 TIFF source."""

import argparse
import json
from pathlib import Path
from runpy import run_path
import shutil

HERE = Path(__file__).resolve().parent
JPEG = run_path(str(HERE / "jpeg_recipe.py"))
INPUTS = run_path(str(HERE / "inputs.py"))
pin, require = JPEG["pin"], JPEG["require"]
VERSION = "4.7.2-1.3"
DEPENDS = {"freeglut": "3.8.0-1", "glu": "9.0.3-3", "libglvnd": "1.7.0-3", "mesa": "1:26.2.4-1"}


def replace(body, old, new):
    require(body.count(old) == 1, "Unexpected TIFF viewer recipe seam: " + old.decode("ascii"))
    return body.replace(old, new, 1)


def successor(package, publication, publication_pin):
    require(pin(package) == JPEG["PKGBUILD_PIN"] and pin(publication) == publication_pin,
            "Exact TIFF JPEG successor and publication source required")
    updated = replace(publication, b"4.7.2-1.1", VERSION.encode("ascii"))
    updated = replace(updated, b"OpenGL/tiffgt, LERC, contrib and docs remain excluded.",
                      b"The optional tiffgt viewer uses the already included OpenGL source.\n"
                      b"The locked Asahi builder needs freeglut, glu and Mesa; freeglut is\n"
                      b"an optional runtime dependency. LERC, contrib and docs remain excluded.")
    package = replace(package, b"pkgrel=1.2\n", b"pkgrel=1.3\n")
    package = replace(package, b"makedepends=(cmake gcc make python)",
                      b"makedepends=(cmake freeglut gcc glu make mesa python)\n"
                      b"optdepends=('freeglut: for using tiffgt')")
    package = replace(package, publication_pin["sha256"].encode("ascii"), pin(updated)["sha256"].encode("ascii"))
    package = replace(package, b"tiff-opengl:BOOL=OFF", b"tiff-opengl:BOOL=ON")
    package = replace(package, b"-Dtiff-opengl=OFF", b"-Dtiff-opengl=ON")
    package = replace(package, b'  cmake --build "$srcdir/build" || return 1\n',
                      b'  cmake --build "$srcdir/build" || return 1\n'
                      b'  [[ -f $srcdir/build/tools/tiffgt && -x $srcdir/build/tools/tiffgt ]] || return 1\n')
    package = replace(package, b"  [[ ! -e $pkgdir/usr/bin/tiffgt ]] || return 1",
                      b"  [[ -f $pkgdir/usr/bin/tiffgt && ! -L $pkgdir/usr/bin/tiffgt && -x $pkgdir/usr/bin/tiffgt ]] || return 1")
    return package, updated


def place(materialized, output):
    read = INPUTS["read"]
    source, target = materialized.absolute(), output.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(), "Ordinary materialized input directory required")
    require(target.parent.resolve(strict=True) == target.parent and not target.is_relative_to(source),
            "Fresh output must be outside the source directory")
    specs = JPEG["source_specs"](read) | {"PKGBUILD": JPEG["PKGBUILD_PIN"]}
    require({path.name for path in source.iterdir()} == specs.keys(), "Expected the exact JPEG successor source closure")
    body = {name: read(source / name, expected) for name, expected in specs.items()}
    body["PKGBUILD"], body["PUBLICATION.md"] = successor(body["PKGBUILD"], body["PUBLICATION.md"], specs["PUBLICATION.md"])
    pins = {name: pin(content) for name, content in body.items()}
    target.mkdir(mode=0o700)
    try:
        for name, content in sorted(body.items()):
            path = target / name
            with path.open("xb") as file:
                file.write(content)
            path.chmod(0o644)
        for name, expected in pins.items():
            require(read(target / name, expected) == body[name], "Output source changed: " + name)
    except BaseException:
        shutil.rmtree(target)
        raise
    return dict(kind="ASAHI629_TIFF_VIEWER_SOURCE_V1", package=JPEG["PACKAGE"], version=VERSION,
                asahi_gl_selection=DEPENDS, parent_files=specs, files=pins,
                archive=None, build="NOT RUN", archive_admission="REBUILD_AND_PIN_REQUIRED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--materialized", type=Path, required=True, help="exact TIFF 4.7.2-1.2 source directory")
    parser.add_argument("--output", type=Path, required=True, help="fresh private viewer source directory")
    args = parser.parse_args()
    try:
        result = place(args.materialized, args.output)
    except (KeyError, OSError, ValueError) as error:
        parser.exit(1, f"Asahi629 TIFF viewer staging refused: {error}\n")
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
