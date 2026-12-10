# SPDX-License-Identifier: MIT

import os
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


R = run_path(str(Path(__file__).with_name("jpeg_recipe.py")))
I = run_path(str(Path(__file__).with_name("inputs.py")))
VIEWER = run_path(str(Path(__file__).with_name("viewer_recipe.py")))
PARENT = Path(__file__).resolve().parents[3] / "scripts/build/project-libraries/recipes/libtiff/PKGBUILD"


class RecipeTest(unittest.TestCase):
    def test_source_pin_and_only_intended_recipe_delta(self):
        original = PARENT.read_bytes()
        self.assertEqual(R["pin"](original), R["PARENT_PIN"])
        result = R["recipe"](original)
        self.assertEqual(R["pin"](result), R["PKGBUILD_PIN"])
        self.assertEqual(set(result.splitlines()) - set(original.splitlines()), {
            b"pkgrel=1.2",
            b"depends=(glibc libstdc++ 'jbigkit=2.2' libdeflate libjpeg-turbo 'libjpeg.so=8-64' libwebp xz zlib zstd)",
        })
        self.assertEqual(result.replace(b"pkgrel=1.2\n", b"pkgrel=1.1\n").replace(b" 'libjpeg.so=8-64'", b""),
                         original)
        with self.assertRaisesRegex(ValueError, "Exact historical"):
            R["recipe"](original + b"# drift\n")
        self.assertEqual(set(R["source_specs"](I["read"])), R["FILES"])

    def test_copy_and_refusal_preserve_historical_inputs(self):
        fixture = {name: name.encode() for name in R["FILES"]} | {"PKGBUILD": PARENT.read_bytes()}
        specs = {name: R["pin"](body) for name, body in fixture.items()}
        action = R["place"]
        with TemporaryDirectory() as work, patch.dict(action.__globals__, dict(source_specs=lambda read: specs)):
            folder = Path(work)
            origin, output = folder / "original", folder / "output"
            origin.mkdir()
            for name, body in fixture.items():
                (origin / name).write_bytes(body)
            with self.assertRaisesRegex(ValueError, "outside the historical"):
                action(origin, origin / "wrong")
            result = action(origin, output)
            self.assertEqual(result["files"], specs | {"PKGBUILD": R["PKGBUILD_PIN"]})
            self.assertEqual((result["archive"], result["build"], result["archive_admission"]),
                             (None, "NOT RUN", "REBUILD_AND_PIN_REQUIRED"))
            self.assertEqual({path.name: path.read_bytes() for path in origin.iterdir()}, fixture)
            self.assertEqual({path.name: path.read_bytes() for path in output.iterdir()},
                             fixture | {"PKGBUILD": R["recipe"](fixture["PKGBUILD"])})
            with self.assertRaises(FileExistsError):
                action(origin, output)
            (origin / "stage-source.py").write_bytes(b"tampered")
            rejected = folder / "rejected"
            with self.assertRaises(ValueError):
                action(origin, rejected)
            self.assertFalse(rejected.exists())
            (origin / "extra").touch()
            with self.assertRaisesRegex(ValueError, "seven-file"):
                action(origin, rejected)
            self.assertFalse(rejected.exists())

    @unittest.skipUnless(shutil.which("makepkg") and os.geteuid() != 0, "requires a non-root Arch makepkg host")
    def test_makepkg_source_metadata(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            (root / "PKGBUILD").write_bytes(R["recipe"](PARENT.read_bytes()))
            lines = subprocess.run(["makepkg", "--printsrcinfo"], cwd=root, check=True, capture_output=True,
                                   timeout=20, text=True).stdout.splitlines()
            self.assertEqual(lines.count("\tpkgrel = 1.2"), 1)
            self.assertEqual(lines.count("\tdepends = libjpeg-turbo"), 1)
            self.assertEqual(lines.count("\tdepends = libjpeg.so=8-64"), 1)
            self.assertEqual({child.name for child in root.iterdir()}, {"PKGBUILD"})


class ViewerRecipeTest(unittest.TestCase):
    def source(self):
        package = R["recipe"](PARENT.read_bytes())
        publication = PARENT.with_name("PUBLICATION.md").read_bytes()
        publication_pin = R["source_specs"](I["read"])["PUBLICATION.md"]
        return package, publication, publication_pin

    def test_viewer_build_and_package_fail_without_the_selected_executable(self):
        package, publication, pin = self.source()
        recipe, updated = VIEWER["successor"](package, publication, pin)
        self.assertIn(b"tiff-opengl:BOOL=ON", recipe)
        self.assertIn(b"-Dtiff-opengl=ON", recipe)
        for path in (b"$srcdir/build/tools/tiffgt", b"$pkgdir/usr/bin/tiffgt"):
            self.assertTrue(any(b"-f " + path in line and b"-x " + path in line and b"return 1" in line
                                for line in recipe.splitlines()))
        for unchanged in (b"'libjpeg.so=8-64'", b"'jbigkit=2.2'", b"'libtiff.so=6-64'",
                          b"-Dlerc=OFF", b"-Dtiff-contrib=OFF", b"-Dtiff-docs=OFF"):
            self.assertIn(unchanged, recipe)
        self.assertIn(VIEWER["pin"](updated)["sha256"].encode(), recipe)
        self.assertNotIn(pin["sha256"].encode(), recipe)
        with self.assertRaisesRegex(ValueError, "Exact TIFF JPEG successor"):
            VIEWER["successor"](package, publication + b"drift", pin)

    def test_stage_reuses_the_exact_source_and_rejects_drift(self):
        package, publication, _ = self.source()
        fixture = {name: name.encode() for name in R["FILES"]} | {
            "PKGBUILD": package, "PUBLICATION.md": publication}
        pins = {name: VIEWER["pin"](body) for name, body in fixture.items()}
        place = VIEWER["place"]
        with TemporaryDirectory() as room, patch.dict(VIEWER["JPEG"], source_specs=lambda read: pins):
            root = Path(room)
            original, output = root / "source", root / "viewer"
            original.mkdir()
            for name, data in fixture.items():
                (original / name).write_bytes(data)
            receipt = place(original, output)
            self.assertEqual((receipt["version"], receipt["archive"], receipt["build"]), ("4.7.2-1.3", None, "NOT RUN"))
            self.assertEqual({name for name in pins if receipt["files"][name] != pins[name]}, {"PKGBUILD", "PUBLICATION.md"})
            self.assertEqual({name: (original / name).read_bytes() for name in pins}, fixture)
            with self.assertRaises(FileExistsError):
                place(original, output)
            (original / "stage-source.py").write_bytes(b"drift")
            with self.assertRaisesRegex(ValueError, "wrong type or size"):
                place(original, root / "rejected")
            self.assertFalse((root / "rejected").exists())

    @unittest.skipUnless(shutil.which("makepkg") and os.geteuid() != 0, "requires a non-root Arch makepkg host")
    def test_srcinfo_keeps_the_viewer_dependency_optional(self):
        with TemporaryDirectory() as room:
            root = Path(room)
            recipe, _ = VIEWER["successor"](*self.source())
            (root / "PKGBUILD").write_bytes(recipe)
            lines = subprocess.run(["makepkg", "--printsrcinfo"], cwd=root, check=True, timeout=20,
                                   capture_output=True, text=True).stdout.splitlines()
        self.assertIn("\tpkgrel = 1.3", lines)
        self.assertIn("\toptdepends = freeglut: for using tiffgt", lines)
        self.assertNotIn("\tdepends = freeglut", lines)
        for package in ("freeglut", "glu", "mesa"):
            self.assertIn(f"\tmakedepends = {package}", lines)


if __name__ == "__main__":
    unittest.main()
