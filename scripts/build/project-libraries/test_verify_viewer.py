# SPDX-License-Identifier: MIT
"""Offline fixtures for the TIFF viewer reader's verdict boundaries."""
import json
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import patch

import verify_viewer as viewer


class TIFFViewerTests(unittest.TestCase):
    @staticmethod
    def provider_rows():
        return {**{name: facts[0] for name, facts in viewer.GRAPHICS.items()},
                viewer.JBIG_PROVIDER[0]: viewer.JBIG_PROVIDER[1], "demo": "1.0-1"}

    def test_reviewed_lock_checks_digest_and_selected_providers(self):
        rows = self.provider_rows()
        with tempfile.TemporaryDirectory() as scratch:
            lock = Path(scratch) / "builder.lock"
            body = "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode()
            lock.write_bytes(body)
            self.assertEqual(viewer.review_inventory(lock, viewer.sha(body)), rows)
            with self.assertRaisesRegex(ValueError, "lock pin"):
                viewer.review_inventory(lock, viewer.sha(b"other"))
            old = body.replace(b"cachy-asahi-jbigkit 2.2-1.1", b"another-package 2.2-1.1")
            lock.write_bytes(old)
            with self.assertRaises(ValueError):
                viewer.review_inventory(lock, viewer.sha(old))

    def test_buildinfo_checks_every_row_and_rejects_wrong_architecture(self):
        rows = self.provider_rows()
        entries = [f"{name}-{version}-{'any' if name == 'demo' else 'aarch64'}"
                   for name, version in rows.items()]
        build = {"pkgarch": ["aarch64"], "buildtool": ["makepkg"],
                 "builddate": [viewer.BUILD_EPOCH], "installed": entries}
        viewer.check_buildinfo(build, rows)
        for original, changed, reason in (
            ("demo-1.0-1-any", "demo-1.0-2-any", "builder lock"),
            ("demo-1.0-1-any", "demo-1.0-1-x86_64", "package architecture"),
            ("glu-9.0.3-3-aarch64", "glu-9.0.3-3-any", "graphics or project JBIG architecture"),
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, reason):
                updated = [changed if entry == original else entry for entry in entries]
                viewer.check_buildinfo(dict(build, installed=updated), rows)
        with self.assertRaisesRegex(ValueError, "builder lock"):
            viewer.check_buildinfo(dict(build, installed=entries + entries[:1]), rows)
        with self.assertRaisesRegex(ValueError, "epoch"):
            viewer.check_buildinfo(dict(build, builddate=["2"]), rows)

    def test_viewer_demands_an_ordinary_executable_before_reading_elf(self):
        with patch.object(viewer, "member_bytes") as read:
            for members in ({}, {viewer.VIEWER: {"type": "2", "mode": 0o755}},
                            {viewer.VIEWER: {"type": "0", "mode": 0o644}}):
                with self.subTest(members=members), self.assertRaisesRegex(ValueError, "ordinary executable"):
                    viewer.check_viewer(Path("archive"), members)
            read.assert_not_called()

    def test_viewer_checks_native_loader_and_minimum_linkage(self):
        members = {viewer.VIEWER: {"type": "0", "mode": 0o755, "sha256": "fixture"}}
        elf = {"classification": "aarch64-loadable-elf", "type": 3, "soname": None,
               "interpreter": "/lib/ld-linux-aarch64.so.1", "needed": sorted(viewer.VIEWER_NEEDED),
               "rpath": None, "runpath": None}
        with patch.object(viewer, "member_bytes"), patch.object(viewer, "parse_elf", return_value=elf):
            self.assertEqual(viewer.check_viewer(Path("archive"), members)["needed"], elf["needed"])
            for field, value in (
                ("classification", "foreign-elf"), ("interpreter", None), ("soname", "fixture.so"),
                ("runpath", "/tmp/work"), ("needed", ["libc.so.6", "libtiff.so.6"]),
                ("needed", elf["needed"] + ["libGL.so.1"]),
            ):
                with self.subTest(field=field, value=value):
                    with patch.dict(elf, {field: value}), self.assertRaises(ValueError):
                        viewer.check_viewer(Path("archive"), members)

    def test_wrong_archive_pin_precedes_recipe_and_elf_checks(self):
        with tempfile.TemporaryDirectory() as scratch:
            archive = Path(scratch) / "candidate.pkg.tar.xz"
            archive.touch()
            with patch.object(viewer, "package", return_value={"errors": [], "sha256": "actual"}), \
                    patch.object(viewer, "bind_artifact") as bind:
                with self.assertRaisesRegex(ValueError, "viewer archive pin"):
                    viewer.inspect_archive(archive, "other", Path("recipe"), {}, {})
                bind.assert_not_called()

    def test_receipt_pins_the_viewer_recipe_without_changing_legacy_plan(self):
        source = {"kind": "ASAHI629_TIFF_VIEWER_SOURCE_V1", "package": "cachy-asahi-libtiff",
                  "version": "4.7.2-1.3", "files": {"PKGBUILD": viewer.pin(b"fiction")},
                  "asahi_gl_selection": {name: facts[0] for name, facts in viewer.GRAPHICS.items()}}
        body = json.dumps(source).encode()
        with patch.object(viewer, "SOURCE_RECEIPT", viewer.sha(body)), patch.object(viewer, "verify_recipe") as verify:
            viewer.review_source(Path("recipe"), body)
            verify.assert_called_once_with(Path("recipe"), "libtiff", {"outputs": [
                {"package": "libtiff", "filename": "PKGBUILD", "mode": 0o644, **viewer.pin(b"fiction")}
            ]})
            with self.assertRaisesRegex(ValueError, "source receipt pin"):
                viewer.review_source(Path("recipe"), body + b" ")

    def test_graphics_verification_binds_all_four_official_pairs(self):
        with patch.object(viewer, "verify_codecs") as verify:
            checked = viewer.verify_graphics(Path("cache"), Path("keyring"))
        self.assertEqual(checked["signer"], viewer.ALARM_SIGNER)
        self.assertEqual(len(checked["files"]), 8)
        self.assertEqual(checked["files"]["freeglut-3.8.0-1-aarch64.pkg.tar.xz"]["bytes"], 179092)
        verify.assert_called_once_with(Path("cache"), Path("keyring"),
                                       {"codec_files": checked["files"], "signer_fingerprint": viewer.ALARM_SIGNER})

    def test_project_jbig_requires_exact_bytes_and_reviewed_valid_signature(self):
        signer = "A" * 40
        with tempfile.TemporaryDirectory() as scratch:
            archive, signature, keyring = (Path(scratch) / name for name in ("archive", "signature", "keyring"))
            archive.write_bytes(b"fixture")
            signature.write_bytes(b"detached fixture")
            keyring.touch()
            with patch.object(viewer.subprocess, "run") as command:
                with self.assertRaisesRegex(ValueError, "archive pin"):
                    viewer.verify_jbig(archive, signature, keyring, signer)
                command.assert_not_called()
                with patch.object(viewer, "JBIG_ARCHIVE", viewer.pin(b"fixture")):
                    command.return_value = CompletedProcess([], 0, "[GNUPG:] VALIDSIG " + signer + "\n")
                    self.assertEqual(viewer.verify_jbig(archive, signature, keyring, signer)["signer"], signer)
                    with self.assertRaisesRegex(ValueError, "signature verification"):
                        viewer.verify_jbig(archive, signature, keyring, "B" * 40)
