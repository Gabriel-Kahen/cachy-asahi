#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise recurring review with inert retained advisory and archive bytes."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/workflows/preview_security_intake.py'
SPEC = importlib.util.spec_from_file_location('preview_intake_tested', SCRIPT)
intake = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(intake)
encoded, pin = intake.advisories.encoded, intake.advisories.pin


class PreviewSecurityIntakeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.assets = self.root / 'assets'
        self.assets.mkdir()
        self.snapshot = self.root / 'snapshot'
        self.snapshot.mkdir(mode=0o700)
        self.output = self.root / 'review'

        names = ['fixture-fish', 'fixture-zsh', 'fixture-setup', 'fixture-first-login']
        self.packages = {f'{name}-1-1-any.pkg.tar.xz': name.encode() for name in names}
        self.packages[intake.SOURCE_BUNDLE] = b'inert archive fixture'
        for name, raw in self.packages.items():
            (self.assets / name).write_bytes(raw)
        qualification = self.root / 'qualification.json'
        qualification.write_bytes(encoded(dict(
            release_tag='fixture-preview', release_source_commit='a' * 40,
            selected_install_plan=[f'{name} 1-1' for name in names],
            public_download_archive_sha256={name: pin(raw)['sha256'] for name, raw in self.packages.items()})))
        self.enterContext(patch.multiple(intake, QUALIFICATION=qualification,
                                        QUALIFICATION_SHA256=pin(qualification.read_bytes())['sha256']))
        self.qualification = qualification

        group = dict(name='AVG-1', packages=['fixture-fish', 'unselected'],
                     status='Unknown', severity='High', type='inert advisory fixture',
                     affected=None, fixed=None, issues=[], advisories=['ASA-202611-1'])
        feed = encoded([group])
        provenance = encoded(dict(url=intake.advisories.URL, retrieved_at='2026-11-29T12:00:00Z', **pin(feed)))
        receipt = encoded(dict(schema_version=1, purpose='official-advisory-snapshot',
                               tracker_groups=1, arm_security_status='UNKNOWN',
                               files={'advisories.json': pin(feed), 'provenance.json': pin(provenance)}))
        self.snapshot_files = {'advisories.json': feed, 'provenance.json': provenance, 'snapshot.json': receipt}
        for name, raw in self.snapshot_files.items():
            path = self.snapshot / name
            path.write_bytes(raw)
            path.chmod(0o600)
        self.snapshot_sha256 = pin(receipt)['sha256']

    def invoke(self, output=None, when='2026-11-29T13:00:00Z', checksum=None):
        argv = ['--assets', str(self.assets), '--snapshot', str(self.snapshot),
                '--snapshot-sha256', checksum or self.snapshot_sha256,
                '--output', str(output or self.output), '--as-of', when]
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = intake.main(argv)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_fresh_repeat_keeps_exact_inputs_and_review_scope(self):
        second = self.root / 'second'
        for output in (self.output, second):
            status, stdout, stderr = self.invoke(output)
            self.assertEqual(status, 0, stderr)
            self.assertEqual(json.loads(stdout)['status'], 'ADVISORY_REVIEW_READY')
        receipt = json.loads((self.output / 'intake.json').read_bytes())
        self.assertEqual(receipt['summary'], {'REVIEW_REQUIRED': 1, 'UNKNOWN_NO_TRACKER_MATCH': 3})
        self.assertEqual(receipt['arm_security_status'], 'UNKNOWN')
        self.assertEqual(receipt['asset_sha256'], {name: pin(raw)['sha256'] for name, raw in self.packages.items()})
        self.assertEqual(set(receipt['files']), {
            'advisories.json', 'provenance.json', 'snapshot.json', 'qualification.json',
            'inventory.json', 'report.json', 'report.txt',
        })
        for name, descriptor in receipt['files'].items():
            self.assertEqual(pin((self.output / name).read_bytes()), descriptor)
        for name in (*receipt['files'], 'intake.json'):
            self.assertEqual((self.output / name).read_bytes(), (second / name).read_bytes())
            self.assertEqual((self.output / name).stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.output / 'qualification.json').read_bytes(), self.qualification.read_bytes())
        for name, raw in self.snapshot_files.items():
            self.assertEqual((self.output / name).read_bytes(), raw)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)

    def test_stale_snapshot_retains_review_and_returns_three(self):
        status, stdout, stderr = self.invoke(when='2026-11-30T12:00:01Z')
        self.assertEqual(status, 3, stderr)
        self.assertEqual(json.loads(stdout)['status'], 'STALE_ADVISORY_SNAPSHOT')
        self.assertTrue(json.loads((self.output / 'report.json').read_bytes())['cache']['cache_stale'])

    def test_bad_snapshot_pin_and_tampered_feed_are_refused(self):
        self.assertEqual(self.invoke(checksum='0' * 64)[0], 2)
        (self.snapshot / 'advisories.json').write_bytes(b'changed')
        self.assertEqual(self.invoke()[0], 2)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob('.preview-intake-*')), [])

    def test_different_source_bundle_or_binary_is_refused(self):
        for name in (intake.SOURCE_BUNDLE, 'fixture-fish-1-1-any.pkg.tar.xz'):
            with self.subTest(name=name):
                path = self.assets / name
                path.write_bytes(b'changed')
                status, stdout, stderr = self.invoke()
                self.assertEqual(status, 2, stderr)
                self.assertEqual(stdout, '')
                self.assertIn(name, stderr)
                self.assertFalse(self.output.exists())
                path.write_bytes(self.packages[name])

    def test_review_consumes_the_verified_copy(self):
        verify = intake.cache.verify

        def mutate_original(*args):
            value = verify(*args)
            (self.snapshot / 'advisories.json').write_bytes(b'changed after verification')
            return value

        with patch.object(intake.cache, 'verify', side_effect=mutate_original):
            self.assertEqual(self.invoke()[0], 0)
        self.assertEqual((self.output / 'advisories.json').read_bytes(), self.snapshot_files['advisories.json'])

    def test_concurrent_publish_does_not_replace_other_review(self):
        publish = intake.cache.publish

        def raced(*args):
            self.output.mkdir()
            (self.output / 'other').write_bytes(b'separate reviewer')
            return publish(*args)

        with patch.object(intake.cache, 'publish', side_effect=raced):
            self.assertEqual(self.invoke()[0], 2)
        self.assertEqual([path.name for path in self.output.iterdir()], ['other'])
        self.assertEqual((self.output / 'other').read_bytes(), b'separate reviewer')


if __name__ == '__main__':
    unittest.main()
