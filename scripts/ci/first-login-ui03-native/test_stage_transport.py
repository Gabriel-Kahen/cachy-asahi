#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Test the split transport boundary with small exact media fixtures."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stage_transport as transport


class TransportTests(unittest.TestCase):
    def test_equivalent_github_carrier_path_requires_exact_commit(self):
        file = {'name': 'setup.pkg.tar.xz', 'bytes': 9, 'sha256': 'a' * 64}
        url = 'https://raw.githubusercontent.com/Gabriel-Kahen/cachy-asahi/'
        self.assertEqual(transport.check_file(dict(file, url=url + 'b' * 40 + '/carrier/archive'), file['name'])['name'],
                         file['name'])
        for path in ('main/carrier/archive', 'b' * 40 + '/%2e%2e/archive', 'b' * 40 + '/archive?x=1'):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'Unexpected public route'):
                transport.check_file(dict(file, url=url + path), file['name'])

    def test_historical_route_refresh_preserves_archive_and_signature_pins(self):
        moved = ('networkmanager', 'pipewire-alsa', 'python-pyxdg', 'vim', 'vim-runtime', 'xorgproto')
        retired = ('asahi-fix27', 'avd-fw', 'tiny-dfr', 'widevine')
        packages = {}
        for name in moved + retired:
            pair = {}
            for role in ('archive', 'signature'):
                row = {'name': name + ('.sig' if role == 'signature' else ''), 'sha256': 'a' * 64}
                if name in retired:
                    row['url'] = 'https://github.com/retired'
                pair[role] = row
            packages[name] = pair
        stage = {transport.PROFILE['packages'][key][role]['name']: {'sha256': 'b' * 64}
                 for key in ('python-gobject', 'xorg-server-xvfb') for role in ('archive', 'signature')}
        plan = {'stage': stage, 'packages': packages}
        with patch.object(transport, 'reviewed', return_value=plan), patch.object(transport, 'files'):
            result = transport.december_routes(None)
        for name, pair in result['packages'].items():
            for pin in pair.values():
                self.assertEqual(pin['sha256'], 'a' * 64)
                self.assertEqual('url' in pin, name in moved)
                if name in moved:
                    self.assertTrue(pin['url'].endswith('/extra/' + pin['name']))
        for key, pin in result['stage'].items():
            self.assertEqual(pin['sha256'], 'b' * 64)
            self.assertTrue(pin['url'].endswith('/' + key))

    def test_unreviewed_plan_cannot_select_historical_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'plan'
            path.write_text('{}')
            with self.assertRaisesRegex(ValueError, 'SHA-256 differs'):
                transport.december_routes(path)

    def test_relocation_requires_the_reviewed_media_and_emits_new_custody(self):
        public = 'sample-1-any.pkg.tar.xz'
        retained = public + '.sig'
        keyring = 'alarm.gpg'

        def pin(name, raw):
            return dict(name=name, bytes=len(raw), sha256=transport.sha(raw))

        public_pin = dict(pin(public, b'archive'), url=f'https://ftp.belnet.be/{public}')
        retained_pin = dict(pin(retained, b'signature'), primary=transport.VENDOR['alarm'])
        key_pin = dict(pin(keyring, b'keyring'), primary=transport.VENDOR['alarm'])
        plan = {'packages': {'sample': {'archive': public_pin, 'signature': retained_pin}},
                'base_lock_sha256': 'c' * 64, 'keyrings': {'alarm': key_pin}}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            media, cache, output = (root / name for name in ('media', 'cache', 'stage'))
            (media / 'packages').mkdir(parents=True)
            (media / keyring).write_bytes(b'keyring')
            cache.mkdir()
            (cache / public).write_bytes(b'archive')
            with patch.object(transport, 'files', return_value={public: public_pin, retained: retained_pin}):
                with self.assertRaisesRegex(ValueError, 'Missing or altered retained input'):
                    transport.materialize(plan, media, output, cache)
                self.assertFalse(output.exists())
                (media / 'packages' / retained).write_bytes(b'signature')
                result = transport.materialize(plan, media, output, cache)
            custody = json.loads((output / 'custody.json').read_text())
            row = custody['packages']['sample']
            self.assertEqual((output / 'packages' / public).read_bytes(), b'archive')
            self.assertEqual(result['retained_files'], 1)
            self.assertEqual(result['custody_sha256'], transport.digest(output / 'custody.json'))
            self.assertEqual(row['archive'], {'path': str(output / 'packages' / public),
                                              'sha256': public_pin['sha256'], 'bytes': public_pin['bytes']})
            self.assertEqual(row['signature']['primary'], retained_pin['primary'])


if __name__ == '__main__':
    unittest.main()
