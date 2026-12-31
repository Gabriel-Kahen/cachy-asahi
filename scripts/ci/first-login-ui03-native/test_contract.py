# SPDX-License-Identifier: MIT
"""Offline profile, archive and Docker command controls."""
import copy
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import contract
import host_gui
import host_lifecycle
import public_profile
import read_public
import read_pair


class PublicProfileTests(unittest.TestCase):
    def test_installed_journey_verifies_real_files(self):
        from runpy import run_path
        check = run_path(str(contract.REPO / host_gui.JOURNEY / 'run.py'))['verify_installed']
        with tempfile.TemporaryDirectory() as td:
            source, target = Path(td) / 'source', Path(td) / 'target'
            source.mkdir()
            target.mkdir()
            (source / 'bin').write_bytes(b'entry')
            entry = target / 'bin'
            entry.write_bytes(b'entry')
            check(source, target)
            entry.write_bytes(b'other')
            with self.assertRaises(ValueError):
                check(source, target)
            entry.write_bytes(b'entry')
            entry.chmod(0o755)
            with self.assertRaises(ValueError):
                check(source, target)
            entry.unlink()
            entry.symlink_to(source / 'bin')
            with self.assertRaises(ValueError):
                check(source, target)

    def test_public_log_requires_complete_unskipped_suites(self):
        ok = (b'user:[12]\n==> Starting check()...\nRan 38 tests in 1.23s\nOK\n'
              b'Ran 6 tests in 2.34s\nOK\n')
        self.assertEqual(read_public.checked_log(ok), '12')
        for raw in (ok[10:], ok.replace(b'38', b'37'), ok + b'skipped', ok + b'FAILED',
                    ok.replace(b'Starting check()', b'Starting build()')):
            with self.assertRaisesRegex(ValueError, 'incomplete build checks'):
                read_public.checked_log(raw)

    def test_dependency_subset_tracks_locked_versions_and_public_key(self):
        rows = public_profile.profile()
        self.assertEqual(len(rows), 290)
        self.assertEqual(sum(len(parts) for version, parts in rows.values()), 576)
        self.assertEqual(public_profile.digest(public_profile.KEY), public_profile.KEY_HASH)
        self.assertEqual({k for k, (_, parts) in rows.items() if len(parts) == 1},
                         {'cachy-asahi-first-login', 'cachy-asahi-setup',
                          'cachy-asahi-zsh-config', 'cachy-asahi-fish-config'})
        self.assertTrue(all(url.startswith('https://') for _, parts in rows.values() for _, url in parts))
        self.assertTrue(rows.keys() < contract.locks()['gui'].keys())

    def test_route_and_digest_drift_refused_before_download(self):
        raw = public_profile.PUBLIC.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'public.lock'
            for variant in (raw.replace(b'https:', b'http:', 1), raw[:-1], raw + raw.splitlines(True)[0]):
                path.write_bytes(variant)
                with self.assertRaisesRegex(ValueError, 'profile digest'):
                    public_profile.profile(path)


class HostGuiTests(unittest.TestCase):
    def setUp(self):
        self.archive = Path('cachy-asahi-first-login-ui-0.2.0-3-any.pkg.tar.zst')
        self.expected = contract.sha(b'UI03')
        preview = {row['archive']['name']: row['archive']['sha256']
                   for row in contract.PROFILE['packages'].values() if row['signature'] is None}
        self.result = {
            'architecture': 'aarch64', 'status': 'PASS',
            'display': 'private Xvfb, Cairo, separate D-Bus and AT-SPI',
            'packages': {**preview, self.archive.name: self.expected}, 'checks': host_gui.CHECKS,
        }

    def test_exact_receipt_required(self):
        host_gui.verify_journey(self.result, self.archive, self.expected)
        for change in ({'architecture': 'x86_64'}, {'status': 'FAIL'}, {'checks': host_gui.CHECKS[:-1]},
                       {'packages': self.result['packages'] | {self.archive.name: '0' * 64}},
                       {'packages': {self.archive.name: self.expected}}, {'unexpected': True}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'receipt'):
                host_gui.verify_journey(self.result | change, self.archive, self.expected)

    def test_bad_controller_input_refuses_before_launch(self):
        with tempfile.TemporaryDirectory() as td, patch.object(host_gui.os, 'uname') as uname, \
                patch.object(host_gui.os, 'geteuid', return_value=1000), patch.object(host_gui, 'sandbox') as launch:
            uname.return_value.machine = 'aarch64'
            archive = Path(td) / self.archive
            archive.write_bytes(b'UI03')
            for root, pin, expected in ((Path(td), '0' * 64, self.expected),
                                        (archive, 'malformed', self.expected), (archive, '0' * 64, 'a' * 64)):
                with self.assertRaises(ValueError):
                    host_gui.host(root, pin, Path(td), archive, expected)
            launch.assert_not_called()

    def test_host_lifecycle_rejects_changed_archive_before_inspection(self):
        with tempfile.TemporaryDirectory() as td, patch.object(host_lifecycle, 'package') as inspect:
            archive = Path(td) / self.archive
            archive.write_bytes(b'unreviewed UI03')
            with self.assertRaisesRegex(ValueError, 'archive digest'):
                host_lifecycle.prepare(Path(td), archive, self.expected, Path(td))
            inspect.assert_not_called()

    def test_controller_checks_actor_receipt(self):
        with tempfile.TemporaryDirectory() as td, patch.object(host_gui.os, 'uname') as uname, \
                patch.object(host_gui.os, 'geteuid', return_value=1000), patch.object(host_gui, 'snapshot'), \
                patch.object(host_gui, 'run') as git, patch.object(host_gui, 'sandbox') as launch:
            uname.return_value.machine = 'aarch64'
            git.return_value.stdout = 'a' * 40
            archive = Path(td) / self.archive
            archive.write_bytes(b'UI03')
            args = (archive, 'b' * 64, Path(td), archive, self.expected)
            launch.return_value = json.dumps(self.result | {'packages': {}})
            with self.assertRaisesRegex(ValueError, 'receipt'):
                host_gui.host(*args)
            launch.return_value = json.dumps(self.result)
            result = host_gui.host(*args)
            self.assertEqual(result['root_archive_sha256'], 'b' * 64)
            self.assertEqual(result['status'], 'PASS_NATIVE_ARM_UI03_STAGED_GUI_ONLY')

    def test_digest_mismatch_stops_before_extraction(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'root.tar'
            root.write_bytes(b'unapproved')
            program = host_gui.UNPACK.replace('/root.tar', root.as_posix()).replace('/tmp/rootfs', 'rootfs')
            result = subprocess.run(['/bin/sh', '-c', program, 'unpack', 'b' * 64, 'true'], cwd=td)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((Path(td) / 'rootfs').exists())


class ProfileTests(unittest.TestCase):
    def test_both_profiles_are_additive(self):
        locks = contract.locks()
        self.assertEqual([len(locks[x]) for x in ('base', 'build', 'gui')], [629, 632, 636])
        self.assertEqual(set(locks['build']) - set(locks['base']), {
            'gobject-introspection-runtime', 'libgirepository', 'python-gobject'})
        self.assertEqual(set(locks['gui']) - set(locks['build']), {
            'libxmu', 'xdotool', 'xorg-server-xvfb', 'xorg-xauth'})

    def test_pinned_lock_rejects_changed_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ('base', 'build', 'gui'):
                shutil.copyfile(HERE / f'{name}.lock', root / f'{name}.lock')
            (root / 'build.lock').write_bytes((root / 'build.lock').read_bytes().replace(b'zsh 5.9.2', b'zsh 5.9.3'))
            with patch.object(contract, 'HERE', root), self.assertRaisesRegex(ValueError, 'inventory digest'):
                contract.locks()

    def test_changed_existing_version_rejected_even_with_new_digest(self):
        data = copy.deepcopy(contract.PROFILE)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ('base', 'build', 'gui'):
                path = root / f'{name}.lock'
                path.write_bytes((HERE / path.name).read_bytes())
            build = root / 'build.lock'
            build.write_bytes(build.read_bytes().replace(b'zsh 5.9.2', b'zsh 5.9.3'))
            data['locks']['build']['sha256'] = contract.sha(build.read_bytes())
            with patch.object(contract, 'HERE', root), patch.object(contract, 'PROFILE', data):
                with self.assertRaisesRegex(ValueError, 'changes an unrelated package'):
                    contract.locks()

    def test_operating_inventory_must_match_selected_profile(self):
        for scope in ('build', 'gui'):
            rows = (HERE / f'{scope}.lock').read_bytes().splitlines(keepends=True)
            result = subprocess.CompletedProcess(['pacman', '-Q'], 0, b''.join(reversed(rows)))
            with patch.object(contract, 'run', return_value=result):
                contract.inventory(scope)
            result.stdout = b''.join(rows[:-1])
            with patch.object(contract, 'run', return_value=result):
                with self.assertRaisesRegex(ValueError, 'Installed inventory differs'):
                    contract.inventory(scope)

    def test_input_length_and_hash_checked(self):
        pin = {'name': 'archive', 'bytes': 3, 'sha256': contract.sha(b'arm')}
        contract.pinned(b'arm', pin)
        for changed in (b'amd', b'arm\n'):
            with self.assertRaisesRegex(ValueError, 'Wrong length or SHA-256'):
                contract.pinned(changed, pin)

    def test_archive_identity_and_installed_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'test.pkg.tar.xz'
            body = b'expected binary fixture'
            with tarfile.open(path, 'w:xz') as archive:
                for name, data in {'.PKGINFO': b'pkgname = fixture\npkgver = 1-1\narch = aarch64\n',
                                   'usr/bin/tool': body}.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            row = {'version': '1-1', 'arch': 'aarch64', 'installed_files': ['usr/bin/tool']}
            files = contract.archive_files('fixture', row, path)
            with self.assertRaisesRegex(ValueError, 'Archive identity differs'):
                contract.archive_files('different', row, path)
            tool = root / 'usr/bin/tool'
            tool.parent.mkdir(parents=True)
            tool.write_bytes(body)
            receipt = {'fixture': {'installed_files': files}}
            contract.installed(receipt, root)
            tool.write_bytes(b'changed binary fixture!')
            with self.assertRaisesRegex(ValueError, 'Installed payload differs'):
                contract.installed(receipt, root)

    def test_exact_archive_payload_policy(self):
        with tempfile.TemporaryDirectory() as td:
            recipe = Path(td)
            members = {name: {'type': '0'} for name in ('.PKGINFO', '.BUILDINFO', '.MTREE')}
            for name in read_pair.PAYLOAD:
                source = recipe / Path(name).name
                source.write_text(name)
                members[name] = {'type': '0', 'mode': 0o755 if name.startswith('usr/bin/') else 0o644,
                                 'uid': 0, 'gid': 0, 'sha256': contract.sha(name.encode())}
            artifact = {'members': members, 'errors': [], 'elf': {}}
            read_pair.check_payload(artifact, recipe)
            members['usr/lib/cachy-asahi/first-login-ui/gui.py']['sha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'Archived payload differs'):
                read_pair.check_payload(artifact, recipe)


FAKE_DOCKER = r'''
import json, os, sys
from pathlib import Path
root = Path(os.environ['FIXTURE'])
args = sys.argv[1:]
tag = 'sha256:' + 'b' * 64
base = 'sha256:' + 'a' * 64
cid = 'c' * 64
actorfile = root / 'actor'
commands = root / 'commands'
with commands.open('a') as stream:
    stream.write(json.dumps(args) + '\n')
if args[:2] == ['context', 'inspect']:
    print(os.environ['ENDPOINT'])
elif args[:2] == ['buildx', 'inspect']:
    print('Driver: docker')
elif args[0] == 'info':
    print(os.environ['SERVER_CAPABILITIES'])
elif args[:2] == ['image', 'inspect']:
    if args[-1] == base:
        assert '{{if .Config.Volumes}}{{len .Config.Volumes}}{{else}}0{{end}}' in args[3]
        print(f'linux/arm64 {base} ' + os.environ['BASE_VOLUMES'])
    else:
        owner = actorfile.read_text()
        if '{{.Os}}' in args[3]:
            status = 'linux/amd64' if os.environ.get('FAIL_AFTER_COMMIT') == 'yes' else 'linux/arm64'
            print(f'{status} {tag} {owner}')
        else:
            print(f'{tag} {owner}')
elif args[:2] == ['container', 'ls']:
    if (root / 'alive').exists():
        print(cid)
elif args[0] == 'create':
    actorfile.write_text(args[args.index('--name') + 1])
    (root / 'alive').touch()
    print(cid)
elif args[0] == 'inspect':
    pattern = args[2]
    if '.HostConfig' in pattern:
        print(base + ' none 1073741824 1073741824 1000000000 128 false '
              '/ui03-input:false /ui03-tools/scripts/ci/first-login-ui03-native:false ')
    elif '.State' in pattern:
        print('exited 0 false')
    else:
        owner = actorfile.read_text()
        print(f'/{owner} {owner} {base}')
elif args[0] == 'start':
    if os.environ.get('FAIL_PROVISION') == 'yes':
        sys.exit(3)
    print('PASS_UI03_NATIVE_PROVISION_' + os.environ['SCOPE'].upper())
elif args[0] == 'commit':
    print(tag)
elif args[:2] == ['container', 'rm']:
    (root / 'alive').unlink()
elif args[:2] != ['image', 'rm']:
    raise SystemExit('unexpected docker argv: ' + repr(args))
'''


@unittest.skipIf(os.geteuid() == 0, 'controller requires an ordinary account')
class ControllerTests(unittest.TestCase):
    def simulate(self, scope, fail=False, after_commit=False, refused=None):
        with tempfile.TemporaryDirectory() as td, socket.socket(socket.AF_UNIX) as daemon:
            root = Path(td)
            daemon.bind(str(root / 'docker.sock'))
            endpoint = f'unix://{root / "docker.sock"}'
            if refused == 'remote':
                endpoint = 'tcp://other-host.example:2376'
            capabilities = 'linux arm64 true true true true'
            if refused == 'memory':
                capabilities = 'linux arm64 false false true true'
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            scripts = {'uname': '#!/bin/sh\necho aarch64\n', 'python3': '#!/bin/sh\nexit 0\n',
                       'docker': f'#!{sys.executable}\n' + FAKE_DOCKER}
            for name, body in scripts.items():
                entry = bin_dir / name
                entry.write_text(body)
                entry.chmod(0o700)
            (root / f'{scope}.json').write_text('{}')
            output = root / 'out'
            result = subprocess.run(
                ['bash', str(HERE / 'provision.sh'), scope, 'sha256:' + 'a' * 64, str(root), str(output)],
                env=dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}', FIXTURE=str(root),
                         ENDPOINT=endpoint, SERVER_CAPABILITIES=capabilities,
                         DOCKER_HOST='', BUILDX_BUILDER='', BUILDKIT_HOST='',
                         FAIL_PROVISION='yes' if fail else 'no', SCOPE=scope,
                         BASE_VOLUMES='1' if refused == 'volume' else '0',
                         FAIL_AFTER_COMMIT='yes' if after_commit else 'no'),
                capture_output=True, text=True, timeout=12)
            self.assertFalse((root / 'alive').exists())
            commands = (root / 'commands').read_text()
            if refused:
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(output.exists())
                self.assertIn('UI03 worker refused:', result.stderr)
                self.assertNotIn('"create"', commands)
                return
            self.assertIn('owned_container_absent=2', (output / 'cleanup.log').read_text())
            self.assertIn('"--network", "none"', commands)
            self.assertNotIn('--privileged', commands)
            if fail:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((output / 'image-id').exists())
                self.assertNotIn('"commit"', commands)
            elif after_commit:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((output / 'image-id').exists())
                self.assertIn('"image", "rm", "--no-prune", "sha256:' + 'b' * 64, commands)
                self.assertIn('cleanup_exit=0', (output / 'cleanup.log').read_text())
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((output / 'image-id').read_text().strip(), 'sha256:' + 'b' * 64)

    def test_two_independent_provision_selections(self):
        for scope in ('build', 'gui'):
            with self.subTest(scope=scope):
                self.simulate(scope)

    def test_failed_provision_retires_without_image(self):
        self.simulate('build', fail=True)

    def test_bad_committed_image_readback_retires_owned_image(self):
        self.simulate('gui', after_commit=True)

    def test_worker_without_resource_limits_refuses_before_creating_container(self):
        self.simulate('build', refused='memory')

    def test_remote_docker_worker_refuses_before_creating_container(self):
        self.simulate('build', refused='remote')

    def test_base_volume_refuses_before_creating_container(self):
        self.simulate('build', refused='volume')


if __name__ == '__main__':
    unittest.main()
