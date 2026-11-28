import io
import contextlib
import os
import json
import struct
import subprocess
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts' / 'checks'))
sys.path.insert(0, str(ROOT / 'scripts' / 'build'))
import package_checks as checks
import dependencies
import compare
import compare_v2
import compare_v3
import build
import provision


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def test_compare_cli_resolves_selected_helpers_under_isolation(self):
        marker = self.root / 'ambient-imported'
        (self.root / 'build.py').write_text(
            'from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\nraise RuntimeError("ambient helper")\n')
        result = subprocess.run([sys.executable, '-I', '-S', '-B', str(ROOT / 'scripts/build/compare.py'), '--help'],
                                cwd=self.root, env=dict(os.environ, PYTHONPATH=str(self.root)),
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b'--require-bytes', result.stdout)
        self.assertFalse(marker.exists())

    def recipe(self, extra='', package_name='example'):
        directory = self.root / 'packages' / 'desktop' / 'nested' / 'example'
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'payload').write_text('data')
        (directory / 'PKGBUILD').write_text(f"pkgname={package_name}\npkgver=1\npkgrel=1\narch=('any')\nlicense=('MIT')\nsource=('payload')\nsha256sums=('" + checks.digest(directory / 'payload') + "')\n" + extra)
        return directory / 'PKGBUILD'

    def archive(self, name='example.pkg.tar.gz', payload=b'data', extra=None, arch='any'):
        path = self.root / name
        entries = {'.PKGINFO': f'pkgname = example\npkgver = 1-1\narch = {arch}\nlicense = MIT\n'.encode(),
                   '.BUILDINFO': ('format = 2\npkgname = example\npkgver = 1-1\npkgarch = ' + arch + '\npkgbuild_sha256sum = ' + 'a' * 64 + '\n').encode(), '.MTREE': b'mtree',
                   'usr/share/example/data': payload}
        entries.update(extra or {})
        with tarfile.open(path, 'w') as archive:
            for key, data in entries.items():
                member = tarfile.TarInfo(key)
                member.size = len(data)
                member.mode = 0o644
                archive.addfile(member, io.BytesIO(data))
        return path

    def evidence(self, name, artifact, reviewed_srcinfo=False, package_name='example'):
        directory = self.root / name
        (directory / 'artifacts').mkdir(parents=True)
        inputs = directory / 'inputs'
        shutil.copytree(self.recipe(package_name=package_name).parent, inputs)
        dest = directory / 'artifacts' / artifact.name
        dest.write_bytes(artifact.read_bytes())
        reviewed = checks.recipe(inputs / 'PKGBUILD')
        srcinfo = f'pkgbase = {package_name}\n' + ''.join(
            f'\t{key} = {value}\n' for key, values in reviewed['metadata'].items()
            if key != 'pkgname' for value in values
        ) + f'\npkgname = {package_name}\n'
        if reviewed_srcinfo:
            (inputs / '.SRCINFO').write_text('# reviewed fixture\n' + srcinfo)
            reviewed = checks.recipe(inputs / 'PKGBUILD')
        recipe_hash = reviewed['input_sha256']['PKGBUILD']
        rewritten = dest.with_suffix('.new')
        with tarfile.open(dest) as source, tarfile.open(rewritten, 'w') as target:
            for member in source:
                content = source.extractfile(member).read() if member.isfile() else b''
                if member.name == '.BUILDINFO':
                    content = content.replace(('a' * 64).encode(), recipe_hash.encode())
                if member.name == '.PKGINFO':
                    content += f'pkgbase = {package_name}\n'.encode()
                member.size = len(content)
                target.addfile(member, io.BytesIO(content) if member.isfile() else None)
        rewritten.replace(dest)
        for file_name in ('build.log', 'artifacts/environment.txt', 'artifacts/config.sha256',
                          'artifacts/makepkg.conf', 'artifacts/pacman.conf'):
            (directory / file_name).write_text('synthetic fixture')
        (directory / 'artifacts/generated.SRCINFO').write_text(srcinfo)
        (directory / 'validation.json').write_text(json.dumps({'artifacts': [checks.package(dest)], 'errors': []}))
        for file_name in ('expected-packages.lock', 'artifacts/packages.lock'):
            (directory / file_name).write_text('base-devel 1-1\n')
        record = {'status': 'built-package-static-pass', 'image': 'digest', 'image_id': 'id',
                  'exit_code': 0, 'network': 'none', 'nested_namespaces': None,
                  'mode': 'emulated', 'clean_environment_id': name, 'source_date_epoch': 1,
                  'recipe_metadata': reviewed['metadata'],
                  'expected_packages_sha256': checks.digest(directory / 'expected-packages.lock'), 'entry_script_sha256': 'entry',
                  'recipe_inputs': reviewed['input_sha256'],
                  'artifacts': {artifact.name: checks.digest(dest)},
                  'files': {str(p.relative_to(directory)): checks.digest(p) for p in directory.rglob('*')
                            if p.is_file() and not p.is_relative_to(directory / 'inputs')}}
        (directory / 'provenance.json').write_text(json.dumps(record))
        return directory

    def test_recursive_discovery(self):
        path = self.recipe()
        self.assertEqual(checks.discover(self.root), [path])
        self.assertFalse(checks.recipe(path)['errors'])

    def test_static_inspection_never_executes_shell(self):
        sentinel = self.root / 'executed'
        path = self.recipe(f'package() {{ touch {sentinel}; }}\n')
        self.assertFalse(checks.recipe(path)['errors'])
        self.assertFalse(sentinel.exists())
        with path.open('a') as stream:
            stream.write(f'pkgver=$(touch {sentinel})\n')
        with self.assertRaisesRegex(ValueError, 'dynamic'):
            checks.recipe(path)
        self.assertFalse(sentinel.exists())

    def test_local_source_escape_and_tampering(self):
        path = self.recipe()
        (path.parent / 'payload').write_text('modified')
        self.assertIn('checksum mismatch', ' '.join(checks.recipe(path)['errors']))
        path.write_text(path.read_text().replace("source=('payload')", "source=('../payload')"))
        self.assertIn('unsafe/missing', ' '.join(checks.recipe(path)['errors']))

    def test_remote_checksums_and_git_pin(self):
        path = self.recipe()
        text = path.read_text().replace("source=('payload')", "source=('https://example.org/latest.tar')")
        path.write_text(text.replace(checks.digest(path.parent / 'payload'), 'SKIP'))
        self.assertIn('missing fixed', ' '.join(checks.recipe(path)['errors']))
        path.write_text(path.read_text().replace('https://example.org/latest.tar', 'git+https://example.org/repo#branch=main'))
        self.assertIn('unpinned Git', ' '.join(checks.recipe(path)['errors']))

    def test_symlink_input_rejected(self):
        path = self.recipe()
        (path.parent / 'link').symlink_to('/etc/passwd')
        self.assertIn('symlink recipe input', ' '.join(checks.recipe(path)['errors']))

    def test_artifact_metadata_and_no_extraction(self):
        path = self.archive()
        self.assertFalse(checks.package(path)['errors'])
        self.assertFalse((self.root / 'usr').exists())

    def test_archive_traversal_and_duplicate(self):
        path = self.archive(extra={'../outside': b'bad'})
        with self.assertRaisesRegex(ValueError, 'unsafe archive'):
            checks.package(path)
        with tarfile.open(path, 'w') as archive:
            for _ in range(2):
                archive.addfile(tarfile.TarInfo('duplicate'))
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            checks.package(path)

    def test_archive_hooks_protected_paths_and_ownership(self):
        path = self.archive(extra={'.INSTALL': b'commands', 'boot/kernel': b'kernel'})
        errors = ' '.join(checks.package(path)['errors'])
        self.assertIn('hook requires', errors)
        self.assertIn('protected platform', errors)
        with tarfile.open(path, 'w') as archive:
            member = tarfile.TarInfo('file')
            member.uid = 1000
            member.mode = 0o4755
            archive.addfile(member)
        errors = ' '.join(checks.package(path)['errors'])
        self.assertIn('non-root', errors)
        self.assertIn('setuid', errors)

    def test_escaping_link_special_member_and_size_limit(self):
        path = self.root / 'bad.tar'
        with tarfile.open(path, 'w') as archive:
            member = tarfile.TarInfo('usr/link')
            member.type = tarfile.SYMTYPE
            member.linkname = '../../outside'
            archive.addfile(member)
        with self.assertRaisesRegex(ValueError, 'escaping symlink'):
            checks.package(path)
        with tarfile.open(path, 'w') as archive:
            member = tarfile.TarInfo('device')
            member.type = tarfile.CHRTYPE
            archive.addfile(member)
        with self.assertRaisesRegex(ValueError, 'special archive'):
            checks.package(path)
        with patch.object(checks, 'MAX_MEMBER', 1):
            with self.assertRaisesRegex(ValueError, 'oversized'):
                checks.package(self.archive())

    def test_elf_arch_and_16k_alignment(self):
        data = bytearray(120)
        data[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<H', data, 16, 2)
        struct.pack_into('<H', data, 18, 183)
        struct.pack_into('<H', data, 52, 64)
        struct.pack_into('<Q', data, 32, 64)
        struct.pack_into('<HH', data, 54, 56, 1)
        struct.pack_into('<I', data, 64, 1)
        struct.pack_into('<Q', data, 112, 16384)
        self.assertFalse(checks.elf_check(data)['errors'])
        struct.pack_into('<Q', data, 112, 4096)
        self.assertIn('16K', ' '.join(checks.elf_check(data)['errors']))
        struct.pack_into('<H', data, 18, 62)
        self.assertIn('machine', ' '.join(checks.elf_check(data)['errors']))
        self.assertIn('arch=any', ' '.join(checks.package(self.archive(payload=bytes(data)))['errors']))

    def test_conflicting_package_file(self):
        report = checks.package(self.archive())
        self.assertTrue(checks.conflicts([report, report]))

    def test_comparison_and_tampered_evidence(self):
        artifact = self.archive()
        first, second = self.evidence('first', artifact), self.evidence('second', artifact)
        self.assertEqual(compare.compare(first, second)['status'], 'contents-reproduced')
        with self.assertRaisesRegex(ValueError, 'different evidence'):
            compare.compare(first, first)
        (second / 'artifacts' / artifact.name).write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'changed evidence'):
            compare.compare(first, second)

    def test_comparison_content_and_provenance_failure(self):
        first = self.evidence('first', self.archive())
        second = self.evidence('second', self.archive(payload=b'different'))
        self.assertEqual(compare.compare(first, second)['status'], 'fail')
        path = second / 'provenance.json'
        record = json.loads(path.read_text())
        record['image'] = 'other'
        path.write_text(json.dumps(record))
        self.assertIn('input mismatch: image', compare.compare(first, second)['errors'])
        record['status'] = 'failed'
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, 'has not passed'):
            compare.compare(first, second)

    def test_all_comparators_require_successful_exit_and_matching_network(self):
        artifact = self.archive()
        first, second = self.evidence('first', artifact), self.evidence('second', artifact)
        first_path, second_path = (directory / 'provenance.json' for directory in (first, second))
        original = json.loads(second_path.read_text())
        for comparator in (compare, compare_v2, compare_v3):
            with self.subTest(comparator=comparator.__name__):
                for key, values, error in (
                    ('exit_code', (1, False, 0.0, '0', None), 'zero build exit code'),
                    ('network', ('host', None), 'recorded build network'),
                ):
                    for value in values:
                        with self.subTest(key=key, value=value):
                            bad = dict(original, **{key: value})
                            if value is None:
                                bad.pop(key)
                            second_path.write_text(json.dumps(bad))
                            with self.assertRaisesRegex(ValueError, error):
                                comparator.compare(first, second)
                second_path.write_text(json.dumps(dict(original, network='bridge')))
                self.assertIn('input mismatch: network', comparator.compare(first, second)['errors'])
                first_record = json.loads(first_path.read_text())
                first_path.write_text(json.dumps(dict(first_record, network='bridge')))
                self.assertEqual(comparator.compare(first, second)['status'], 'contents-reproduced')
                first_path.write_text(json.dumps(first_record))
                second_path.write_text(json.dumps(original))

    def test_all_comparators_require_valid_bound_inventory(self):
        artifact = self.archive()
        first, second = self.evidence('first', artifact), self.evidence('second', artifact)
        originals = {directory: json.loads((directory / 'provenance.json').read_text())
                     for directory in (first, second)}
        for expected_bytes, observed_bytes, claimed, error in (
            (b'base-devel 1-1\n', b'base-devel 1-1\n', '0' * 64, 'recorded expected package lock checksum differs'),
            (b'base-devel 1-1\n', b'base-devel 2-1\n', None, 'observed builder package lock differs'),
            (b'', b'', None, 'expected package lock is empty'),
            (b'\n  \n', b'\n  \n', None, 'expected package lock is empty'),
            (b'not-a-package-inventory\n', b'not-a-package-inventory\n', None, 'invalid pacman -Q inventory row'),
            (b'base-devel  1-1\n', b'base-devel  1-1\n', None, 'invalid pacman -Q inventory row'),
            (b'base-devel 1-1', b'base-devel 1-1', None, 'inventory must end with a newline'),
            (b'base-devel abc\n', b'base-devel abc\n', None, 'invalid pacman -Q inventory row'),
            (b'base-devel 1-1\nacl 2-1\n', b'base-devel 1-1\nacl 2-1\n', None, 'sorted with unique'),
            (b'base-devel 1-1\nbase-devel 2-1\n', b'base-devel 1-1\nbase-devel 2-1\n', None, 'sorted with unique'),
        ):
            for directory, original in originals.items():
                expected = directory / 'expected-packages.lock'
                observed = directory / 'artifacts/packages.lock'
                expected.write_bytes(expected_bytes)
                observed.write_bytes(observed_bytes)
                record = dict(original, expected_packages_sha256=claimed or checks.digest(expected))
                record['files'] = {
                    **original['files'],
                    'expected-packages.lock': checks.digest(expected),
                    'artifacts/packages.lock': checks.digest(observed),
                }
                (directory / 'provenance.json').write_text(json.dumps(record))
            for comparator in (compare, compare_v2, compare_v3):
                with self.subTest(comparator=comparator.__name__, error=error, expected=expected_bytes):
                    with self.assertRaisesRegex(ValueError, error):
                        comparator.compare(first, second)

    def test_all_comparators_reject_rehashed_generated_metadata(self):
        path = self.evidence('fixture', self.archive(), reviewed_srcinfo=True)
        relative = 'artifacts/generated.SRCINFO'
        generated = path / relative
        original = generated.read_text()
        provenance = path / 'provenance.json'
        record = json.loads(provenance.read_text())
        for text, reason in (
            ('synthetic fixture\n', 'invalid metadata line'),
            (original.partition('\n')[2], 'single nonempty pkgbase'),
            (original.replace('source = payload', 'source = another'), 'generated metadata differs from reviewed source'),
            (original.replace('\tpkgver =', '  pkgver ='), 'differs from reviewed .SRCINFO'),
        ):
            generated.write_text(text)
            record['files'][relative] = checks.digest(generated)
            provenance.write_text(json.dumps(record))
            for comparator in (compare, compare_v2, compare_v3):
                with self.subTest(comparator=comparator.__name__, reason=reason):
                    with self.assertRaisesRegex(ValueError, reason):
                        comparator.verify(path)
        # The container's strict comparison permits comments and blank lines.
        generated.write_text(original + '\n# generated fixture\n')
        record['files'][relative] = checks.digest(generated)
        provenance.write_text(json.dumps(record))
        for comparator in (compare, compare_v2, compare_v3):
            self.assertEqual(comparator.verify(path)[0], record)

    def test_all_comparators_reject_resealed_recipe_with_bad_local_source(self):
        archive = self.archive()
        attempts = [self.evidence(name, archive, reviewed_srcinfo=True) for name in ('first', 'second')]
        for path in attempts:
            payload = path / 'inputs/payload'
            payload.write_text('unexpected local source')
            provenance = path / 'provenance.json'
            record = json.loads(provenance.read_text())
            record['recipe_inputs']['payload'] = checks.digest(payload)
            provenance.write_text(json.dumps(record))
            self.assertEqual(checks.recipe(path / 'inputs/PKGBUILD')['errors'],
                             ['local source checksum mismatch: payload'])
        for comparator in (compare, compare_v2, compare_v3):
            with self.subTest(comparator=comparator.__name__):
                with self.assertRaisesRegex(ValueError, 'local source checksum mismatch: payload'):
                    comparator.compare(*attempts)

    def test_v1_preserves_scoped_archive_policy_for_protected_package(self):
        name = 'speakersafetyd'
        archive = self.archive(extra={
            '.PKGINFO': f'pkgname = {name}\npkgver = 1-1\narch = any\nlicense = MIT\n'.encode(),
            '.BUILDINFO': (f'format = 2\npkgname = {name}\npkgver = 1-1\npkgarch = any\n'
                           f'pkgbuild_sha256sum = {"a" * 64}\n').encode(),
        })
        path = self.evidence('scoped', archive, package_name=name)
        validation = path / 'validation.json'
        report = checks.package(path / 'artifacts' / archive.name)
        self.assertEqual(report['errors'], [f'protected platform package name: {name}'])
        with self.assertRaisesRegex(ValueError, 'artifact validation failed'):
            compare.verify(path)

        # The scoped audio adapter replaces the v1 archive inspector.
        scoped_report = dict(report, errors=[], status='artifact-static-pass')
        validation.write_text(json.dumps({'artifacts': [scoped_report], 'errors': []}))
        provenance = path / 'provenance.json'
        record = json.loads(provenance.read_text())
        record['files']['validation.json'] = checks.digest(validation)
        provenance.write_text(json.dumps(record))
        with patch.object(compare, 'package', return_value=scoped_report):
            self.assertEqual(compare.verify(path)[0], record)

    def test_all_comparators_match_builder_srcinfo_whitespace(self):
        archive = self.archive()
        attempts = [self.evidence(name, archive, reviewed_srcinfo=True) for name in ('first', 'second')]
        generated = (attempts[0] / 'artifacts/generated.SRCINFO').read_text()
        original = (attempts[0] / 'inputs/.SRCINFO').read_text()
        for prefix, accepted in (('\u2003# reviewed fixture\n', True),
                                 ('\u3000\n', True),
                                 ('\u00a0# no-break space\n', False)):
            for path in attempts:
                reviewed = path / 'inputs/.SRCINFO'
                provenance = path / 'provenance.json'
                record = json.loads(provenance.read_text())
                reviewed.write_text(prefix + original)
                record['recipe_inputs']['.SRCINFO'] = checks.digest(reviewed)
                provenance.write_text(json.dumps(record))
                self.assertFalse(checks.recipe(path / 'inputs/PKGBUILD')['errors'])
            for entry in ('container-entry.sh', 'container-entry-v2.sh'):
                with self.subTest(entry=entry, prefix=prefix):
                    producer = self.srcinfo_comparison(prefix + original, generated, entry)
                    self.assertEqual(producer.returncode == 0, accepted, producer.stdout)
            for comparator in (compare, compare_v2, compare_v3):
                with self.subTest(comparator=comparator.__name__, prefix=prefix):
                    if accepted:
                        self.assertEqual(comparator.compare(*attempts)['status'], 'contents-reproduced')
                    else:
                        with self.assertRaisesRegex(ValueError, 'differs from reviewed .SRCINFO'):
                            comparator.compare(*attempts)

    def test_all_comparators_reject_rehashed_validation(self):
        path = self.evidence('fixture', self.archive())
        validation = path / 'validation.json'
        original = json.loads(validation.read_text())
        wrong_payload = json.loads(validation.read_text())
        wrong_payload['artifacts'][0]['members']['usr/share/example/data']['sha256'] = '0' * 64
        wrong_type = json.loads(validation.read_text())
        wrong_type['artifacts'][0]['members']['usr/share/example/data']['uid'] = False
        provenance = path / 'provenance.json'
        record = json.loads(provenance.read_text())
        for text in ('synthetic fixture\n', json.dumps([]), json.dumps(dict(original, artifacts=[])),
                     json.dumps(dict(original, errors=['claimed failure'])),
                     json.dumps(wrong_payload), json.dumps(wrong_type)):
            validation.write_text(text)
            record['files']['validation.json'] = checks.digest(validation)
            provenance.write_text(json.dumps(record))
            for comparator in (compare, compare_v2, compare_v3):
                with self.subTest(comparator=comparator.__name__, text=text[:64]):
                    with self.assertRaisesRegex(ValueError, r'validation\.json'):
                        comparator.verify(path)

    def test_all_comparators_bind_recipe_snapshot_and_archive(self):
        archive = self.archive()
        for change, reason in (
            ('extra input', 'changed recipe snapshot'),
            ('changed metadata', 'recorded recipe metadata differs from recipe snapshot'),
            ('unlisted archive', 'artifact missing/changed in evidence closure'),
            ('second archive', 'single-package recipe must produce exactly one artifact'),
        ):
            path = self.evidence(change, archive)
            provenance = path / 'provenance.json'
            record = json.loads(provenance.read_text())
            if change == 'extra input':
                (path / 'inputs/extra').write_text('unrecorded recipe file')
            elif change == 'changed metadata':
                generated = path / 'artifacts/generated.SRCINFO'
                generated.write_text(generated.read_text().replace('source = payload', 'source = other'))
                record['recipe_metadata']['source'] = ['other']
                record['files']['artifacts/generated.SRCINFO'] = checks.digest(generated)
            elif change == 'unlisted archive':
                record['files'].pop(f'artifacts/{archive.name}')
            else:
                second = path / 'artifacts/second.pkg.tar.gz'
                second.write_bytes((path / 'artifacts' / archive.name).read_bytes())
                record['artifacts'][second.name] = checks.digest(second)
                record['files'][f'artifacts/{second.name}'] = checks.digest(second)
            provenance.write_text(json.dumps(record))
            for comparator in (compare, compare_v2, compare_v3):
                with self.subTest(comparator=comparator.__name__, change=change):
                    with self.assertRaisesRegex(ValueError, reason):
                        comparator.verify(path)

    def test_unpinned_images_rejected(self):
        for value in ('arm:latest', 'arm@sha256:123', 'image;command'):
            with self.assertRaises(Exception):
                build.image_pin(value)
        self.assertEqual(build.image_pin('sha256:' + 'a' * 64), 'sha256:' + 'a' * 64)

    def test_missing_dependencies_and_cycle(self):
        report = checks.recipe(self.recipe())
        report['metadata']['depends'] = ['missing']
        self.assertIn('unresolved', ' '.join(dependencies.resolve([report], [])['errors']))
        report['metadata']['depends'] = ['example']
        self.assertIn('cycle', ' '.join(dependencies.resolve([report], [])['errors']))
        self.assertFalse(dependencies.resolve([report], [{'name': 'example', 'version': '1-1', 'arch': 'aarch64'}])['errors'])

    def test_versioned_provides_and_wrong_arch(self):
        report = checks.recipe(self.recipe())
        report['metadata']['depends'] = ['virtual>=2']
        with patch.object(dependencies.subprocess, 'check_output', return_value='0'):
            result = dependencies.resolve([report], [{'name': 'provider', 'version': '2', 'arch': 'any', 'provides': ['virtual=2']}])
        self.assertFalse(result['errors'])
        result = dependencies.resolve([report], [{'name': 'provider', 'version': '2', 'arch': 'any', 'provides': ['virtual']}])
        self.assertTrue(result['errors'])
        with self.assertRaisesRegex(ValueError, 'invalid aarch64'):
            dependencies.resolve([report], [{'name': 'bad', 'version': '1', 'arch': 'x86_64'}])

    def test_generated_metadata_binding_both_directions(self):
        reviewed = checks.recipe(self.recipe())['metadata']
        generated = dict(reviewed)
        generated['pkgbase'] = ['example']
        build.bind_generated(reviewed, generated)
        for key in ('depends', 'depends_aarch64', 'provides', 'conflicts', 'replaces', 'install'):
            changed = dict(generated)
            changed[key] = ['unexpected']
            with self.assertRaisesRegex(ValueError, 'differs'):
                build.bind_generated(reviewed, changed)
        with self.assertRaisesRegex(ValueError, 'split'):
            build.normalize_metadata(dict(reviewed, pkgname=['first', 'second']))

    def test_final_artifact_binds_version_dependencies_and_recipe(self):
        reviewed = checks.recipe(self.recipe())['metadata']
        report = checks.package(self.archive())
        report['metadata']['.PKGINFO']['pkgbase'] = ['example']
        self.assertFalse(build.bind_artifact(reviewed, report, 'a' * 64))
        for field in ('depend', 'provides', 'conflict', 'replaces', 'pkgver'):
            changed = json.loads(json.dumps(report))
            changed['metadata']['.PKGINFO'][field] = ['unexpected']
            self.assertTrue(build.bind_artifact(reviewed, changed, 'a' * 64))
        self.assertIn('PKGBUILD hash', ' '.join(build.bind_artifact(reviewed, report, 'b' * 64)))
        report['members']['.INSTALL'] = {}
        self.assertIn('installation hook', ' '.join(build.bind_artifact(reviewed, report, 'a' * 64)))

    def test_audio_override_and_link_ancestor_are_blocked(self):
        for path in ('usr/share/pipewire/asahi.conf', 'etc/wireplumber/asahi.conf',
                     'etc/modprobe.d/asahi.conf', 'etc/modules-load.d/asahi.conf',
                     'etc/sysctl.d/asahi.conf', 'usr/lib/systemd/system/speakersafetyd.service'):
            self.assertIn('protected platform', ' '.join(checks.package(self.archive(extra={path: b'override'}))['errors']))
        artifact = self.root / 'link.tar'
        with tarfile.open(artifact, 'w') as archive:
            member = tarfile.TarInfo('usr/share/link')
            member.type = tarfile.SYMTYPE
            member.linkname = '/boot'
            archive.addfile(member)
            archive.addfile(tarfile.TarInfo('usr/share/link/kernel'))
        self.assertIn('non-directory ancestor', ' '.join(checks.package(artifact)['errors']))

    def test_executable_without_load_segments_and_relocatable(self):
        data = bytearray(64)
        data[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<H', data, 16, 2)
        struct.pack_into('<H', data, 18, 183)
        struct.pack_into('<H', data, 52, 64)
        self.assertIn('program headers', ' '.join(checks.elf_check(data)['errors']))
        struct.pack_into('<H', data, 16, 1)
        result = checks.elf_check(data)
        self.assertFalse(result['errors'])
        self.assertEqual(result['page_alignment'], 'not-applicable-relocatable')

    def test_reviewed_input_pin_covers_the_exact_loaded_bytes(self):
        recipe = self.recipe()
        reviewed = self.root / 'reviewed.json'
        hashes = checks.recipe(recipe)['input_sha256']
        reviewed.write_text(json.dumps(hashes, indent=2) + '\n')
        matching_pin = checks.digest(reviewed)
        # The same decoded map has a different digest when serialized differently.
        compact = self.root / 'compact.json'
        compact.write_text(json.dumps(hashes, separators=(',', ':')))
        self.assertEqual(json.loads(compact.read_text()), hashes)
        lock = self.root / 'packages.lock'
        lock.write_text('base-devel 1-1\n')
        image = 'sha256:' + 'c' * 64
        output = self.root / 'uncreated-build'
        argv = ['build.py', str(recipe.parent), '--image', image, '--output', str(output),
                '--mode', 'native', '--source-date-epoch', '1', '--expected-packages', str(lock),
                '--reviewed-inputs', str(reviewed)]

        for pin, accepted in ((None, True), (matching_pin, True), (checks.digest(compact), False)):
            with self.subTest(pin=pin):
                args = argv if pin is None else [*argv, '--reviewed-inputs-sha256', pin]
                stderr = io.StringIO()
                with patch.object(sys, 'argv', args), \
                     patch.object(build, 'capture', side_effect=ValueError('inert image check')) as capture, \
                     patch.object(build.subprocess, 'run') as run, contextlib.redirect_stderr(stderr):
                    self.assertEqual(build.main(), 1)
                run.assert_not_called()
                self.assertFalse(output.exists())
                if accepted:
                    capture.assert_called_once_with(['docker', 'image', 'inspect', image])
                    self.assertEqual(stderr.getvalue().strip(), 'inert image check')
                else:
                    capture.assert_not_called()
                    self.assertIn('reviewed input file does not match pinned SHA-256', stderr.getvalue())

    def test_full_build_acceptance_rejects_hidden_metadata_and_wrong_version(self):
        path = self.recipe()
        reviewed = checks.recipe(path)
        reviewed_file = self.root / 'reviewed.json'
        reviewed_file.write_text(json.dumps(reviewed['input_sha256']))
        lock = self.root / 'packages.lock'
        lock.write_text('base-devel 1-1\n')
        image = 'sha256:' + 'c' * 64

        def fake_capture(command):
            if command[1:3] == ['image', 'inspect']:
                return json.dumps([{'Architecture': 'arm64', 'Os': 'linux', 'Id': image}])
            return 'aarch64'

        for scenario in ('valid', 'hidden-dependency', 'wrong-version', 'hidden-provide', 'hidden-install', 'symlink-output', 'missing-evidence', 'invalid-archive', 'timeout'):
            output = self.root / ('build-' + scenario)

            def fake_run(command, **kwargs):
                if command[1:3] == ['rm', '-f']:
                    return subprocess.CompletedProcess(command, 0)
                mount = next(value for value in command if value.startswith('type=bind,src=') and ',dst=/out' in value)
                directory = Path(mount.split('src=', 1)[1].split(',dst=', 1)[0])
                directory.joinpath('packages.lock').write_text(lock.read_text())
                for name in ('environment.txt', 'config.sha256', 'makepkg.conf', 'pacman.conf'):
                    directory.joinpath(name).write_text('synthetic test fixture')
                generated = dict(reviewed['metadata'], pkgbase=['example'])
                if scenario == 'hidden-dependency':
                    generated['depends_aarch64'] = ['unexpected']
                if scenario == 'hidden-install':
                    generated['install'] = ['hook.install']
                directory.joinpath('generated.SRCINFO').write_text(''.join(
                    f'{key} = {value}\n' for key, values in generated.items() for value in values))
                version = '999-1' if scenario == 'wrong-version' else '1-1'
                pkginfo = f'pkgname = example\npkgbase = example\npkgver = {version}\narch = any\nlicense = MIT\n'
                if scenario == 'hidden-provide':
                    pkginfo += 'provides = linux-asahi\n'
                buildinfo = f'format = 2\npkgname = example\npkgver = {version}\npkgarch = any\npkgbuild_sha256sum = {reviewed["input_sha256"]["PKGBUILD"]}\n'
                artifact = self.archive(extra={'.PKGINFO': pkginfo.encode(), '.BUILDINFO': buildinfo.encode()})
                directory.joinpath(artifact.name).write_bytes(artifact.read_bytes())
                if scenario == 'invalid-archive':
                    directory.joinpath(artifact.name).write_bytes(b'not a package archive')
                if scenario == 'missing-evidence':
                    directory.joinpath('environment.txt').unlink()
                if scenario == 'timeout':
                    raise subprocess.TimeoutExpired(command, 1)
                if scenario == 'symlink-output':
                    directory.joinpath('host-path').symlink_to(self.root / 'reviewed.json')
                return subprocess.CompletedProcess(command, 0)

            argv = ['build.py', str(path.parent), '--image', image, '--output', str(output),
                    '--mode', 'native', '--source-date-epoch', '1', '--expected-packages', str(lock),
                    '--reviewed-inputs', str(reviewed_file)]
            with patch.object(sys, 'argv', argv), patch.object(build, 'capture', side_effect=fake_capture), \
                 patch.object(build.subprocess, 'run', side_effect=fake_run) as execution, contextlib.redirect_stderr(io.StringIO()):
                result = build.main()
            record = json.loads((output / 'provenance.json').read_text())
            self.assertEqual(result, 0 if scenario == 'valid' else 1, scenario)
            self.assertEqual(record['status'], 'built-package-static-pass' if scenario == 'valid' else 'failed', scenario)
            if scenario == 'timeout':
                cleanup = [call.args[0] for call in execution.call_args_list if call.args[0][1:3] == ['rm', '-f']]
                self.assertEqual(cleanup, [['docker', 'rm', '-f', record['clean_environment_id']]])

    def test_docker_handoff_uses_the_recorded_entry_bytes_after_path_changes(self):
        path = self.recipe()
        reviewed = self.root / 'reviewed.json'
        reviewed.write_text(json.dumps(checks.recipe(path)['input_sha256']))
        lock = self.root / 'packages.lock'
        lock.write_text('base-devel 1-1\n')
        image = 'sha256:' + 'c' * 64
        entry = self.root / 'container-entry.sh'
        reviewed_entry = ROOT / 'scripts/build/container-entry.sh'
        original = reviewed_entry.read_bytes()

        for change in ('overwrite', 'replace', 'preauthenticated'):
            with self.subTest(change=change):
                if change == 'preauthenticated':
                    entry.unlink()
                else:
                    entry.write_bytes(original)
                output = self.root / change
                argv = ['build.py', str(path.parent), '--image', image, '--output', str(output),
                        '--mode', 'native', '--source-date-epoch', '1', '--expected-packages', str(lock),
                        '--reviewed-inputs', str(reviewed)]

                def mocked_docker(command, **kwargs):
                    record = json.loads((output / 'provenance.json').read_text())
                    self.assertEqual(record['entry_script_sha256'], checks.digest(reviewed_entry))
                    self.assertEqual(record['command'], command)
                    replacement = entry.with_suffix('.new') if change == 'replace' else entry
                    replacement.write_bytes(b'# different inert bytes\n')
                    if change == 'replace':
                        replacement.replace(entry)
                    self.assertFalse(any(',dst=/builder-entry.sh,' in arg for arg in command))
                    self.assertEqual(command[-6:-2], ['--entrypoint', '/bin/bash', image, '-c'])
                    self.assertEqual(command[-1], '/builder-entry.sh')
                    received = command[-2].encode('utf-8')
                    self.assertEqual(received, original)
                    return subprocess.CompletedProcess(command, 17)

                with patch.object(sys, 'argv', argv), patch.object(build, '__file__', str(self.root / 'build.py')), \
                     patch.object(build, 'capture', side_effect=[json.dumps([
                         dict(Architecture='arm64', Os='linux', Id=image)]), 'aarch64']), \
                     patch.object(build.subprocess, 'run', side_effect=mocked_docker) as run, \
                     contextlib.redirect_stderr(io.StringIO()):
                    entry_script = original if change == 'preauthenticated' else None
                    self.assertEqual(build.main(entry_script=entry_script), 1)
                run.assert_called_once()
                self.assertEqual(json.loads((output / 'provenance.json').read_text())['exit_code'], 17)

    def test_builder_checks_private_recipe_copy_before_makepkg(self):
        recipe = self.recipe()
        extra = recipe.parent / 'line\nwith \\ spaces and é'
        extra.write_bytes(b'input with an unusual name\n')
        reviewed = self.root / 'reviewed.json'
        inputs = checks.recipe(recipe)['input_sha256']
        reviewed.write_text(json.dumps(inputs))
        lock = self.root / 'packages.lock'
        lock.write_text('base-devel 1-1\n')
        image = 'sha256:' + 'c' * 64
        run_fixture = subprocess.run
        env_name = 'CACHY_ASAHI_RECIPE_INPUTS_SHA256'

        for change in ('none', 'changed-pkgbuild', 'extra-file', 'removed-file', 'symlink', 'missing-pin'):
            with self.subTest(change=change):
                output = self.root / change
                private = output / 'private-copy'
                argv = ['build.py', str(recipe.parent), '--image', image, '--output', str(output),
                        '--mode', 'native', '--source-date-epoch', '1', '--expected-packages', str(lock),
                        '--reviewed-inputs', str(reviewed)]

                def mocked_docker(command, **kwargs):
                    record = json.loads((output / 'provenance.json').read_text())
                    self.assertEqual(record['recipe_inputs'], inputs)
                    staging = output / 'inputs'
                    if change == 'changed-pkgbuild':
                        (staging / 'PKGBUILD').write_text('# different inert recipe\n')
                    elif change == 'extra-file':
                        (staging / 'extra').write_text('unreviewed local input\n')
                    elif change == 'removed-file':
                        (staging / extra.name).unlink()
                    elif change == 'symlink':
                        (staging / 'payload').unlink()
                        (staging / 'payload').symlink_to(recipe.parent / 'payload')
                    private.mkdir()
                    entry = command[-2]
                    functions = entry[entry.index('compare_srcinfo() {'):entry.index('[[ $' + '{CACHY_ASAHI_CONTAINER')]
                    start = entry.index('cp -R /inputs/. /tmp/work/')
                    end = entry.index('\n{\n  uname -a', start)
                    stage = entry[start:end].replace('cp -R /inputs/. /tmp/work/', 'cp -R "$1/." "$2/"')
                    stage = stage.replace('cd /tmp/work', 'cd "$2"')
                    expected = next((arg.split('=', 1)[1] for arg in command if arg.startswith(env_name + '=')), '')
                    if change == 'missing-pin':
                        expected = ''
                    completed = run_fixture(['bash', '-euo', 'pipefail', '-c',
                        functions + stage + '\nprintf "reached makepkg boundary\\n"\n',
                        'mocked-container-entry', str(staging), str(private)],
                        env={**os.environ, 'LC_ALL': 'C.UTF-8', env_name: expected}, capture_output=True, timeout=5)
                    self.assertEqual(completed.returncode == 0, change == 'none', completed.stderr)
                    self.assertEqual(b'reached makepkg boundary' in completed.stdout, change == 'none')
                    return subprocess.CompletedProcess(command, 17)

                with patch.object(sys, 'argv', argv), patch.object(build, 'capture', side_effect=[
                    json.dumps([dict(Architecture='arm64', Os='linux', Id=image)]), 'aarch64'
                ]), patch.object(build.subprocess, 'run', side_effect=mocked_docker) as run, \
                     contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(build.main(), 1)
                run.assert_called_once()

    def test_copied_evidence_does_not_count_as_second_execution(self):
        first = self.evidence('first', self.archive())
        second = self.root / 'copied'
        shutil.copytree(first, second)
        self.assertIn('different recorded clean container IDs required', compare.compare(first, second)['errors'])

    def test_provision_context_only_and_missing_signature(self):
        cache = self.root / 'cache'
        cache.mkdir()
        package = cache / 'dependency-1-1-any.pkg.tar.zst'
        signature = cache / (package.name + '.sig')
        package.write_bytes(b'synthetic archive for context-only test')
        signature.write_bytes(b'synthetic signature; not trusted')
        checksums = self.root / 'cache.json'
        checksums.write_text(json.dumps({p.name: checks.digest(p) for p in (package, signature)}))
        output = self.root / 'context'
        argv = ['provision.py', '--base-image', 'registry.example/arm@sha256:' + 'a' * 64,
                '--cache', str(cache), '--checksums', str(checksums), '--output', str(output)]
        with patch.object(sys, 'argv', argv), patch.object(provision, 'capture') as captured, \
             patch.object(provision.subprocess, 'run') as executed, patch('builtins.print'):
            self.assertEqual(provision.main(), 0)
            captured.assert_not_called()
            executed.assert_not_called()
        self.assertEqual(json.loads((output / 'provision.json').read_text())['status'], 'context-only')
        self.assertIn('LocalFileSigLevel = Required', (output / 'offline-pacman.conf').read_text())
        checksums.write_text(json.dumps({package.name: checks.digest(package)}))
        argv[-1] = str(self.root / 'missing-sig-context')
        with patch.object(sys, 'argv', argv), patch('builtins.print'):
            self.assertEqual(provision.main(), 1)
        self.assertFalse((self.root / 'missing-sig-context').exists())

    def test_special_recipe_inputs_and_empty_discovery_fail(self):
        path = self.recipe()
        os.mkfifo(path.parent / 'pipe')
        self.assertIn('special recipe input', ' '.join(checks.recipe(path)['errors']))
        empty = self.root / 'empty'
        empty.mkdir()
        with patch.object(sys, 'argv', ['checks.py', 'recipes', '--root', str(empty)]), patch('builtins.print'):
            self.assertEqual(checks.main(), 1)

    def test_protected_package_relations_rejected(self):
        path = self.recipe("provides=('linux-asahi')\n")
        self.assertIn('protected platform package relation', ' '.join(checks.recipe(path)['errors']))
        artifact = self.archive(extra={'.PKGINFO': b'pkgname = example\npkgver = 1-1\narch = any\nlicense = MIT\nprovides = linux-asahi\n'})
        self.assertIn('protected platform package relation', ' '.join(checks.package(artifact)['errors']))

    def test_native_label_and_image_architecture_fail_before_execution(self):
        path = self.recipe()
        reviewed_file = self.root / 'reviewed.json'
        reviewed_file.write_text(json.dumps(checks.recipe(path)['input_sha256']))
        lock = self.root / 'packages.lock'
        lock.write_text('base-devel 1-1\n')
        image = 'sha256:' + 'c' * 64
        for host_arch, image_arch in (('x86_64', 'arm64'), ('aarch64', 'amd64')):
            out = self.root / (host_arch + '-' + image_arch)
            argv = ['build.py', str(path.parent), '--image', image, '--output', str(out),
                    '--mode', 'native', '--source-date-epoch', '1', '--expected-packages', str(lock),
                    '--reviewed-inputs', str(reviewed_file)]
            def fake_capture(command):
                return json.dumps([{'Architecture': image_arch, 'Os': 'linux', 'Id': image}]) if command[1:3] == ['image', 'inspect'] else host_arch
            with patch.object(sys, 'argv', argv), patch.object(build, 'capture', side_effect=fake_capture), \
                 patch.object(build.subprocess, 'run') as executed, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(build.main(), 1)
                executed.assert_not_called()
            self.assertFalse(out.exists())

    def test_symlinked_metadata_never_reads_external_target(self):
        path = self.recipe()
        external = self.root / 'private.txt'
        external.write_text('secret that must never be parsed as metadata')
        (path.parent / '.SRCINFO').symlink_to(external)
        self.assertIn('symlink recipe input', ' '.join(checks.recipe(path)['errors']))
        (path.parent / '.SRCINFO').unlink()
        path.unlink()
        path.symlink_to(external)
        self.assertIn('symlink recipe input', ' '.join(checks.recipe(path)['errors']))

    def test_aarch64_only_sources_and_dependencies(self):
        path = self.recipe("depends_aarch64=('arm-runtime')\n")
        path.write_text(path.read_text().replace('source=', 'source_aarch64=').replace('sha256sums=', 'sha256sums_aarch64='))
        report = checks.recipe(path)
        self.assertFalse(report['errors'])
        self.assertIn('arm-runtime', ' '.join(dependencies.resolve([report], [])['errors']))
        self.assertFalse(dependencies.resolve([report], [{'name': 'arm-runtime', 'version': '1', 'arch': 'aarch64'}])['errors'])

    def test_aarch64_provider_and_conflict_participate_in_resolution(self):
        report = checks.recipe(self.recipe("provides_aarch64=('arm-virtual')\nconflicts_aarch64=('old-runtime')\n"))
        inventory = [{'name': 'old-runtime', 'version': '1', 'arch': 'aarch64'}]
        self.assertIn('conflicts', ' '.join(dependencies.resolve([report], inventory)['errors']))
        consumer = {'metadata': {'pkgname': ['consumer'], 'pkgver': ['1'], 'pkgrel': ['1'], 'depends_aarch64': ['arm-virtual']}}
        del report['metadata']['conflicts_aarch64']
        self.assertEqual(dependencies.resolve([consumer, report], [])['build_order'], ['example', 'consumer'])

    def test_provision_mixed_original_archive_formats_preserve_signed_bytes(self):
        cache = self.root / 'signed-cache'
        cache.mkdir()
        expected, original = {}, {}
        for suffix in ('.zst', '.xz', '.gz'):
            name = 'dependency-' + suffix[1:] + '-1-1-aarch64.pkg.tar' + suffix
            for filename, data in ((name, ('original signed archive ' + suffix).encode()),
                                   (name + '.sig', ('detached signature ' + suffix).encode())):
                (cache / filename).write_bytes(data)
                original[filename] = data
                expected[filename] = checks.digest(cache / filename)
        checksums = self.root / 'signed-cache.json'
        checksums.write_text(json.dumps(expected))
        output = self.root / 'mixed-context'
        argv = ['provision.py', '--base-image', 'registry.example/arm@sha256:' + 'a' * 64,
                '--cache', str(cache), '--checksums', str(checksums), '--output', str(output)]
        with patch.object(sys, 'argv', argv), patch.object(provision, 'capture') as captured, \
             patch.object(provision.subprocess, 'run') as executed, patch('builtins.print'):
            self.assertEqual(provision.main(), 0)
            captured.assert_not_called()
            executed.assert_not_called()
        dockerfile = (output / 'Dockerfile').read_text()
        for name, data in original.items():
            self.assertEqual((output / 'deps' / name).read_bytes(), data)
            self.assertEqual(checks.digest(output / 'deps' / name), expected[name])
            if not name.endswith('.sig'):
                self.assertIn('/tmp/deps/' + name, dockerfile)
            else:
                self.assertNotIn('/tmp/deps/' + name, dockerfile)
        self.assertNotIn('*.pkg.tar.', dockerfile)
        self.assertEqual(json.loads((output / 'provision.json').read_text())['cache_sha256'], expected)
        xz_name = next(name for name in expected if name.endswith('.pkg.tar.xz'))
        (cache / xz_name).write_bytes(b'changed archive bytes')
        rejected = self.root / 'tampered-xz-context'
        argv[-1] = str(rejected)
        with patch.object(sys, 'argv', argv), patch('builtins.print'):
            self.assertEqual(provision.main(), 1)
        self.assertFalse(rejected.exists())

    def test_provision_rejects_unsupported_or_mismatched_signature_formats(self):
        cache = self.root / 'invalid-cache'
        cache.mkdir()
        checksums = self.root / 'invalid-cache.json'
        cases = [('unsupported.pkg.tar.bz2', 'unsupported.pkg.tar.bz2.sig'),
                 ('archive.pkg.tar.xz', 'archive.pkg.tar.gz.sig'),
                 ('unsafe name.pkg.tar.xz', 'unsafe name.pkg.tar.xz.sig')]
        for index, names in enumerate(cases):
            expected = {}
            for name in names:
                (cache / name).write_bytes(b'unchanged synthetic signed bytes')
                expected[name] = checks.digest(cache / name)
            checksums.write_text(json.dumps(expected))
            output = self.root / ('invalid-context-' + str(index))
            argv = ['provision.py', '--base-image', 'registry.example/arm@sha256:' + 'a' * 64,
                    '--cache', str(cache), '--checksums', str(checksums), '--output', str(output)]
            with patch.object(sys, 'argv', argv), patch('builtins.print'):
                self.assertEqual(provision.main(), 1)
            self.assertFalse(output.exists())

    def srcinfo_comparison(self, reviewed, generated, entry='container-entry.sh'):
        # Execute only the trusted read-only comparison function, never the
        # container entry or any recipe body on the host.
        source = (ROOT / 'scripts/build' / entry).read_text()
        start = source.index('compare_srcinfo() {')
        end = source.index('\n}', start) + len('\n}')
        self.assertIn('compare_srcinfo .SRCINFO /out/generated.SRCINFO', source)
        first, second = self.root / 'reviewed.SRCINFO', self.root / 'generated.SRCINFO'
        first.write_text(reviewed)
        second.write_text(generated)
        function = source[start:end] + '\ncompare_srcinfo "$1" "$2"\n'
        return subprocess.run(['bash', '-c', function, 'comparison-test', str(first), str(second)],
                              env=dict(os.environ, LC_ALL='C.UTF-8'), capture_output=True, text=True)

    def test_srcinfo_introductory_comments_and_blank_lines_are_only_normalization(self):
        generated = 'pkgbase = example\n\tdepends = runtime>=1\n\tsource = source.tar\npkgname = example\n'
        reviewed = '# Reviewed metadata; not executable\n\n' + generated.replace('\tpkg', '\n\tpkg') + '  # trailing full-line comment\n\n'
        self.assertEqual(self.srcinfo_comparison(reviewed, generated).returncode, 0)
        for changed in (generated.replace('runtime>=1', 'runtime>=2'),
                        generated + '\tdepends_aarch64 = unexpected\n',
                        generated + '\tinstall = hook.install\n',
                        generated.replace('\tdepends = runtime>=1\n\tsource = source.tar\n',
                                          '\tsource = source.tar\n\tdepends = runtime>=1\n'),
                        generated.replace('source.tar', 'source.tar # inline comment')):
            self.assertNotEqual(self.srcinfo_comparison(reviewed, changed).returncode, 0)

    def test_srcinfo_comparison_missing_input_never_passes(self):
        source = (ROOT / 'scripts/build/container-entry.sh').read_text()
        start = source.index('compare_srcinfo() {')
        end = source.index('\n}', start) + len('\n}')
        result = subprocess.run(['bash', '-c', source[start:end] + '\ncompare_srcinfo "$1" "$2"\n',
                                 'comparison-test', str(self.root / 'missing-a'), str(self.root / 'missing-b')],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
