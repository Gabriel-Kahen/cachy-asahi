#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Materialize the private reviewed 629-package custody set as a build context."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contract import HERE, REPO, locks, ordinary, require, sha

ALARM = '68B3537F39A313B3E574D06777193F152BDBE6A6'
COMMUNITY = '12CE6799A94A3F1B5DDFFE88F576553597FB8FEB'
VENDOR = {'alarm': ALARM, 'community': COMMUNITY}
HOOK = re.compile(r'(?:\./)?(?:usr/share/libalpm/hooks|etc/pacman.d/hooks)/([A-Za-z0-9_.@+-]+\.hook)')
ARCHIVE = re.compile(r'[A-Za-z0-9_+@.:-]+-(?:aarch64|any)\.pkg\.tar\.(?:xz|zst)')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def copy_pinned(row, target):
    source = Path(row['path'])
    require(source.is_absolute() and source.is_file() and not source.is_symlink()
            and 0 < row['bytes'] <= 512 * 1024**2, f'Invalid source: {source}')
    subprocess.run(['cp', '--reflink=auto', '--', source, target], check=True, timeout=90)
    require(target.stat().st_size == row['bytes'] and digest(target) == row['sha256'],
            f'Copied input differs: {source.name}')


def archive_hooks(path):
    result = subprocess.run(['bsdtar', '--fast-read', '-xOf', path, '.MTREE'],
                            capture_output=True, check=True, timeout=25).stdout
    require(0 < len(result) <= 8 * 1024**2, f'Invalid compressed MTREE: {path.name}')
    with gzip.GzipFile(fileobj=io.BytesIO(result)) as mtree:
        raw = mtree.read(32 * 1024**2 + 1)
    require(len(raw) <= 32 * 1024**2, f'Oversized MTREE: {path.name}')
    masked = set()
    for line in raw.decode().splitlines():
        leaf = line.partition(' ')[0]
        if leaf.removeprefix('./').startswith(('usr/share/libalpm/hooks/', 'etc/pacman.d/hooks/')):
            if leaf.endswith('.hook'):
                match = HOOK.fullmatch(leaf)
                require(match, f'Unrecognized hook path: {leaf}')
                masked.add(match[1])
    return masked


def stage(custody, expected_sha, output):
    raw = ordinary(custody, 8 * 1024**2)
    require(sha(raw) == expected_sha, 'Reviewed custody digest differs')
    reviewed = json.loads(raw)
    base = locks()['base']
    source_lock = HERE / 'base.lock'
    require(reviewed['base_lock_sha256'] == digest(source_lock), 'Custody uses a different base lock')
    packages = reviewed['packages']
    require({name: row['version'] for name, row in packages.items()} == base, 'Custody package lock differs')
    release = dict(line.split()[::-1] for line in
                   (REPO / 'docs/release/overlay-preview-1/SHA256SUMS').read_text().splitlines())
    output.mkdir(mode=0o700)
    inputs = output / 'inputs'
    media = inputs / 'packages'
    media.mkdir(parents=True)
    pins = {}
    for role, fingerprint in VENDOR.items():
        row = reviewed['keyrings'][role]
        require(row['primary'] == fingerprint, f'Unexpected {role} key')
        leaf = Path(f'{role}.gpg')
        copy_pinned(row, inputs / leaf)
        pins[leaf] = row['sha256']
    hooks, projects, names = set(), [], set()
    for name, row in sorted(packages.items()):
        archive, signature = row['archive'], row['signature']
        leaf = Path(archive['path']).name
        require(ARCHIVE.fullmatch(leaf) and leaf not in names and row['arch'] in ('aarch64', 'any'),
                f'Unexpected archive filename: {leaf}')
        names.add(leaf)
        target = media / leaf
        copy_pinned(archive, target)
        pins[Path('packages') / leaf] = archive['sha256']
        if row['policy'] == 'project-test':
            require(name.startswith('cachy-asahi-') and release[leaf] == archive['sha256'],
                    f'Preview digest differs: {leaf}')
            projects.append(leaf)
        else:
            require(row['policy'] == 'vendor' and signature['primary'] in VENDOR.values(),
                    f'Unknown archive signer: {leaf}')
            relative = Path('packages') / f'{leaf}.sig'
            copy_pinned(signature, inputs / relative)
            pins[relative] = signature['sha256']
        hooks.update(archive_hooks(target))
    require(len(projects) == 5, 'Expected the five pinned Preview archives')
    for name, content in [('hooks', sorted(hooks)), ('projects', sorted(projects)),
                          ('packages.list', sorted(names))]:
        path = inputs / name
        path.write_text(''.join(item + '\n' for item in content))
        pins[Path(name)] = digest(path)
    (inputs / 'SHA256SUMS').write_text(''.join(f'{pins[item]}  {item}\n' for item in sorted(pins)))
    for name in ('base.Dockerfile', 'base-container.sh', 'base.lock'):
        shutil.copyfile(HERE / name, output / name)
    print(json.dumps({'archive_count': len(names), 'vendor_signatures': len(names) - len(projects),
                      'preview_bodies': len(projects), 'hooks': len(hooks),
                      'custody_sha256': expected_sha, 'media_manifest_sha256': digest(inputs / 'SHA256SUMS'),
                      'dockerfile_sha256': digest(output / 'base.Dockerfile'),
                      'actor_sha256': digest(output / 'base-container.sh')}, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('custody', type=Path)
    parser.add_argument('--custody-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    stage(args.custody, args.custody_sha256, args.output)
