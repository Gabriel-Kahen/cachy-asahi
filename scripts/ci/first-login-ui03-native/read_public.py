#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independently check a downloaded native UI03 public-subset artifact."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contract import PROFILE, RECIPE, REPO, ordinary, require, sha, verify_recipe
from host_gui import verify_journey
from host_lifecycle import check_payload, package
from public_profile import profile

MEDIA = '86afd890ae367b0522c8d6e32b8708c7833e9b38f7797f904900eec7f3402213'
NAME = 'cachy-asahi-first-login-ui-0.2.0-3-any.pkg.tar.xz'


def checked_log(raw):
    text = raw.decode()
    namespace = re.fullmatch(r'user:\[([0-9]+)\]', text.split('\n', 1)[0])
    require(namespace and text.count('Starting check()') == 1 and
            re.findall(r'^Ran (\d+) tests in [0-9.]+s$', text, re.M) == ['38', '6']
            and text.splitlines().count('OK') == 2
            and not re.search(r'\b(?:skipped|FAILED|expected failure)\b', text, re.I),
            'Missing namespace or incomplete build checks')
    return namespace[1]


def read(root, revision, archive_sha, *, pair_only=False, installed=False):
    require(root.resolve() == root.absolute() and re.fullmatch('[0-9a-f]{40}', revision)
            and re.fullmatch('[0-9a-f]{64}', archive_sha), 'Expected ordinary directory and reviewed pins')
    env = ordinary(root / 'environment', 1024).decode().splitlines()
    require(len(env) == 5 and env[:4] == [revision, MEDIA, 'aarch64', '4096']
            and re.fullmatch('[0-9a-f]{64}  /[^\n]+/root.tar', env[4]), 'Worker environment differs')
    rows = profile()
    lock = ''.join(f'{k} {v}\n' for k, (v, _) in sorted(rows.items())).encode()
    require(ordinary(root / 'installed.lock', 32768) == lock, 'Installed lock differs')
    verify_recipe(REPO / RECIPE)
    spaces = set()
    logs = []
    for child in ('a', 'b'):
        lane = root / child
        require(lane.is_dir() and not lane.is_symlink()
                and sorted(p.name for p in lane.iterdir()) == ['actual.lock', 'build.log', NAME]
                and ordinary(lane / 'actual.lock', 32768) == lock, 'Lane contents or inventory differ')
        log = ordinary(lane / 'build.log', 1 << 20)
        spaces.add(checked_log(log))
        logs.append(sha(log))
        require(sha(ordinary(lane / NAME, 1_000_000)) == archive_sha, 'Native archive digest differs')
    require(len(spaces) == 2 and ordinary(root / 'archive.sha256', 256)
            == f'{archive_sha}  {NAME}\n'.encode(), 'Repeated worker namespace or mismatched archive index')
    archive = root / 'a' / NAME
    report = package(archive)
    check_payload(report, REPO / RECIPE)
    build = report['metadata']['.BUILDINFO']
    installed_packages = sorted(parts[0][0]['name'].split('.pkg.tar.')[0] for _, parts in rows.values())
    require(build['pkgbuild_sha256sum'] == [PROFILE['recipe_inputs']['PKGBUILD']]
            and build['builddate'] == [str(PROFILE['source_date_epoch'])]
            and sorted(build['installed']) == installed_packages and 'check' in build['buildenv'],
            'Archive build information differs')
    life = ordinary(root / 'lifecycle.log', 1 << 20).decode()
    vendor = b''.join(row for row in lock.splitlines(True) if not row.startswith(b'cachy-asahi-'))
    require(life.count('package missing required signature') == 1
            and life.count('cachy-asahi-first-login-ui: 19 total files, 0 missing files') == (3 if installed else 2)
            and life.endswith(f'{sha(vendor)}  pre\n{sha(lock)}  base\n{archive_sha}  /tmp/public/{NAME}\n'
                              'PASS_UI03_HOST_ALPM_REHEARSAL_ONLY aarch64\n'), 'Incomplete signed lifecycle')
    if not pair_only:
        verify_journey(json.loads(ordinary(root / 'journey.json', 16384)), archive, archive_sha)
    if installed:
        expected = b''.join(sorted(lock.splitlines(True) + [b'cachy-asahi-first-login-ui 0.2.0-3\n']))
        require(not pair_only
                and life.splitlines().count(f'{sha(expected)}  expected') == 1, 'Missing signed desktop install')
        result = json.loads(ordinary(root / 'installed.json', 16384))
        require(result.pop('payload', None) == 'private signed ALPM installation', 'Missing installed provenance')
        verify_journey(result, archive, archive_sha)
    return dict(revision=revision, architecture='aarch64', page_size=4096, packages=len(rows),
                archive_sha256=archive_sha, inventory_sha256=sha(lock), logs=logs, checks_per_build=44,
                signed_cycles=2, staged_gui='NOT CHECKED' if pair_only else 'PASS',
                full_profile=False, hardware=False, **({'installed_gui': 'PASS'} if installed else {}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('revision')
    parser.add_argument('archive_sha256')
    parser.add_argument('--pair-only', action='store_true', help='Check build and signed lifecycle only')
    parser.add_argument('--installed', action='store_true', help='Also require signed installation and its desktop run')
    args = parser.parse_args()
    print(json.dumps(read(args.directory, args.revision, args.archive_sha256,
                          pair_only=args.pair_only, installed=args.installed), indent=2))
