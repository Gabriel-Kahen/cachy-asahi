#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise the staged UI03 journey in an ordinary native host namespace."""
import argparse
import json
import os
from pathlib import Path
import re
from runpy import run_path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contract import PROFILE, RECIPE, REPO, installed, inventory, ordinary, require, run, sha, verify_stage

JOURNEY = Path('scripts/integration/first_login_desktop_entry')
SOURCE = Path('scripts/ci/first-login-ui03-native')
ACTOR = SOURCE / 'host_gui.py'
SCRATCH = Path('/tmp/ui03-host')
UI_ARCHIVE = re.compile(r'cachy-asahi-first-login-ui-0\.2\.0-3-any\.pkg\.tar\.(?:xz|zst)')


def actor(archive, expected):
    mounts = {row[4]: row[5].split(',') for row in
              (line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines())}
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    require(os.uname().machine == 'aarch64' and os.geteuid() != 0 and status['NoNewPrivs'].strip() == '1'
            and all('ro' in mounts.get(str(path), []) for path in ('/', SCRATCH / 'stage', SCRATCH / 'source')),
            'Expected an ordinary native read-only namespace')
    stage = SCRATCH / 'stage'
    with tempfile.TemporaryDirectory(prefix='ui03-verify-') as directory:
        verify_stage('gui', stage, Path(directory))
    inventory('gui')
    installed(json.loads((stage / 'gui.json').read_bytes())['packages'])
    require(sha(ordinary(archive, 1_000_000)) == expected, 'Selected UI03 archive differs')
    driver = run_path(str(REPO / JOURNEY / 'run.py'))
    result = driver['run_journey'](stage / 'media', archive)
    require(result['status'] == 'PASS', 'Staged desktop journey failed')
    return dict(result, status='PASS_NATIVE_ARM_UI03_STAGED_GUI_ONLY',
                page_size=os.sysconf('SC_PAGE_SIZE'), inventory=PROFILE['locks']['gui'])


def snapshot(destination, revision):
    files = [ACTOR, *(SOURCE / name for name in ('contract.py', 'profile.json', 'base.lock', 'build.lock', 'gui.lock')),
             *(JOURNEY / name for name in ('run.py', 'journey.py')),
             *(RECIPE / name for name in PROFILE['recipe_inputs'])]
    for path in files:
        observed = ordinary(REPO / path, 131072)
        selected = run(['git', '-C', REPO, 'show', f'{revision}:{path}'], capture_output=True).stdout
        require(observed == selected, f'Uncommitted runner source differs: {path}')
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(observed)


def host(rootfs, stage, archive, expected):
    require(os.uname().machine == 'aarch64' and os.geteuid() != 0 and __debug__,
            'Expected an ordinary native AArch64 controller')
    rootfs, stage, archive = (path.resolve(strict=True) for path in (rootfs, stage, archive))
    require(rootfs != Path('/') and all((rootfs / name).is_dir() for name in ('usr', 'dev', 'proc', 'run', 'tmp'))
            and stage.is_dir() and UI_ARCHIVE.fullmatch(archive.name), 'Unexpected root, stage or archive')
    require(sha(ordinary(archive, 1_000_000)) == expected, 'Selected UI03 archive differs')
    revision = run(['git', '-C', REPO, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    selected = SCRATCH / 'archive' / archive.name
    with tempfile.TemporaryDirectory(prefix='ui03-host-source-') as source:
        snapshot(Path(source), revision)
        result = run(['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
                      '--cap-drop', 'ALL', '--ro-bind', rootfs, '/', '--dev', '/dev', '--proc', '/proc',
                      '--tmpfs', '/run', '--tmpfs', '/tmp', '--clearenv',
                      '--setenv', 'PATH', '/usr/bin', '--setenv', 'HOME', '/tmp',
                      '--setenv', 'LANG', 'C.UTF-8', '--chdir', '/tmp',
                      '--ro-bind', source, SCRATCH / 'source', '--ro-bind', stage, SCRATCH / 'stage',
                      '--ro-bind', archive, selected, '--', '/usr/bin/python3', '-I', '-B',
                      SCRATCH / 'source' / ACTOR, 'actor', selected, expected],
                     stdout=subprocess.PIPE, timeout=150)
    return dict(json.loads(result.stdout), revision=revision, archive_sha256=expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    controller = commands.add_parser('run')
    controller.add_argument('rootfs', type=Path)
    controller.add_argument('stage', type=Path)
    worker = commands.add_parser('actor', help='Run the scoped internal sandbox actor')
    for command in (controller, worker):
        command.add_argument('archive', type=Path)
        command.add_argument('archive_sha256')
    args = parser.parse_args()
    require(re.fullmatch(r'[0-9a-f]{64}', args.archive_sha256), 'Expected the reviewed UI03 archive hash')
    result = (actor(args.archive, args.archive_sha256) if args.command == 'actor'
              else host(args.rootfs, args.stage, args.archive, args.archive_sha256))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
