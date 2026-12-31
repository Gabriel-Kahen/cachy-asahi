#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise the staged UI03 journey in an ordinary native host namespace."""
import argparse
import json
import os
from pathlib import Path
import re
from runpy import run_path
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contract import PROFILE, RECIPE, REPO, installed, inventory, ordinary, require, run, sha, verify_stage

JOURNEY = Path('scripts/integration/first_login_desktop_entry')
SOURCE = Path('scripts/ci/first-login-ui03-native')
ACTOR = SOURCE / 'host_gui.py'
SCRATCH = Path('/tmp/ui03-host')
JOURNEY_TREE = 'f1b1d87eb97f47263bb62acb86e4c726e7bb9ffb'
UI_ARCHIVE = re.compile(r'cachy-asahi-first-login-ui-0\.2\.0-3-any\.pkg\.tar\.(?:xz|zst)')


CHECKS = [
    'desktop entry launches mapped application as ordinary user',
    'inspection and previews leave private configuration unchanged',
    'GTK activation reaches fresh Fish and Zsh processes',
    'GTK removal preserves user edits and fresh shells lose managed settings',
    'relaunch and explicit GTK recovery complete a real Setup8 journal',
    'both application instances exit after closing the window',
    'Hyprland unavailable when its template is absent',
]


def verify_journey(result, archive, expected):
    preview = {row['archive']['name']: row['archive']['sha256']
               for name, row in PROFILE['packages'].items() if name.startswith('cachy-asahi-')}
    require(len(preview) == 4 and result == {
        'architecture': 'aarch64', 'status': 'PASS',
        'display': 'private Xvfb, Cairo, separate D-Bus and AT-SPI',
        'packages': {**preview, archive.name: expected}, 'checks': CHECKS,
    }, 'Unexpected staged desktop receipt or archive identity')


def actor(archive, expected):
    mounts = {row[4]: row[5].split(',') for row in
              (line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines())}
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    require(os.uname().machine == 'aarch64' and os.geteuid() != 0 and __debug__
            and status['NoNewPrivs'].strip() == '1'
            and all('ro' in mounts.get(str(path), []) for path in ('/', SCRATCH / 'stage', SCRATCH / 'source', archive)),
            'Expected an ordinary native read-only namespace')
    stage = SCRATCH / 'stage'
    with tempfile.TemporaryDirectory(prefix='ui03-verify-') as directory:
        packages = verify_stage('gui', stage, Path(directory))['packages']
    inventory('gui')
    installed(packages)
    require(sha(ordinary(archive, 1_000_000)) == expected, 'Selected UI03 archive differs')
    driver = run_path(str(REPO / JOURNEY / 'run.py'))
    result = driver['run_journey'](stage / 'media', archive)
    verify_journey(result, archive, expected)
    return result


def snapshot(destination, revision):
    for path, tree in ((JOURNEY, JOURNEY_TREE), (RECIPE, PROFILE['recipe_tree'])):
        observed = run(['git', '-C', REPO, 'rev-parse', f'{revision}:{path}'],
                       capture_output=True, text=True).stdout.strip()
        require(observed == tree, f'Unexpected source tree: {path}')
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


# The host tools check the private read-only copy *before* extracting anything.
# Only the second namespace can see the extracted files as its system root.
UNPACK = r'''
set -eu
umask 022
printf '%s  /root.tar\n' "$1" | /usr/bin/sha256sum --strict --check --status
# Nested bind mounts need a named inode, unlike the unlinked bind-data input.
cp /ui.pkg /tmp/ui.pkg
mkdir /tmp/rootfs
/usr/bin/bsdtar --no-same-owner -xf /root.tar -C /tmp/rootfs
for dir in usr dev proc run tmp; do
    test -d "/tmp/rootfs/$dir" && test ! -L "/tmp/rootfs/$dir" || exit 2
done
shift
exec "$@"
'''


def sandbox(rootfs, root_sha, stage, source, archive, expected):
    selected = SCRATCH / 'archive' / archive.name
    common = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL']
    private = ['--dev', '/dev', '--proc', '/proc', '--tmpfs', '/run', '--tmpfs', '/tmp', '--chdir', '/tmp']
    with rootfs.open('rb') as stream, archive.open('rb') as ui:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 4 * 1024**3,
                'Expected a bounded GUI root tar archive')
        return run([
            *common, '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
            '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib', '/lib64', *private,
            '--ro-bind-data', str(stream.fileno()), '/root.tar',
            '--ro-bind', source, '/source', '--ro-bind', stage, '/stage',
            '--ro-bind-data', str(ui.fileno()), '/ui.pkg', '--', '/usr/bin/sh', '-c', UNPACK, 'unpack', root_sha,
            *common, '--ro-bind', '/tmp/rootfs', '/', *private,
            '--ro-bind', '/source', SCRATCH / 'source', '--ro-bind', '/stage', SCRATCH / 'stage',
            '--ro-bind', '/tmp/ui.pkg', selected, '--', '/usr/bin/python3', '-I', '-B',
            SCRATCH / 'source' / ACTOR, 'actor', selected, expected,
        ], env={'PATH': '/usr/bin', 'HOME': '/tmp', 'LANG': 'C.UTF-8'},
            pass_fds=(stream.fileno(), ui.fileno()), stdout=subprocess.PIPE, timeout=420).stdout


def host(rootfs, root_sha, stage, archive, expected):
    require(os.uname().machine == 'aarch64' and os.geteuid() != 0 and __debug__,
            'Expected an ordinary native AArch64 controller')
    require(rootfs.is_file() and not rootfs.is_symlink() and stage.is_dir()
            and UI_ARCHIVE.fullmatch(archive.name), 'Unexpected root archive, stage or UI package')
    require(sha(ordinary(archive, 1_000_000)) == expected, 'Selected UI03 archive differs')
    require(re.fullmatch(r'[0-9a-f]{64}', root_sha), 'Expected the reviewed GUI root hash')
    revision = run(['git', '-C', REPO, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    with tempfile.TemporaryDirectory(prefix='ui03-host-source-') as source:
        snapshot(Path(source), revision)
        raw = sandbox(rootfs, root_sha, stage.resolve(), source, archive.absolute(), expected)
    result = json.loads(raw)
    verify_journey(result, archive, expected)
    return dict(result, revision=revision, root_archive_sha256=root_sha, archive_sha256=expected,
                status='PASS_NATIVE_ARM_UI03_STAGED_GUI_ONLY', page_size=os.sysconf('SC_PAGE_SIZE'),
                inventory=PROFILE['locks']['gui'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    controller = commands.add_parser('run')
    controller.add_argument('rootfs', type=Path, help='Reviewed compressed graphical root tar')
    controller.add_argument('root_sha256')
    controller.add_argument('stage', type=Path)
    worker = commands.add_parser('actor', help='Run the scoped internal sandbox actor')
    for command in (controller, worker):
        command.add_argument('archive', type=Path)
        command.add_argument('archive_sha256')
    args = parser.parse_args()
    require(re.fullmatch(r'[0-9a-f]{64}', args.archive_sha256), 'Expected the reviewed UI03 archive hash')
    if args.command == 'actor':
        result = actor(args.archive, args.archive_sha256)
    else:
        result = host(args.rootfs, args.root_sha256, args.stage, args.archive, args.archive_sha256)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
