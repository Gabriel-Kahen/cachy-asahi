#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run the installed First Login desktop entry in a private X11 session."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
UI = HERE.parents[2] / 'packages/tools/cachy-asahi-first-login-ui03'
ENTRY = 'io.github.GabrielKahen.CachyAsahiFirstLogin'
PACKAGES = {
    'cachy-asahi-first-login-0.1.0-3-any.pkg.tar.xz': (
        'c3f3621f2db2a104197882a601e6191b76aec8f2f106f5955902d6325ee7bc97',
        ('usr/bin/cachy-asahi-first-login', 'usr/lib/cachy-asahi/first-login/first_login.py')),
    'cachy-asahi-setup-0.3.0-1-any.pkg.tar.xz': (
        '8de3bd0cf2d9333b41925fecdef5cbfe2ec6d40c3424d90746182142e0c7dc47',
        ('usr/bin/cachy-asahi-setup', 'usr/lib/cachy-asahi/setup8/setup.py')),
    'cachy-asahi-fish-config-0.1.0-2-any.pkg.tar.xz': (
        '6dee81130f3ba3e570791cf079d2152893461ec27fa6e2e34a3d614986f9a949',
        ('usr/share/cachy-asahi/fish/config.fish',)),
    'cachy-asahi-zsh-config-0.1.0-1-any.pkg.tar.xz': (
        '24ba05b60e2740c2e3b97e91a0e502ba17e53c9c083ea6506d7a5e9de8fb8874',
        ('usr/share/cachy-asahi/zsh/config.zsh',)),
}
UI_FILES = (
    'usr/bin/cachy-asahi-first-login-ui',
    'usr/lib/cachy-asahi/first-login-ui/bridge.py',
    'usr/lib/cachy-asahi/first-login-ui/gui.py',
    f'usr/share/applications/{ENTRY}.desktop',
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage(archive_path, destination, paths, expected=None):
    # Read a fixed set of ordinary files. Ignore archive paths and modes outside it.
    with archive_path.open('rb') as stream:
        raw = stream.read(1_000_001)
    sha = digest(raw)
    if len(raw) > 1_000_000 or (expected and sha != expected):
        raise ValueError(f'Archive identity refused: {archive_path}')
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        if expected is None:
            info = archive.extractfile('.PKGINFO').read().decode().splitlines()
            for field in ('pkgname = cachy-asahi-first-login-ui', 'pkgver = 0.2.0-3',
                          'arch = any', 'depend = cachy-asahi-first-login=0.1.0-3',
                          'depend = cachy-asahi-setup=0.3.0-1'):
                if field not in info:
                    raise ValueError(f'UI package metadata missing {field}')
        members = archive.getmembers()
        for path in paths:
            rows = [member for member in members if member.name == path]
            mode = 0o755 if path.startswith('usr/bin/') else 0o644
            if len(rows) != 1 or not rows[0].isfile() or rows[0].mode != mode or rows[0].size > 1_000_000:
                raise ValueError(f'Unexpected payload member: {path}')
            data = archive.extractfile(rows[0]).read()
            target = destination / path
            if expected is None and data != (UI / target.name).read_bytes():
                raise ValueError(f'UI payload differs from the checkout: {path}')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(mode)
    return sha


def verify_installed(reference, installed):
    """Require the private ALPM target to supply the exact desktop inputs."""
    if installed.resolve(strict=True) != installed:
        raise ValueError('Noncanonical installation root')
    for source in reference.rglob('*'):
        if not source.is_file():
            continue
        target = installed / source.relative_to(reference)
        if (target.resolve(strict=True) != target or not target.is_file()
                or target.stat().st_mode != source.stat().st_mode
                or target.stat().st_size != source.stat().st_size
                or target.read_bytes() != source.read_bytes()):
            raise ValueError(f'Installed desktop input differs: {target}')


def run_journey(preview_packages, ui_archive, *, installed=None):
    with tempfile.TemporaryDirectory(prefix='first-login-desktop-') as temp:
        root = Path(temp)
        payload = root / 'payload'
        inputs = {name: stage(preview_packages / name, payload, paths, sha)
                  for name, (sha, paths) in PACKAGES.items()}
        inputs[ui_archive.name] = stage(ui_archive, payload, UI_FILES)
        if installed is not None:
            verify_installed(payload, installed)
            payload = installed
        shutil.copyfile(HERE / 'journey.py', root / 'journey.py')
        for name in ('home', 'runtime'):
            (root / name).mkdir(mode=0o700)
        result = root / 'result.json'
        result.touch()
        machine_id = root / 'machine-id'
        machine_id.write_text(os.urandom(16).hex() + '\n')
        subprocess.run([
            '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
            '--ro-bind', '/usr', '/usr', '--ro-bind', '/etc', '/etc',
            '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib',
            '--symlink', 'usr/lib', '/lib64', '--dev', '/dev', '--proc', '/proc',
            '--tmpfs', '/tmp', '--tmpfs', '/run', '--tmpfs', '/var',
            '--ro-bind', str(machine_id), '/var/lib/dbus/machine-id',
            '--ro-bind', str(payload), '/payload', '--bind', str(root / 'home'), '/journey/home',
            '--bind', str(root / 'runtime'), '/journey/runtime',
            '--ro-bind', str(root / 'journey.py'), '/journey/journey.py',
            '--bind', str(result), '/journey/result.json', '--chdir', '/journey',
            '/usr/bin/dbus-run-session', '--', '/usr/bin/xvfb-run', '-a',
            '-s', '-screen 0 1280x800x24 -nolisten tcp -extension GLX',
            '/usr/bin/python3', '-I', '-B', '/journey/journey.py',
        ], env={
            'HOME': '/journey/home', 'PATH': '/payload/usr/bin:/usr/bin:/bin', 'LC_ALL': 'C.UTF-8',
            'XDG_RUNTIME_DIR': '/journey/runtime', 'XDG_CONFIG_HOME': '/journey/home/config space',
            'XDG_STATE_HOME': '/journey/home/state space', 'ZDOTDIR': '/journey/home/zsh space',
            'XDG_DATA_DIRS': '/payload/usr/share:/usr/share', 'GDK_BACKEND': 'x11',
            'GSK_RENDERER': 'cairo', 'GDK_DEBUG': 'no-portals', 'GTK_A11Y': 'atspi',
            'GDK_DISABLE': 'gl,vulkan,dmabuf',
        }, stdout=sys.stderr, check=True, timeout=100)
        return {'architecture': os.uname().machine, 'packages': inputs, **json.loads(result.read_text())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--preview-packages', type=Path, required=True)
    parser.add_argument('--ui-archive', type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() == 0 or not __debug__:
        parser.error('Run as an ordinary user with Python assertions enabled.')
    tools = ('bwrap', 'dbus-run-session', 'fish', 'gtk-launch', 'xauth', 'xdotool', 'Xvfb', 'xvfb-run', 'zsh')
    missing = [name for name in tools if not Path('/usr/bin', name).is_file()]
    if missing:
        parser.error(f'Missing host tools: {", ".join(missing)}')
    revision = subprocess.check_output(['git', '-C', str(HERE), 'rev-parse', 'HEAD'], text=True).strip()
    print(json.dumps({'revision': revision, **run_journey(args.preview_packages, args.ui_archive)}, indent=2))


if __name__ == '__main__':
    main()
