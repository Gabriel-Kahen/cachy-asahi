#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rehearse TEST-signed UI03 transactions on private copies of host ALPM metadata."""
import argparse
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contract import PROFILE, RECIPE, REPO, ordinary, pinned, require, run, sha, verify_recipe
from host_gui import UI_ARCHIVE
from read_pair import PACKAGE, PAYLOAD, check_payload
from package_checks import package

ACTOR = r'''
set -euo pipefail
umask 077
mkdir trust signer cache public
mkdir -p target
cp -a --no-preserve=ownership /base target/libalpm
cp /media/*.pkg.tar.* public/
(cd public && printf '%s' "$1" | sha256sum --check --strict)
ui=/tmp/public/$2
shift 2
trap 'gpgconf --homedir /tmp/signer --kill all; gpgconf --homedir /tmp/trust --kill all' EXIT
gpg --homedir /tmp/signer --batch --pinentry-mode loopback --passphrase '' \
    --quick-generate-key 'Cachy-Asahi UI03 local lifecycle TEST only' ed25519 cert,sign 1d
fp=$(gpg --homedir /tmp/signer --batch --with-colons --list-keys | awk -F: '$1 == "fpr"{print $10}')
[[ $fp =~ ^[A-F0-9]{40}$ ]]
gpg --homedir /tmp/signer --batch --export "$fp" | gpg --homedir /tmp/trust --batch --import
printf '%s:6:\n' "$fp" | gpg --homedir /tmp/trust --batch --import-ownertrust
cat > pacman.conf <<'CONF'
[options]
Architecture = auto
SigLevel = Required TrustedOnly
LocalFileSigLevel = Required TrustedOnly
GPGDir = /tmp/trust
CacheDir = /tmp/cache
LogFile = /tmp/pacman.log
CONF
alpm() { pacman --config /tmp/pacman.conf --root /tmp/target --dbpath /tmp/target/libalpm --noconfirm "$@"; }
alpm -Q | sort > pre
if grep -q '^cachy-asahi-' pre; then exit 1; fi
preview=(/tmp/public/cachy-asahi-{first-login-0,setup-,fish-config-,zsh-config-}*.xz)
[[ ${#preview[@]} == 4 ]]
for x in "${preview[@]}"; do
    gpg --homedir /tmp/signer --batch --local-user "$fp" --detach-sign "$x"
done
alpm -U "${preview[@]}"
alpm -Q | sort > base
if alpm -U "$ui" 2>refusal; then exit 1; fi
grep -F 'package missing required signature' refusal
alpm -Q | sort | cmp base -
gpg --homedir /tmp/signer --batch --local-user "$fp" --detach-sign "$ui"
for stage in first reinstall; do
    echo "$stage"
    alpm -U "$ui"
    alpm -Q cachy-asahi-first-login-ui | grep -Fx 'cachy-asahi-first-login-ui 0.2.0-3'
    alpm -Qk cachy-asahi-first-login-ui
    for path in "$@"; do bsdtar -xOf "$ui" "$path" | cmp - "target/$path"; done
    alpm -R cachy-asahi-first-login-ui
    alpm -Q | sort | cmp base -
    for path in "$@"; do [[ ! -e target/$path && ! -L target/$path ]]; done
done
alpm -R cachy-asahi-{first-login,setup,fish-config,zsh-config}
alpm -Q | sort | cmp pre -
if [[ -d /export-installed ]]; then
    # Leave the actual signed install in the private bind for a separate
    # unprivileged read-only graphical namespace. No signing state crosses.
    alpm -U "${preview[@]}" "$ui"
    { cat base; echo "cachy-asahi-first-login-ui 0.2.0-3"; } | sort > expected
    alpm -Q | sort | cmp expected -
    alpm -Qk cachy-asahi-first-login-ui
    for path in "$@"; do bsdtar -xOf "$ui" "$path" | cmp - "target/$path"; done
    sha256sum expected
fi
wc -l pre base
sha256sum pre base "$ui"
'''


def prepare(media, archive, expected, output):
    verify_recipe(REPO / RECIPE)
    require(UI_ARCHIVE.fullmatch(archive.name), 'Expected UI03 package')
    raw = ordinary(archive, 1_000_000)
    require(sha(raw) == expected, 'Unexpected UI03 archive digest')
    ui = output / archive.name
    ui.write_bytes(raw)
    report = package(ui)
    check_payload(report, REPO / RECIPE)
    info = report['metadata']['.PKGINFO']
    require(info['pkgname'] == [PACKAGE] and info['pkgver'] == ['0.2.0-3']
            and info['arch'] == ['any'], 'UI03 identity differs')
    checks = [f'{expected}  {archive.name}\n']
    for row in PROFILE['packages'].values():
        if row['signature'] is None:
            pin = row['archive']
            body = ordinary(media / pin['name'], pin['bytes'])
            pinned(body, pin)
            (output / pin['name']).write_bytes(body)
            checks.append(f"{pin['sha256']}  {pin['name']}\n")
    return ''.join(checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('preview_media', type=Path)
    parser.add_argument('archive', type=Path)
    parser.add_argument('archive_sha256')
    parser.add_argument('--desktop-install', action='store_true')
    args = parser.parse_args()
    mounts = []
    if args.desktop_install:
        root = Path('/tmp/installed')
        require(root.resolve(strict=True) == root and root.is_dir() and not any(root.iterdir())
                and root.stat().st_uid == os.geteuid(), 'Expected a fresh private desktop root')
        mounts = ['--bind', root, '/tmp/target', '--dir', '/export-installed']
    require(os.geteuid() != 0 and not Path('/var/lib/pacman/db.lck').exists(),
            'Use an ordinary account and idle host ALPM database')
    with tempfile.TemporaryDirectory(prefix='ui03-media-') as temp:
        checks = prepare(args.preview_media, args.archive, args.archive_sha256, Path(temp))
        run(['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--uid', '0', '--gid', '0',
             '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib',
             '--symlink', 'usr/lib', '/lib64', '--ro-bind', '/etc', '/etc',
             '--ro-bind', '/var/lib/pacman/local', '/base/local', '--ro-bind', temp, '/media',
             '--tmpfs', '/tmp', '--tmpfs', '/run', '--dev', '/dev', '--proc', '/proc', '--chdir', '/tmp', *mounts,
             '--', '/usr/bin/bash', '-c', ACTOR, 'ui03', checks, args.archive.name, *PAYLOAD],
            env={'PATH': '/usr/bin', 'HOME': '/tmp', 'LC_ALL': 'C'}, timeout=90)
    print('PASS_UI03_HOST_ALPM_REHEARSAL_ONLY', os.uname().machine)


if __name__ == '__main__':
    main()
