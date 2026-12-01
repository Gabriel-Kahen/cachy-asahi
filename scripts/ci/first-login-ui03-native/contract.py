#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stage exact UI03 inputs and provision one disposable native image profile."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RECIPE = Path('packages/tools/cachy-asahi-first-login-ui03')
PROFILE = json.loads((HERE / 'profile.json').read_bytes())
MOUNT = Path('/ui03-input')
BAD_SIGNATURE = {
    'EXPSIG', 'EXPKEYSIG', 'REVKEYSIG', 'BADSIG', 'ERRSIG', 'NO_PUBKEY',
    'KEYEXPIRED', 'SIGEXPIRED', 'KEYREVOKED', 'FAILURE', 'NODATA',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ordinary(path, limit):
    require(path.is_file() and not path.is_symlink(), f'Expected an ordinary file: {path}')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f'Oversized file: {path}')
    return data


def pinned(data, pin):
    require(len(data) == pin['bytes'] and sha(data) == pin['sha256'],
            f"Wrong length or SHA-256 for {pin['name']}")


def run(argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=kwargs.pop('timeout', 20), **kwargs)


def selected(scope):
    scopes = {'base': ('base',), 'build': ('base', 'build'), 'gui': ('base', 'build', 'gui')}
    return {name: row for name, row in PROFILE['packages'].items() if row['applies'] in scopes[scope]}


def locks():
    inventories = {}
    for name, pin in PROFILE['locks'].items():
        data = ordinary(HERE / f'{name}.lock', 32768)
        require(sha(data) == pin['sha256'], f'{name} inventory digest differs')
        rows = data.decode().splitlines(keepends=True)
        inventory = dict(row.strip().split(' ', 1) for row in rows)
        require(rows == sorted(rows) and len(rows) == len(inventory) == pin['packages'],
                f'{name} inventory order or count differs')
        inventories[name] = inventory
    base = inventories['base']
    for scope, actual in inventories.items():
        chosen = selected(scope)
        merged = base | {name: row['version'] for name, row in chosen.items()}
        require(actual == merged, f'{scope} changes an unrelated package')
        for name, row in chosen.items():
            require((name in base) == (row['applies'] == 'base'), f'{name} base/addition overlap')
    return inventories


def verify_recipe(recipe):
    paths = PROFILE['recipe_inputs']
    require(set(paths) == {path.name for path in recipe.iterdir()}, 'Recipe file set differs')
    for name, digest in paths.items():
        require(sha(ordinary(recipe / name, 131072)) == digest, f'Recipe file differs: {name}')


def get_input(pin, url, cache, dest):
    path = dest / pin['name']
    if cache is not None:
        path.write_bytes(ordinary(cache / pin['name'], pin['bytes']))
    else:
        run(['curl', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
             '--proto-redir', '=https', '--connect-timeout', '8', '--max-time', '40',
             '--max-filesize', str(pin['bytes']), '--output', str(path), url], timeout=45)
    pinned(ordinary(path, pin['bytes']), pin)


def gpg(home, *args, **kwargs):
    return run(['gpg', '--batch', '--no-options', '--homedir', str(home), *args], **kwargs)


def verify_signature(home, keyring, signature, archive):
    result = run(['gpgv', '--homedir', str(home), '--keyring', str(keyring), '--status-fd', '1',
                  str(signature), str(archive)], capture_output=True, text=True)
    rows = [line.split()[1:] for line in result.stdout.splitlines() if line.startswith('[GNUPG:] ')]
    valid = [row for row in rows if row[0] == 'VALIDSIG']
    require(len(valid) == 1 and valid[0][-1] == PROFILE['vendor_primary']
            and not BAD_SIGNATURE.intersection(row[0] for row in rows), f'Signer rejected: {archive.name}')


def archive_files(name, row, path):
    with tarfile.open(path, mode='r:xz') as archive:
        files = {}
        for member in archive:
            if member.name not in ['.PKGINFO', *row['installed_files']]:
                continue
            require(member.isfile() and member.size <= 32 * 1024**2 and member.name not in files,
                    f'Unexpected archive member: {member.name}')
            files[member.name] = archive.extractfile(member).read()
    require(set(files) == {'.PKGINFO', *row['installed_files']}, f'Archive member missing: {name}')
    fields = {}
    for line in files.pop('.PKGINFO').decode().splitlines():
        key, separator, value = line.partition(' = ')
        if separator:
            fields.setdefault(key, []).append(value)
    require((fields.get('pkgname'), fields.get('pkgver'), fields.get('arch'))
            == ([name], [row['version']], [row['arch']]), f'Archive identity differs: {name}')
    return {f: {'bytes': len(data), 'sha256': sha(data)} for f, data in files.items()}


def inspect_inputs(scope, stage, home):
    keyring = stage / 'vendor.gpg'
    ordinary(keyring, 8192)
    packages = {}
    for name, row in selected(scope).items():
        archive = stage / 'media' / row['archive']['name']
        pinned(ordinary(archive, row['archive']['bytes']), row['archive'])
        if (sig := row['signature']) is not None:
            signature = stage / 'media' / sig['name']
            pinned(ordinary(signature, sig['bytes']), sig)
            verify_signature(home, keyring, signature, archive)
        packages[name] = {'archive': row['archive'], 'signature': sig,
                          'installed_files': archive_files(name, row, archive)}
    return {'source': PROFILE['source'], 'scope': scope,
            'locks': PROFILE['locks'], 'packages': packages}


def verify_stage(scope, stage, home):
    locks()
    verify_recipe(stage / RECIPE)
    reviewed = json.loads(ordinary(stage / 'reviewed-ui-inputs.json', 8192))
    receipt = json.loads(ordinary(stage / f'{scope}.json', 32768))
    require(reviewed == PROFILE['recipe_inputs'], 'Reviewed recipe map differs')
    require(inspect_inputs(scope, stage, home) == receipt, f'Prepared {scope} receipt differs')


def stage_inputs(recipe, cache, output):
    locks()
    verify_recipe(recipe)
    output.mkdir(mode=0o700)
    (output / 'media').mkdir()
    (output / RECIPE).parent.mkdir(parents=True)
    shutil.copytree(recipe, output / RECIPE)
    verify_recipe(output / RECIPE)
    (output / 'reviewed-ui-inputs.json').write_text(
        json.dumps(PROFILE['recipe_inputs'], indent=2, sort_keys=True) + '\n')
    armored = REPO / PROFILE['vendor_keyring']
    require(sha(ordinary(armored, 65536)) == PROFILE['vendor_keyring_sha256'],
            'Pinned official public keyring differs')
    with tempfile.TemporaryDirectory(prefix='ui03-gpg-') as temporary:
        home = Path(temporary)
        try:
            gpg(home, '--import', str(armored), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            key = gpg(home, '--export', PROFILE['vendor_primary'], capture_output=True).stdout
            require(bool(key), 'Selected official builder key missing')
            (output / 'vendor.gpg').write_bytes(key)
            for row in PROFILE['packages'].values():
                get_input(row['archive'], row['url'], cache, output / 'media')
                if row['signature'] is not None:
                    get_input(row['signature'], row['url'] + '.sig', cache, output / 'media')
            all_inputs = inspect_inputs('gui', output, home)
            for scope in ('build', 'gui'):
                receipt = dict(all_inputs, scope=scope, packages={
                    name: all_inputs['packages'][name] for name in selected(scope)})
                (output / f'{scope}.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
        finally:
            run(['gpgconf', '--homedir', str(home), '--kill', 'all'])


def inventory(scope):
    observed = run(['pacman', '-Q'], capture_output=True, env=dict(os.environ, LC_ALL='C')).stdout
    require(b''.join(sorted(observed.splitlines(keepends=True))) == (HERE / f'{scope}.lock').read_bytes(),
            f'Installed inventory differs from {scope}.lock')


def installed(packages, root=Path('/')):
    for package in packages.values():
        for path, pin in package['installed_files'].items():
            require(sha(ordinary(root / path, pin['bytes'])) == pin['sha256']
                    and (root / path).stat().st_size == pin['bytes'], f'Installed payload differs: {path}')


def provision(scope):
    mounts = (line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines())
    read_only_stage = any(row[4] == str(MOUNT) and 'ro' in row[5].split(',') for row in mounts)
    require(platform.machine() == 'aarch64' and os.geteuid() == 0
            and Path('/.dockerenv').is_file() and read_only_stage, 'Expected owned native container')
    fs = run(['stat', '-f', '-c', '%T', '/tmp'], capture_output=True, text=True).stdout.strip()
    require(fs == 'tmpfs', 'Provisioning trust must use private tmpfs')
    with tempfile.TemporaryDirectory(prefix='ui03-install-') as temporary:
        home = Path(temporary)
        verify_stage(scope, MOUNT, home)
        inventory('base')
        packages = json.loads((MOUNT / f'{scope}.json').read_text())['packages']
        installed({name: row for name, row in packages.items() if name in selected('base')})
        conf = home / 'pacman.conf'
        conf.write_text('[options]\nArchitecture = aarch64\nSigLevel = Required TrustedOnly\n'
                        f'LocalFileSigLevel = Required TrustedOnly\nGPGDir = {home}\n'
                        f'CacheDir = {home}\nLogFile = {home}/pacman.log\n')
        try:
            gpg(home, '--import', str(MOUNT / 'vendor.gpg'))
            gpg(home, '--import-ownertrust', input=f"{PROFILE['vendor_primary']}:6:\n", text=True)
            paths = [str(MOUNT / 'media' / row['archive']['name'])
                     for name, row in selected(scope).items() if name not in selected('base')]
            run(['pacman', '--config', str(conf), '--noconfirm', '-U', '--asdeps', *paths], timeout=120)
            inventory(scope)
            installed(packages)
            run(['/usr/bin/python3', '-I', '-B', '-c',
                 'import gi; gi.require_version("Gtk", "4.0"); from gi.repository import Gtk; '
                 'assert Gtk.get_major_version() == 4'])
        finally:
            run(['gpgconf', '--homedir', str(home), '--kill', 'all'])
    print(f'PASS_UI03_NATIVE_PROVISION_{scope.upper()}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    stage = subs.add_parser('stage')
    stage.add_argument('--recipe', type=Path, default=REPO / RECIPE)
    stage.add_argument('--cache', type=Path)
    stage.add_argument('--output', type=Path, required=True)
    verify = subs.add_parser('verify')
    verify.add_argument('scope', choices=('build', 'gui'))
    verify.add_argument('stage', type=Path)
    actor = subs.add_parser('provision')
    actor.add_argument('scope', choices=('build', 'gui'))
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == 'stage':
        stage_inputs(args.recipe, args.cache, args.output)
    elif args.command == 'verify':
        with tempfile.TemporaryDirectory(prefix='ui03-verify-') as home:
            verify_stage(args.scope, args.stage.resolve(), Path(home))
    else:
        provision(args.scope)


if __name__ == '__main__':
    main()
