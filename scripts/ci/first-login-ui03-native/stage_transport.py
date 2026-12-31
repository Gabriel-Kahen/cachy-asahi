#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Materialize the reviewed split UI03 media without publishing private paths."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import sys
import time
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contract import HERE, PROFILE, locks, ordinary, require, run, sha
from stage_base import ARCHIVE, VENDOR, copy_pinned, digest

KIND = 'ui03-split-package-media-v1'
HEX = re.compile(r'[0-9a-f]{64}')
HOSTS = {'raw.githubusercontent.com', 'github.com', 'ftp.belnet.be',
         'pkgmirror.sametimetomorrow.net', 'ca.us.mirror.archlinuxarm.org'}


def reviewed(path, expected):
    raw = ordinary(path, 8 * 1024**2)
    require(sha(raw) == expected, 'Reviewed input SHA-256 differs')
    return json.loads(raw)


def check_file(file, name):
    require(file['name'] == name and type(file['bytes']) is int and 0 < file['bytes'] <= 512 * 1024**2
            and HEX.fullmatch(file['sha256']), f'Invalid file pin: {name}')
    if 'url' in file:
        url = urlsplit(file['url'])
        path = unquote(url.path)
        raw_commit = (url.netloc == 'raw.githubusercontent.com'
                      and re.fullmatch(r'/Gabriel-Kahen/cachy-asahi/[0-9a-f]{40}/[A-Za-z0-9_+@.:/-]+', path))
        require(url.scheme == 'https' and url.netloc in HOSTS and not url.query and not url.fragment
                and all(part not in ('', '.', '..') for part in path[1:].split('/'))
                and (raw_commit or (url.netloc != 'raw.githubusercontent.com' and path.rsplit('/', 1)[-1] == name)),
                f'Unexpected public route: {name}')
    return file


def bind_route(original, route):
    name = Path(original['path']).name
    pin = {key: original[key] for key in ('bytes', 'sha256')}
    require(route['filename'] == name and all(route[key] == value for key, value in pin.items()),
            f'Intake and custody differ: {name}')
    if route['source'] != 'retained-private':
        pin['url'] = route['url']
    return check_file(dict(pin, name=name), name)


def files(plan):
    require(plan['kind'] == KIND and plan['base_lock_sha256'] == PROFILE['locks']['base']['sha256'],
            'Unexpected transport plan or base lock')
    packages = plan['packages']
    require({name: row['version'] for name, row in packages.items()} == locks()['base'],
            'Transport package lock differs')
    require(set(plan['keyrings']) == set(VENDOR), 'Unexpected vendor key set')
    for key, primary in VENDOR.items():
        require(plan['keyrings'][key]['primary'] == primary and 'url' not in plan['keyrings'][key],
                f'Unexpected keyring source: {key}')
        check_file(plan['keyrings'][key], f'{key}.gpg')

    media = {}
    for package, row in packages.items():
        archive = row['archive']
        name = archive['name']
        require(ARCHIVE.fullmatch(name) and name.startswith(package + '-')
                and row['arch'] in ('aarch64', 'any') and f"-{row['arch']}.pkg.tar." in name
                and name not in media, f'Unexpected archive identity: {name}')
        media[name] = check_file(archive, name)
        if row['policy'] == 'vendor':
            signature = row['signature']
            require(signature['primary'] in VENDOR.values(), f'Unsupported signer: {name}')
            media[name + '.sig'] = check_file(signature, name + '.sig')
        else:
            require(row['policy'] == 'project-test' and package.startswith('cachy-asahi-')
                    and row['signature'] is None, f'Unexpected project package: {name}')
    require(len(media) == len(packages) * 2 - 5, 'Expected five Preview bodies without signatures')
    extensions = plan['stage']
    expected = {pin['name']: pin for row in PROFILE['packages'].values()
                for pin in (row['archive'], row['signature']) if pin is not None}
    require(set(extensions) == expected.keys() - media.keys(), 'Unexpected UI03 stage media set')
    media.update(extensions)
    for name, pin in expected.items():
        check_file(media[name], name)
        require(all(media[name][key] == value for key, value in pin.items()), f'Stage pin differs: {name}')
    return media


def make_plan(custody, intake):
    require(custody['base_lock_sha256'] == PROFILE['locks']['base']['sha256']
            and custody['packages'].keys() == intake['packages'].keys(), 'Input lock sets differ')
    packages = {}
    for name, source in custody['packages'].items():
        route = intake['packages'][name]
        vendor = source['policy'] == 'vendor'
        require(route['version'] == source['version']
                and route['roles'].keys() == ({'archive', 'vendor_signature'} if vendor else {'archive'}),
                f'Intake roles or version differ: {name}')
        archive = bind_route(source['archive'], route['roles']['archive'])
        signature = None
        if vendor:
            signature = dict(bind_route(source['signature'], route['roles']['vendor_signature']),
                             primary=source['signature']['primary'])
        packages[name] = dict(arch=source['arch'], version=source['version'], policy=source['policy'],
                              archive=archive, signature=signature)
    keyrings = {}
    for key in VENDOR:
        pin = intake['public_keyring_pins'][key]
        require(all(custody['keyrings'][key][field] == pin[field] for field in ('bytes', 'primary', 'sha256')),
                f'Intake and custody keyring disagree: {key}')
        keyrings[key] = {field: pin[field] for field in ('bytes', 'primary', 'sha256')} | {'name': f'{key}.gpg'}
    plan = {'kind': KIND, 'base_lock_sha256': custody['base_lock_sha256'],
            'packages': packages, 'keyrings': keyrings, 'stage': {}}
    base = {file['name'] for row in packages.values() for file in (row['archive'], row['signature']) if file}
    for package, row in PROFILE['packages'].items():
        for role, pin in (('archive', row['archive']), ('vendor_signature', row['signature'])):
            if pin is None or pin['name'] in base:
                continue
            attempts = intake['ui03_stage'][package]['attempts']
            routes = [attempt[role] for attempt in attempts if role in attempt and attempt[role]['result'] == 'exact']
            require(len(routes) == 1 and all(routes[0][key] == pin[key] for key in ('bytes', 'sha256')),
                    f'Needs an exact stage route: {pin["name"]}')
            plan['stage'][pin['name']] = dict(pin, url=routes[0]['url'])
    files(plan)
    return plan


def december_routes(path):
    """Update public locations only on the exact previously reviewed plan."""
    plan = reviewed(path, '1fc837d96ee250eda0e540f7b12766b1e4aafbf6e11ecb501108682f6c577fcd')
    files(plan)
    mirror = 'https://pkgmirror.sametimetomorrow.net/aarch64'
    for package in ('networkmanager', 'pipewire-alsa', 'python-pyxdg', 'vim', 'vim-runtime', 'xorgproto'):
        for role in ('archive', 'signature'):
            pin = plan['packages'][package][role]
            pin['url'] = f"{mirror}/repos/2026/10/03/extra/{pin['name']}"
    for package in ('asahi-fix27', 'avd-fw', 'tiny-dfr', 'widevine'):
        for role in ('archive', 'signature'):
            del plan['packages'][package][role]['url']
    for package in ('python-gobject', 'xorg-server-xvfb'):
        for role in ('archive', 'signature'):
            name = PROFILE['packages'][package][role]['name']
            plan['stage'][name]['url'] = f'{mirror}/packages/{package[0]}/{package}/{name}'
    files(plan)
    return plan


def verify_local(path, file):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == file['bytes']
            and digest(path) == file['sha256'], f'Missing or altered retained input: {file["name"]}')


def materialize(plan, inputs, output=None, cache=None):
    media = files(plan)
    private = {name: pin for name, pin in media.items() if 'url' not in pin}
    for name, pin in private.items():
        verify_local(inputs / 'packages' / name, pin)
    for pin in plan['keyrings'].values():
        verify_local(inputs / pin['name'], pin)
    summary = {'media_files': len(media), 'retained_files': len(private),
               'retained_bytes': sum(pin['bytes'] for pin in private.values()), 'keyrings': len(plan['keyrings'])}
    if output is None:
        return summary
    output.mkdir(mode=0o700)
    package_dir = output / 'packages'
    package_dir.mkdir()

    def fetch(item):
        name, pin = item
        target = package_dir / name
        if 'url' not in pin or cache is not None:
            source = inputs / 'packages' if 'url' not in pin else cache
            copy_pinned(dict(pin, path=str(source / name)), target)
        else:
            run(['curl', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
                 '--proto-redir', '=https', '--connect-timeout', '8', '--max-time', '50',
                 '--retry', '3', '--max-filesize', str(pin['bytes']), '--output', str(target), pin['url']], timeout=220)
            verify_local(target, pin)

    # The archive service limits parallel requests. Keep its queue serial
    # while the other hosts and offline copies use the shared pool.
    serial = {name for name, pin in media.items() if cache is None and
              urlsplit(pin.get('url', '')).hostname == 'pkgmirror.sametimetomorrow.net'}

    def archive_queue():
        for name in sorted(serial):
            fetch((name, media[name]))
            time.sleep(1.5)

    with ThreadPoolExecutor(max_workers=7) as workers:
        archived = workers.submit(archive_queue)
        list(workers.map(fetch, [item for item in sorted(media.items()) if item[0] not in serial]))
        archived.result()

    def located(pin, path):
        return {key: pin[key] for key in ('sha256', 'bytes', 'primary') if key in pin} | {'path': str(path)}

    keys = {}
    for key, pin in plan['keyrings'].items():
        target = output / pin['name']
        copy_pinned(dict(pin, path=str(inputs / pin['name'])), target)
        keys[key] = located(pin, target)
    packages = {}
    for name, row in plan['packages'].items():
        archive, signature = row['archive'], row['signature']
        packages[name] = dict(row, archive=located(archive, package_dir / archive['name']),
                              signature=located(signature, package_dir / signature['name']) if signature else None)
    custody = dict(base_lock_sha256=plan['base_lock_sha256'], packages=packages, keyrings=keys)
    (output / 'custody.json').write_text(json.dumps(custody, sort_keys=True, indent=2) + '\n')
    return dict(summary, custody_sha256=digest(output / 'custody.json'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    plan = subs.add_parser('plan')
    plan.add_argument('custody', type=Path)
    plan.add_argument('intake', type=Path)
    plan.add_argument('--custody-sha256', required=True)
    plan.add_argument('--intake-sha256', required=True)
    subs.add_parser('routes-20261230').add_argument('plan', type=Path)
    stage = subs.add_parser('stage')
    stage.add_argument('plan', type=Path)
    stage.add_argument('--plan-sha256', required=True)
    stage.add_argument('--inputs', type=Path, required=True)
    stage.add_argument('--output', type=Path)
    stage.add_argument('--cache', type=Path, help='Directory with exact public bodies for offline materialization')
    args = parser.parse_args()
    if args.command == 'routes-20261230':
        result = december_routes(args.plan)
    elif args.command == 'plan':
        result = make_plan(reviewed(args.custody, args.custody_sha256), reviewed(args.intake, args.intake_sha256))
    else:
        result = materialize(reviewed(args.plan, args.plan_sha256), args.inputs.absolute(),
                             args.output.absolute() if args.output else None,
                             args.cache.absolute() if args.cache else None)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
