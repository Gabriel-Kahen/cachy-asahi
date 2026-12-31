#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stage a public, dependency-closed subset for a native UI03 experiment."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shutil
import sys
import time
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from contract import HERE, PROFILE, RECIPE, REPO, get_input, locks, require, run, verify_recipe
from stage_base import ARCHIVE, archive_hooks, digest

PUBLIC = HERE / 'public-profile.lock'
KEY = REPO / 'scripts/port/arm-rust-toolchain-inputs/alarm-public.gpg'
KEY_HASH = '9403f923eed777ba0896a0b225e1522d3a7625234694c753ae26b27c29672aae'
MIRROR = 'https://pkgmirror.sametimetomorrow.net/'
PREFIXES = (MIRROR + 'aarch64/', 'https://ca.us.mirror.archlinuxarm.org/aarch64/extra/',
            'https://github.com/Gabriel-Kahen/cachy-asahi/releases/download/overlay-preview-1/',
            'https://raw.githubusercontent.com/Gabriel-Kahen/cachy-asahi/')


def profile(path=PUBLIC):
    require(digest(path) == '3a150804f32ad8d6535aed3b93f2e54c2d22d2c23b4afd06e598b1f4611b2cc4',
            'Public profile digest differs')
    target = locks()['gui']
    result = {}
    for line in path.read_text().splitlines():
        pkg, version, size, sha, ssize, sig, url = line.split()
        name = unquote(urlsplit(url).path.rsplit('/', 1)[1])
        require(url.startswith(PREFIXES) and ARCHIVE.fullmatch(name)
                and name.startswith(f'{pkg}-{version}-') and target.get(pkg) == version
                and pkg not in result, f'Unexpected public input: {pkg}')
        body = dict(name=name, bytes=int(size), sha256=sha)
        parts = [(body, url)]
        if pkg.startswith('cachy-asahi-'):
            require((ssize, sig) == ('-', '-'), 'Unexpected project signature')
        else:
            parts.append((dict(name=name + '.sig', bytes=int(ssize), sha256=sig), url + '.sig'))
        for pin, _ in parts:
            require(0 < pin['bytes'] <= 128 * 1024**2 and re.fullmatch('[0-9a-f]{64}', pin['sha256']),
                    'Invalid media binding')
        result[pkg] = (version, parts)
    require(len(result) == 290 and set(PROFILE['packages']) <= result.keys(), 'Incomplete public profile')
    for pkg, row in PROFILE['packages'].items():
        require([pin for pin, _ in result[pkg][1]] == [x for x in (row['archive'], row['signature']) if x],
                f'UI03 media drift: {pkg}')
    return result


def stage(output, cache=None):
    verify_recipe(REPO / RECIPE)
    require(digest(KEY) == KEY_HASH, 'Unexpected public ALARM key')
    rows = profile()
    inputs = output / 'inputs'
    media = inputs / 'packages'
    media.mkdir(parents=True)
    preview = output.parent / 'preview'
    preview.mkdir()
    shutil.copyfile(KEY, inputs / 'alarm.gpg')
    jobs = [item for _, parts in rows.values() for item in parts]

    def fetch(item):
        pin, url = item
        if cache:
            get_input(pin, url, cache, media)
            return
        dest = media / pin['name']
        run(['curl', '-fsSL', '--proto', '=https', '--proto-redir', '=https', '--retry', '4',
             '--retry-all-errors', '--max-time', '90', '--connect-timeout', '10',
             '--max-filesize', str(pin['bytes']), '-o', dest, url], timeout=480)
        require(dest.stat().st_size == pin['bytes'] and digest(dest) == pin['sha256'],
                f'Public input mismatch: {dest.name}')

    def archived():
        for job in jobs:
            if job[1].startswith(MIRROR):
                fetch(job)
                if not cache:
                    time.sleep(1.5)

    with ThreadPoolExecutor(7) as pool:
        mirror = pool.submit(archived)
        list(pool.map(fetch, [item for item in jobs if not item[1].startswith(MIRROR)]))
        mirror.result()
    hooks = set()
    for pkg, (_, parts) in rows.items():
        path = media / parts[0][0]['name']
        hooks.update(archive_hooks(path))
        if len(parts) == 1:
            shutil.copyfile(path, preview / path.name)
    (inputs / 'hooks').write_text(''.join(f'{name}\n' for name in sorted(hooks)))
    (inputs / 'installed.lock').write_text(''.join(f'{k} {v}\n' for k, (v, _) in sorted(rows.items())))
    (inputs / 'SHA256SUMS').write_text(''.join(
        f'{digest(p)}  {p.relative_to(inputs)}\n' for p in sorted(inputs.rglob('*')) if p.is_file()))
    for name in ('public.Dockerfile', 'public-bootstrap.sh'):
        shutil.copyfile(HERE / name, output / name)
    print(digest(inputs / 'SHA256SUMS'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--cache', type=Path)
    args = parser.parse_args()
    stage(args.output, args.cache)
