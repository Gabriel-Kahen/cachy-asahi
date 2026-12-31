# SPDX-License-Identifier: MIT
"""Public 186-package AArch64 JBIG and TIFF viewer build experiment."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
from runpy import run_path
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BUILD = ROOT / 'scripts/build'
PROJECT = BUILD / 'project-libraries'
PORT = ROOT / 'scripts/integration/jbig_tiff_asahi629'
sys.path[:0] = [str(HERE), str(PROJECT)]
from inputs622 import GuardFailure, require, sha, stage_object
from build622 import qualify_runner, sign_test
import prepare
import verify_viewer as reader
from compare import compare

RAW = 'https://raw.githubusercontent.com/Gabriel-Kahen/cachy-asahi/ddc6ca5f3478f9c607f8fae52661c451ae0bf3ad/packages'
MIRROR = 'https://pkgmirror.sametimetomorrow.net/aarch64'
ROUTES = {'repo': RAW, 'core': MIRROR + '/repos/2026/10/03/core', 'extra': MIRROR + '/repos/2026/10/03/extra',
          'freeglut': MIRROR + '/packages/f/freeglut', 'glu': MIRROR + '/packages/g/glu'}
LOCK = '2bc2c2d8a85d26e1c24f38ede67966822435d56d5b481f5bc28312bd386cc1a9'
BASE = '37783c4fc11e78e33c70cc07bf0161da37e64f05e6d67bb683234301b4bdb0b7'
SEED = 'ghcr.io/menci/archlinuxarm@sha256:d2064fd353031cebad94bbc16dd3d5b30c77b8f68314d49b66d2784b7d65637b'


def pins(path):
    require(sha(path) == LOCK, 'public builder selection changed')
    media, packages = {}, []
    for line in path.read_text().splitlines():
        name, version, arch, route, size, digest, sig_size, sig_digest = line.split()
        packages.append(f'{name} {version}\n')
        archive = f'{name}-{version}-{arch}.pkg.tar.xz'
        for leaf, count, value in ((archive, size, digest), (archive + '.sig', sig_size, sig_digest)):
            media[leaf] = dict(url=f'{ROUTES[route]}/{leaf}', bytes=int(count), sha256=value)
    require(len(media) == 372, '186 vendor pairs required')
    return media, ''.join(sorted(packages))


def acquire(directory, objects, cache):
    directory.mkdir()

    def fetch(item):
        name, pin = item
        slow = not cache and pin['url'].startswith(MIRROR)
        for delay in (0, 4, 15, 40):
            time.sleep(delay + (1.3 if slow else 0))
            try:
                return stage_object(directory, name, pin, cache)
            except GuardFailure as exc:
                if cache or delay == 40 or 'input transport failed' not in str(exc):
                    raise
                (directory / name).unlink(missing_ok=True)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(fetch, (item for item in objects.items() if not item[1]['url'].startswith(MIRROR))))
    for item in objects.items():
        if item[1]['url'].startswith(MIRROR):
            fetch(item)


def stage(root, cache):
    context = root / 'context'
    context.mkdir()
    media = context / 'media'
    packages, inventory = pins(HERE / 'viewer-public.lock')
    lock = context / 'expected.lock'
    lock.write_text(inventory)
    require(sha(lock) == BASE, 'public builder inventory changed')
    shutil.copyfile(HERE / 'viewer-public.Dockerfile', context / 'Dockerfile')
    shutil.copyfile(HERE / 'viewer-public.sh', context / 'assemble.sh')
    acquire(media, packages, cache)
    armor = HERE.parent / 'core-native-lifecycle-source/payload/keyring/archlinuxarm.gpg'
    require(sha(armor) == '6ce771e853f04a38a5b533cb33e61f877b9b06b58b6db051eb8a15d737a2332f', 'keyring pin')
    keyring = media / 'alarm.gpg'
    subprocess.run(['gpg', '--batch', '--no-options', '--dearmor', '--output', keyring, armor], check=True)
    reader.verify_codecs(media, keyring, {'codec_files': packages, 'signer_fingerprint': reader.ALARM_SIGNER})
    reader.verify_graphics(media, keyring)
    ui = HERE.parent / 'first-login-ui03-native'
    sys.path.insert(0, str(ui))
    archive_hooks = run_path(str(ui / 'stage_base.py'))['archive_hooks']
    hooks = set().union(*(archive_hooks(file) for file in media.glob('*.pkg.tar.xz')))
    (media / 'hooks').write_text(''.join(f'{hook}\n' for hook in sorted(hooks)))
    upstream = root / 'upstream'
    plan = prepare.load_plan(reader.no_check)
    acquire(upstream, plan['upstream'], cache)
    prepare.prepare({name: upstream / name for name in prepare.UPSTREAM}, root / 'recipes', reader.no_check)
    run_path(str(PORT / 'jpeg_recipe.py'))['place'](root / 'recipes/libtiff', root / 'jpeg')
    viewer = run_path(str(PORT / 'viewer_recipe.py'))['place'](root / 'jpeg', root / 'viewer')
    receipt = root / 'viewer-source.json'
    receipt.write_text(json.dumps(viewer, sort_keys=True, indent=2) + '\n')
    review = reader.review_source(root / 'viewer', receipt)
    (root / 'viewer-inputs.json').write_text(json.dumps(review['input_sha256']))
    return review


def image(root, name, signer, images):
    context = root / 'context'
    iid = root / f'{name}.iid'
    label = f"org.cachy-asahi.viewer={os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}-{name}"
    subprocess.run(['docker', 'build', '--platform=linux/arm64', '--network=none', '--pull=false', '--no-cache',
                    '--build-arg', f'BUILD_UID={os.getuid()}', '--build-arg', f'BUILD_GID={os.getgid()}',
                    '--build-arg', f'TEST_SIGNER={signer}', '--label', label, '--iidfile', iid, context],
                   timeout=900, check=True)
    selected = iid.read_text().strip()
    require(re.fullmatch(r'sha256:[0-9a-f]{64}', selected), 'invalid builder image ID')
    images.append(selected)
    return selected


def pair(root, name, image_id, recipe, reviewed, epoch):
    lock = root / 'context/expected.lock'
    first, second = root / f'{name}-1', root / f'{name}-2'
    for out in (first, second):
        print('Building', out.name, flush=True)
        result = subprocess.run([sys.executable, '-I', '-B', BUILD / 'build.py', recipe,
                                 '--image', image_id, '--mode', 'native', '--network', 'none',
                                 '--source-date-epoch', str(epoch), '--timeout', '900', '--output', out,
                                 '--expected-packages', lock, '--reviewed-inputs', reviewed], timeout=970)
        if result.returncode:
            if (out / 'build.log').is_file():
                print((out / 'build.log').read_bytes()[-4096:].decode(errors='replace'), file=sys.stderr)
            raise GuardFailure(f'{out.name} failed')
    result = compare(first, second)
    require(result['status'] == 'contents-reproduced' and len(result['packages']) == 1, 'native comparison failed')
    filename, = result['packages']
    require(all(result['packages'][filename].values()), 'archive bytes or metadata differ')
    package = first / 'artifacts' / filename
    print(json.dumps({'name': filename, 'pair': 'byte-identical', 'sha256': sha(package),
                      'inventory_sha256': sha(lock), 'image': image_id,
                      'build_logs': [sha(item / 'build.log') for item in (first, second)]}), flush=True)
    return package


def native(root, review):
    subprocess.run(['docker', 'pull', '--platform=linux/arm64', SEED], check=True, timeout=240)
    images = []
    try:
        base = image(root, 'base', '', images)
        jbig = pair(root, 'jbig', base, root / 'recipes/jbigkit',
                    root / 'recipes/jbigkit-reviewed-inputs.json', 1791585070)
        context = root / 'context'
        project = context / 'media/project'
        project.mkdir()
        local = project / jbig.name
        shutil.copyfile(jbig, local)
        key = root / 'test-key'
        try:
            fingerprint, signature = sign_test(local, project, key)
        finally:
            subprocess.run(['gpgconf', '--homedir', key, '--kill', 'all'], check=True, timeout=15)
        require(sha(local) == sha(jbig), 'JBIG changed during signing')
        lock = context / 'expected.lock'
        lock.write_text(''.join(sorted([*lock.read_text().splitlines(True), 'cachy-asahi-jbigkit 2.2-1.1\n'])))
        rows = reader.review_inventory(lock, sha(lock))
        builder = image(root, 'viewer', fingerprint, images)
        archive = pair(root, 'viewer', builder, root / 'viewer', root / 'viewer-inputs.json', reader.BUILD_EPOCH)
        result = reader.inspect_archive(archive, sha(archive), root / 'viewer', review, rows)
        result.update(jbig_sha256=sha(jbig), test_signer=fingerprint, test_signature_sha256=signature,
                      inventory_sha256=sha(lock), page_size=os.sysconf('SC_PAGE_SIZE'))
    finally:
        for owned in reversed(images):
            subprocess.run(['docker', 'image', 'rm', '--no-prune', owned], timeout=60, check=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs-only', action='store_true')
    parser.add_argument('--cache', type=Path, help='local preflight only')
    args = parser.parse_args()
    if not args.inputs_only:
        require(not args.cache, 'hosted native build requires fresh public inputs')
        qualify_runner(Path(tempfile.gettempdir()))
    with tempfile.TemporaryDirectory(prefix='public-viewer-') as work:
        root = Path(work)
        review = stage(root, args.cache)
        print(json.dumps({'status': 'PUBLIC_INPUTS_VERIFIED', 'base': BASE,
                          'recipe': review['input_sha256']['PKGBUILD']}), flush=True)
        if not args.inputs_only:
            result = native(root, review)
            print(json.dumps(dict(result, status='EXPERIMENTAL_NATIVE_VIEWER_BUILD_PAIRS_ONLY'), sort_keys=True))


if __name__ == '__main__':
    main()
