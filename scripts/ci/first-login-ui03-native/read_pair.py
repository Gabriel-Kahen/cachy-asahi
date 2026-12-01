#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Bind a generic native build pair to the exact UI03 source and image."""
import argparse
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from contract import PROFILE, RECIPE, REPO, require, sha, verify_recipe

sys.path.insert(0, str(REPO / 'scripts/build'))
from compare import compare, verify

PACKAGE = 'cachy-asahi-first-login-ui'
PAYLOAD = (
    f'usr/bin/{PACKAGE}', 'usr/lib/cachy-asahi/first-login-ui/bridge.py',
    'usr/lib/cachy-asahi/first-login-ui/gui.py',
    'usr/share/applications/io.github.GabrielKahen.CachyAsahiFirstLogin.desktop',
    f'usr/share/doc/{PACKAGE}/README.md', f'usr/share/doc/{PACKAGE}/source-provenance.json',
    f'usr/share/licenses/{PACKAGE}/LICENSE', f'usr/share/licenses/{PACKAGE}/NOTICE',
)


def check_payload(report, recipe):
    members = report['members']
    regular = {name for name, row in members.items() if row['type'] != '5'}
    require(regular == set(PAYLOAD) | {'.BUILDINFO', '.PKGINFO', '.MTREE'}
            and not report['elf'] and not report['errors'], 'Unexpected UI03 package members')
    for path in PAYLOAD:
        row = members[path]
        mode = 0o755 if path.startswith('usr/bin/') else 0o644
        require((row['type'], row['mode'], row['uid'], row['gid']) == ('0', mode, 0, 0)
                and row['sha256'] == sha((recipe / Path(path).name).read_bytes()),
                f'Archived payload differs: {path}')


def check_build(lane, image, recipe):
    record, packages = verify(lane)
    name, = packages
    require(name in {f'{PACKAGE}-0.2.0-3-any.pkg.tar.{ext}' for ext in ('xz', 'zst')},
            'Exact UI03 package required')
    require(record['mode'] == 'native' and record['network'] == 'none'
            and record['builder_host_arch'] in ('aarch64', 'arm64')
            and record['image_id'] == record['image'] == image
            and record['expected_packages_sha256'] == PROFILE['locks']['build']['sha256']
            and record['source_date_epoch'] == PROFILE['source_date_epoch']
            and record['recipe_inputs'] == PROFILE['recipe_inputs']
            and record['entry_script_sha256'] == sha((REPO / 'scripts/build/container-entry.sh').read_bytes()),
            'Image, sources, environment or provenance differ')
    log = (lane / 'build.log').read_text()
    suites = re.findall(r'^Ran ([0-9]+) tests in [0-9.]+s$', log, re.M)
    require(log.count('Starting check()') == 1 and suites == ['38', '6']
            and log.splitlines().count('OK') == 2
            and not re.search(r'\b(?:FAILED|skipped|expected failure)\b', log, re.I),
            'Expected both recipe suites with all checks passing')
    runtime, page_size, *_ = (lane / 'artifacts/environment.txt').read_text().splitlines()
    require('aarch64' in runtime.split() and page_size.isdecimal() and int(page_size) > 0,
            'Missing native AArch64 runtime evidence')
    report = packages[name]
    check_payload(report, recipe)
    return {'name': name, 'sha256': report['sha256'], 'page_size': int(page_size),
            'container': record['clean_environment_id'], 'build_log_sha256': sha(log.encode())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', type=Path)
    parser.add_argument('provision', type=Path)
    parser.add_argument('lane_a', type=Path)
    parser.add_argument('lane_b', type=Path)
    args = parser.parse_args()
    image = (args.provision / 'image-id').read_text().strip()
    provenance = (args.provision / 'provenance.txt').read_text().splitlines()
    require(re.fullmatch(r'sha256:[0-9a-f]{64}', image) and 'scope=build' in provenance
            and f'image={image}' in provenance
            and (args.provision / 'cleanup.log').read_text().endswith('actor_exit=0\ncleanup_exit=0\n'),
            'Missing successful build image provisioning and cleanup')
    context_sha = sha((args.stage / 'build.json').read_bytes())
    require(context_sha in {row.split()[0] for row in provenance}, 'Provisioned input receipt differs')
    recipe = args.stage / RECIPE
    verify_recipe(recipe)
    lanes = [check_build(lane, image, recipe) for lane in (args.lane_a, args.lane_b)]
    result = compare(args.lane_a, args.lane_b)
    require(not result['errors'] and result['status'] == 'contents-reproduced'
            and len(result['packages']) == 1
            and all(next(iter(result['packages'].values())).values())
            and lanes[0]['page_size'] == lanes[1]['page_size'], 'Exact native pair differs')
    print(json.dumps({'status': 'PASS_NATIVE_ARM_UI03_BUILD_PAIR_ONLY', 'source': PROFILE['source'],
                      'image': image, 'lanes': lanes}, indent=2))


if __name__ == '__main__':
    main()
