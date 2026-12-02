#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Review retained Arch advisory data for the four qualified Preview shell packages."""
import argparse
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/maintenance'))
import advisory_cache as cache

advisories, delivery = cache.a, cache.sd
QUALIFICATION = ROOT / 'docs/release/overlay-preview-1/signed-shell-lifecycle-20261129.json'
QUALIFICATION_SHA256 = 'baf32847bb327be5ab7e545569a12f635f896ccd9bca93fd94181777888563fc'
SOURCE_BUNDLE = 'cachy-asahi-overlay-preview-1-sources.tar.gz'


def qualified_packages(assets, qualification):
    hashes = qualification['public_download_archive_sha256']
    files = {SOURCE_BUNDLE: hashes[SOURCE_BUNDLE]}
    packages = []
    for item in qualification['selected_install_plan']:
        name, version = item.split()
        file = f'{name}-{version}-any.pkg.tar.xz'
        packages.append(dict(name=name, version=version, arch='any', origin=qualification['release_tag']))
        files[file] = hashes[file]
    for file, checksum in files.items():
        raw = delivery.read_file(assets / file, advisories.CAP)
        delivery.need(delivery.digest(raw) == checksum, f'qualified Preview input differs: {file}')
    return packages, files


def retain_snapshot(source, destination):
    source_fd = delivery.directory(source)
    try:
        cache.sc.private(source_fd, True)
        delivery.need(set(os.listdir(source_fd)) == set(cache.FILES), 'unexpected advisory snapshot entries')
        destination.mkdir(mode=0o700)
        destination_fd = delivery.directory(destination)
        try:
            for file in cache.FILES:
                cache.write(destination_fd, file, cache.read_at(source_fd, file, advisories.CAP))
        finally:
            os.close(destination_fd)
    finally:
        os.close(source_fd)


def intake(args):
    qualification = delivery.read_file(QUALIFICATION, delivery.MAX_JSON)
    delivery.need(delivery.digest(qualification) == QUALIFICATION_SHA256,
                  'Preview qualification receipt differs from the selected record')
    selected = delivery.decode(qualification)
    packages, assets = qualified_packages(args.assets, selected)

    output = args.output.absolute()
    parent = delivery.directory(output.parent)
    try:
        delivery.need(not os.path.lexists(output), 'fresh intake directory required')
        with tempfile.TemporaryDirectory(prefix='.preview-intake-', dir=output.parent) as name:
            stage = Path(name)
            snapshot = stage / 'snapshot'
            retain_snapshot(args.snapshot.absolute(), snapshot)
            as_of = cache.timestamp() if args.as_of is None else args.as_of
            verified = cache.verify(snapshot, args.snapshot_sha256, as_of, args.max_age_hours)
            inventory = stage / 'inventory.json'
            inventory.write_bytes(advisories.encoded(packages))
            report_dir = stage / 'review'
            report = advisories.run(argparse.Namespace(
                inventory=inventory, advisories=snapshot / 'advisories.json',
                provenance=snapshot / 'provenance.json', output=report_dir,
                as_of=as_of, max_age_hours=args.max_age_hours))

            stale = report['cache']['cache_stale']
            receipt = dict(
                schema_version=1,
                status='STALE_ADVISORY_SNAPSHOT' if stale else 'ADVISORY_REVIEW_READY',
                as_of=report['as_of'], release_source_commit=selected['release_source_commit'],
                release_tag=selected['release_tag'],
                qualification_scope='FOUR_PREVIEW_PACKAGES_DISPOSABLE_TEST_LIFECYCLE',
                asset_sha256=assets, snapshot_sha256=verified['snapshot_sha256'],
                summary=report['summary'], arm_security_status='UNKNOWN')
            report_fd = delivery.directory(report_dir)
            try:
                cache.write(report_fd, 'qualification.json', qualification)
                cache.write(report_fd, 'snapshot.json',
                            delivery.read_file(snapshot / 'snapshot.json', advisories.CAP))
                files = (*report['inputs'], 'report.json', 'report.txt', 'qualification.json', 'snapshot.json')
                receipt['files'] = {}
                for file in files:
                    receipt['files'][file] = advisories.pin(delivery.read_file(report_dir / file))
                    with (report_dir / file).open('rb') as stream:
                        os.fsync(stream.fileno())
                cache.write(report_fd, 'intake.json', advisories.encoded(receipt))
                os.fsync(report_fd)
                visible = delivery.directory(output.parent)
                try:
                    delivery.need(os.path.samestat(os.fstat(parent), os.fstat(visible)),
                                  'intake output parent changed')
                    info = os.fstat(report_fd)
                    cache.publish(parent, str(report_dir.relative_to(output.parent)), output.name,
                                  (info.st_dev, info.st_ino))
                    os.fsync(parent)
                finally:
                    os.close(visible)
            finally:
                os.close(report_fd)
    finally:
        os.close(parent)
    return dict(receipt, output=str(output)), stale


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', type=Path, required=True, help='retained Preview archives and source bundle')
    parser.add_argument('--snapshot', type=Path, required=True, help='retained advisory_cache snapshot directory')
    parser.add_argument('--snapshot-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True, help='fresh review directory')
    parser.add_argument('--max-age-hours', type=int, default=24)
    parser.add_argument('--as-of', help='explicit UTC replay time (default: current UTC)')
    try:
        receipt, stale = intake(parser.parse_args(argv))
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        print(f'preview security intake: {error}', file=sys.stderr)
        return 2
    print(advisories.encoded(receipt).decode(), end='')
    return 3 if stale else 0


if __name__ == '__main__':
    raise SystemExit(main())
