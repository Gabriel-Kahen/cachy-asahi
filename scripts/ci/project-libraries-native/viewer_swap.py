# SPDX-License-Identifier: MIT
"""Exercise two exact ALPM transactions in the offline public viewer trial."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
VENDOR = {'jbigkit': '2.1-8', 'libtiff': '4.7.2-1'}
PROJECT = {'cachy-asahi-jbigkit': '2.2-1.1', 'cachy-asahi-libtiff': '4.7.2-1.3'}
VENDOR_VIEWER = 'c5b6f82a163bd3d2cd107f976ee278c37d9b880100a97117ccd38cd113b4bf91'


def query(*args):
    return subprocess.check_output(['pacman', '--config', '/tmp/pacman.conf', *args], timeout=15)


def installed(providers, expected_viewer):
    project = providers == PROJECT
    jbig, tiff = providers
    current, stale = ('2.2', '2.1') if project else ('2.1', '2.2')
    query('-Dk')
    query('-Qk', jbig, tiff)
    explicit = b''.join(sorted(query('-Qe').splitlines(True)))
    if explicit != (HERE / 'display/display.lock').read_bytes():
        raise ValueError('Non-provider package reasons changed')
    paths = {'/usr/bin/tiffgt': tiff, '/usr/lib/libtiff.so.6': tiff, '/usr/lib/libtiffxx.so.6': tiff}
    for lib in ('libjbig', 'libjbig85'):
        paths[f'/usr/lib/{lib}.so.{current}'] = jbig
        if os.path.lexists(f'/usr/lib/{lib}.so.{stale}'):
            raise ValueError('Previous JBIG SONAME survived')
    for path, owner in paths.items():
        if query('-Qoq', path).decode().strip() != owner:
            raise ValueError(f'Unexpected owner of {path}')
    if sha256(Path('/usr/bin/tiffgt').read_bytes()).hexdigest() != expected_viewer:
        raise ValueError('Installed tiffgt bytes differ')
    # Check restoration of every owned non-directory member, including symlinks.
    payload = {}
    for name in query('-Qlq', jbig, tiff).decode().splitlines():
        if name.endswith('/'):
            continue
        path = Path(name)
        if not path.is_relative_to('/usr'):
            raise ValueError('Unexpected package path')
        payload[name] = ['link', os.readlink(path)] if path.is_symlink() else [
            path.stat().st_mode, sha256(path.read_bytes()).hexdigest()]
    if not paths.keys() <= payload.keys():
        raise ValueError('Incomplete provider file inventory')
    return dict(owners=paths, viewer_sha256=expected_viewer, files=len(payload),
                payload_sha256=sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest())


def swap(tx, check_log, project_viewer):
    tx.TARGET, tx.WORK = Path('/'), Path('/tmp')
    display = HERE / 'display'
    paths = {name: directory / f'{name}-{version}-aarch64.pkg.tar.xz'
             for directory, packages in ((display / 'vendor', VENDOR), (HERE, PROJECT))
             for name, version in packages.items()}
    log = Path('/tmp/swap.log')
    backend = tx.Backend(Path('/tmp/trust'), log, paths)

    def observe(label, providers, reasons, raw):
        viewer = project_viewer if providers == PROJECT else VENDOR_VIEWER
        return dict(installed(providers, viewer), reasons=reasons, inventory_sha256=sha256(raw).hexdigest())

    def probe(_soname):
        output = subprocess.check_output([
            'setpriv', '--reuid=viewer-builder', '--regid=viewer-builder', '--clear-groups',
            'python', '-I', '-B', display / 'viewer-frame.py'], timeout=70)
        tx.need(output.startswith(b'VIEWER_FRAME '), 'Expected viewer frame')
        return json.loads(output.removeprefix(b'VIEWER_FRAME '))

    def authenticate():
        return {name: sha256(path.read_bytes()).hexdigest() for name, path in paths.items()}

    report = tx.lifecycle(backend, VENDOR, PROJECT, (display / 'vendor.lock').read_bytes(),
                          (display / 'frame.lock').read_bytes(), observe, probe, authenticate, lambda: None, {})
    tx.need(report['status'] == tx.PASS, f"Provider trial failed: {report['failure']} {report['probe_failure']}")
    report['journal'] = check_log(tx, log.read_text(), VENDOR, PROJECT)
    report['status'] = 'PUBLIC_VIEWER_SWAP_PASSED'
    return report


if __name__ == '__main__':
    if not (HERE == Path('/trial') and Path('/.dockerenv').is_file() and os.geteuid() == 0
            and os.uname().machine == 'aarch64' and len(sys.argv) == 2):
        raise SystemExit('Expected the private offline ARM64 test container')
    sys.path.insert(0, str(HERE))
    import transaction
    from guest_entry import check_log
    print('VIEWER_SWAP ' + json.dumps(swap(transaction, check_log, sys.argv[1]), sort_keys=True))
