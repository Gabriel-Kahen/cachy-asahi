# SPDX-License-Identifier: MIT
"""Check four pixels from this container's installed viewer through Xvfb."""
import json
import os
from pathlib import Path
from runpy import run_path
import secrets
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE / 'asahi629_glib_tiff'
RUNTIME = run_path(str(SOURCE / 'runtime.py'))


def observe():
    if os.geteuid() == 0:
        raise ValueError('viewer must run unprivileged')
    flags = subprocess.check_output(['pkg-config', '--cflags', '--libs', 'x11-xcb', 'xcb-res'],
                                    text=True, timeout=5).split()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        witness = directory / 'frame'
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-o', witness,
                        SOURCE / 'tiff_x11.c', *flags], check=True, timeout=30)
        nonce = secrets.token_hex(16)
        result = RUNTIME['observe'](['/usr/bin/Xvfb', '-screen', '0', '640x480x24'], '/usr/bin/tiffgt',
                                    witness, directory, nonce, RUNTIME['ENV'], server_role='xvfb')
        return dict(result, nonce=nonce)


if __name__ == '__main__':
    print('VIEWER_FRAME ' + json.dumps(observe(), sort_keys=True))
