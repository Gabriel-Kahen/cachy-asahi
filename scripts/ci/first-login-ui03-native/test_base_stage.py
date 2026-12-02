# SPDX-License-Identifier: MIT
import gzip
import io
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage_base import archive_hooks, copy_pinned, digest, stage


class BaseStageTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('bsdtar'), 'requires libarchive')
    def test_package_mtree_selects_only_hook_directories(self):
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / 'fixture.pkg.tar.xz'
            data = gzip.compress(
                b'./usr/share/libalpm/hooks/90-mkinitcpio-install.hook type=file\n'
                b'./etc/pacman.d/hooks/10-user.hook type=file\n'
                b'./usr/share/doc/example.hook type=file\n'
            )
            with tarfile.open(archive, 'w:xz') as tar:
                member = tarfile.TarInfo('.MTREE')
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
            self.assertEqual(archive_hooks(archive), {'90-mkinitcpio-install.hook', '10-user.hook'})

    def test_unreviewed_manifest_refused_before_writing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            custody = root / 'custody.json'
            custody.write_text('{}')
            output = root / 'output'
            with self.assertRaisesRegex(ValueError, 'Reviewed custody digest'):
                stage(custody, '0' * 64, output)
            self.assertFalse(output.exists())

    def test_copied_input_reverified(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source, dest = root / 'source', root / 'copy'
            source.write_bytes(b'Media fixture')
            copy_pinned({'path': str(source), 'bytes': source.stat().st_size, 'sha256': digest(source)}, dest)
            self.assertEqual(source.read_bytes(), dest.read_bytes())
            source.write_bytes(b'Media changed')
            with self.assertRaisesRegex(ValueError, 'Copied input differs'):
                copy_pinned({'path': str(source), 'bytes': 13, 'sha256': digest(dest)}, dest)


if __name__ == '__main__':
    unittest.main()
