#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Signed local packages, and the packaging command's source identity checks."""
import gzip
import hashlib
import io
import lzma
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tools/installer'))
import local_update


class Package(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        patch = mock.patch.object(local_update, 'PUBLIC_KEY', public)
        patch.start()
        self.addCleanup(patch.stop)
        self.image = b'image' * 100
        self.version = b'1.2.3\n'
        self.sums = (hashlib.sha256(self.image).hexdigest() + '  installer.img\n').encode()

    def archive(self, changed=None, compression=zipfile.ZIP_STORED):
        files = dict(zip(local_update.NAMES, (self.version, self.sums, self.image, self.key.sign(self.version + self.sums))))
        files.update(changed or {})
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w', compression=compression) as archive:
            for name, value in files.items():
                archive.writestr(name, value)
        return output.getvalue()

    def test_signed_package(self):
        result = local_update.unpack(self.archive(), len(self.image))
        self.assertEqual(result, dict(version='1.2.3', image=self.image, sha256=hashlib.sha256(self.image).hexdigest()))

    def test_tampering_and_wrong_signer(self):
        for changed in ({'VERSION': b'9.2.3\n'}, {'PREBUILT-SHA256SUMS': self.sums + b'\n'},
                        {'SIGNATURE': Ed25519PrivateKey.generate().sign(self.version + self.sums)},
                        {'installer.img': b'x' * len(self.image)}):
            with self.subTest(changed=list(changed)):
                with self.assertRaises((ValueError, InvalidSignature)):
                    local_update.unpack(self.archive(changed), len(self.image))

    def test_size_members_and_compression(self):
        for data in (self.archive({'extra': b''}), self.archive(compression=zipfile.ZIP_DEFLATED),
                     self.archive({'installer.img': b'short'}), self.archive() + b'x' * 4096):
            with self.subTest(size=len(data)):
                with self.assertRaises(ValueError):
                    local_update.unpack(data, len(self.image))

    def test_packaging_checks_embedded_sources_and_sums(self):
        cli = runpy.run_path(str(REPO / 'tools/installer-package'))
        build = runpy.run_path(str(REPO / 'tools/installer-build'))
        hook = runpy.run_path(str(REPO / 'tools/boot-hook.py'))
        names = runpy.run_path(str(REPO / 'tools/build-support/prebuilt.py'))['ARCHIVE_NAMES'].values()
        sums = ''.join('0' * 64 + '  ' + name + '\n' for name in names)
        boot_bytes = 1 << 20
        original = runpy.run_path
        def modules(path, *args, **kwargs):
            if str(path).endswith('tools/board.py'):
                board = original(path, *args, **kwargs)
                board['CONFIG']['boot']['stage0']['boot_bytes'] = boot_bytes
                return board
            return original(path, *args, **kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'root'
            for name in ('VERSION', 'tools/installer/INSTALLER_VERSION', 'tools/installer/local_update.py',
                         'tools/installer/setup_server.py'):
                target = root / 'opt/erhai/src' / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((REPO / name).read_bytes())
            (root / 'opt/erhai/prebuilt.sha256').write_text(sums)
            def image():
                cpio = Path(tmp) / 'ramdisk'
                build['newc'](root, cpio)
                ramdisk = lzma.compress(cpio.read_bytes())
                command = ('erhai.initrd_sha256=' + hashlib.sha256(ramdisk).hexdigest()).encode()
                return hook['write_v2_boot'](gzip.compress(b'kernel'), ramdisk, b'dtb', command, 0, (0, 0, 0, 0)).ljust(boot_bytes, b'\0')
            valid = image()
            with mock.patch.object(runpy, 'run_path', side_effect=modules):
                result = cli['package'](valid, sums, self.key)
                parsed = local_update.unpack(result, boot_bytes)
                self.assertEqual(parsed['image'], valid)
                self.assertEqual(parsed['version'], (REPO / 'tools/installer/INSTALLER_VERSION').read_text().strip())
                with self.assertRaisesRegex(ValueError, 'checksums differ'):
                    cli['package'](valid, sums.replace('0', '1'), self.key)
                with self.assertRaisesRegex(ValueError, 'private key'):
                    cli['package'](valid, sums, Ed25519PrivateKey.generate())
                (root / 'opt/erhai/src/tools/installer/local_update.py').write_bytes(b'stock')
                with self.assertRaisesRegex(ValueError, 'does not match'):
                    cli['package'](image(), sums, self.key)


if __name__ == '__main__':
    unittest.main()
