#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compatibility checks and archive preservation for tablet-side adaptation."""
import hashlib
import json
import lzma
from pathlib import Path
import stat
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tools/installer'))
import online_update as update


def record(data, mode=stat.S_IFREG | 0o755, ino=1, links=1):
    return ([ino, mode, 7, 12, links, 1234, len(data), 0, 0, 0, 0, 0, 0], data)


BASE = b'def identify(table):\n    return "stock"\n\n' + b'# context\n' * 8 + b'UNRELATED = 1\n'


class Adaptation(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        self.sums = {'erhai-prebuilt-' + n + '.tar.zst': '0' * 64
                     for n in ('boot', 'host-tools', 'kernel', 'userland')}
        self.old = self.fixture('1.0.0')
        self.new = self.fixture('1.1.0')
        self.root = self.dir / 'running'
        self.materialize(self.old, self.root)
        for name in update.PATCHED:
            (self.root / name).write_bytes(BASE.replace(b'"stock"', b'"selected model"'))
        for name in update.ADDED:
            (self.root / name).write_bytes(b'LOCAL = True\n')
        (self.root / update.UI).write_bytes(b'custom touch interface')
        self.reference = self.pack('reference', self.old)
        self.staged = self.pack('staged', self.new)

    def fixture(self, version):
        files = {name: record(BASE) for name in set(update.PATCHED + update.INTERFACES + update.UNCHANGED)}
        files.update({
            update.SOURCE + 'VERSION': record((version + '\n').encode()),
            update.SOURCE + 'pins/apple.lock.toml': record(('version = "' + version + '"\n').encode()),
            update.UI: record(b'stock UI'),
            'bin/erhai-installer-ui': record(b'../opt/erhai/ui/erhai-installer-ui', stat.S_IFLNK | 0o777),
            'etc/resolv.conf': record(b'/run/resolv.conf', stat.S_IFLNK | 0o777),
            'bin/tool': record(b'program', ino=100, links=2),
            'bin/tool-alias': record(b'', ino=100, links=2),
            'opt/erhai/prebuilt.sha256': record(''.join(f'{v}  {k}\n' for k, v in self.sums.items()).encode()),
            update.META: record(json.dumps(dict(version=version, url=update.UPSTREAM + f'v{version}/installer.img',
                kernel_release='linux-' + version, kernel_sha256=hashlib.sha256(('kernel-' + version).encode()).hexdigest(),
                dtb_sha256=hashlib.sha256(('dtb-' + version).encode()).hexdigest())).encode()),
            update.RELEASE: record(json.dumps(dict(version=version, assets=update.UPSTREAM + 'v' + version)).encode()),
        })
        return files

    def pack(self, name, files):
        path = self.dir / name
        path.mkdir(exist_ok=True)
        version = files[update.SOURCE + 'VERSION'][1].decode().strip()
        (path / 'Image').write_bytes(('kernel-' + version).encode())
        (path / 'erhai.dtb').write_bytes(('dtb-' + version).encode())
        ram = lzma.compress(update.write_newc(files), check=lzma.CHECK_CRC32)
        (path / 'initramfs.img').write_bytes(ram)
        (path / 'cmdline').write_text('rdinit=/init erhai.installer=1 erhai.initrd_sha256=' + hashlib.sha256(ram).hexdigest() + '\n')
        return path

    def materialize(self, entries, root):
        for name, (fields, data) in entries.items():
            if stat.S_ISREG(fields[1]):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)

    def adapt(self, version='1.1.0'):
        update.adapt(self.reference, self.staged, version, self.root, self.sums)

    def fails_unchanged(self, pattern):
        old = {name: (self.staged / name).read_bytes() for name in ('Image', 'erhai.dtb', 'initramfs.img', 'cmdline')}
        with self.assertRaisesRegex(ValueError, pattern):
            self.adapt()
        self.assertEqual(old, {name: (self.staged / name).read_bytes() for name in old})

    def test_two_versions_keep_local_changes_and_upstream_inputs(self):
        main = update.PATCHED[0]
        self.new[main] = record(BASE.replace(b'UNRELATED = 1', b'UNRELATED = 2'))
        self.pack('staged', self.new)
        self.adapt()
        made, meta, words = update.unpack(self.staged)
        self.assertIn('retain_initrd', words)
        self.assertEqual(meta['cmdline'], 'rdinit=/init erhai.installer=1 retain_initrd')
        self.assertEqual(made[main][1], BASE.replace(b'"stock"', b'"selected model"').replace(b'UNRELATED = 1', b'UNRELATED = 2'))
        self.assertEqual(made[update.UI][1], b'custom touch interface')
        self.assertEqual(made[update.SOURCE + 'pins/apple.lock.toml'][1], self.new[update.SOURCE + 'pins/apple.lock.toml'][1])
        self.materialize(made, self.root)
        self.reference = self.pack('reference2', self.new)
        next_files = self.fixture('1.2.0')
        next_files[main] = record(BASE.replace(b'UNRELATED = 1', b'UNRELATED = 3'))
        self.staged = self.pack('staged2', next_files)
        self.adapt('1.2.0')
        final, _, _ = update.unpack(self.staged)
        self.assertEqual(final[main][1].count(b'selected model'), 1)
        self.assertIn(b'UNRELATED = 3', final[main][1])
        self.assertEqual(final[update.ADDED[1]][1], b'LOCAL = True\n')

    def test_archive_retains_modes_owners_links_and_symlinks(self):
        self.adapt()
        files, _, _ = update.unpack(self.staged)
        for name in ('init', 'bin/erhai-installer-ui', 'etc/resolv.conf', 'bin/tool', 'bin/tool-alias'):
            fields, data = files[name]
            old_fields, old_data = self.new[name]
            self.assertEqual(data, old_data)
            self.assertEqual(fields[:6] + fields[7:11] + fields[12:], old_fields[:6] + old_fields[7:11] + old_fields[12:])
        self.assertEqual(files[update.PATCHED[0]][0][1], stat.S_IFREG | 0o755)

    def test_changed_helper_signature_outside_patch_is_refused(self):
        self.new[update.INTERFACES[0]] = record(BASE.replace(b'identify(table)', b'identify(table, required)'))
        self.pack('staged', self.new)
        self.fails_unchanged('interface changed')

    def test_changed_ui_protocol_is_refused(self):
        self.new[update.INSTALLER + 'setup_server.py'] = record(BASE + b'PROTOCOL = "new"\n')
        self.pack('staged', self.new)
        self.fails_unchanged('contract changed')

    def test_changed_patch_anchor_is_refused(self):
        self.new[update.PATCHED[0]] = record(BASE.replace(b'"stock"', b'"other"'))
        self.pack('staged', self.new)
        self.fails_unchanged('needs local adaptation')

    def test_hard_linked_replacement_is_refused(self):
        self.new[update.PATCHED[0]][0][4] = 2
        self.pack('staged', self.new)
        self.fails_unchanged('hard-linked')

    def test_reference_and_embedded_checksums_are_checked(self):
        self.sums[next(iter(self.sums))] = '1' * 64
        self.fails_unchanged('checksums differ')
        self.sums[next(iter(self.sums))] = '0' * 64
        (self.root / (update.SOURCE + 'VERSION')).write_text('0.9.0\n')
        self.fails_unchanged('reference does not match')

    def test_boot_arguments_and_declared_version_are_checked(self):
        path = self.staged / 'cmdline'
        path.write_text(path.read_text().replace('rdinit=/init', 'rdinit=/another-init'))
        self.fails_unchanged('boot command changed')
        self.pack('staged', self.new)
        fields, data = self.new[update.RELEASE]
        self.new[update.RELEASE] = (fields, data.replace(b'1.1.0', b'1.9.0'))
        self.pack('staged', self.new)
        self.fails_unchanged('release metadata differs')

    def test_corrupt_archive_or_wrong_metadata_is_refused(self):
        (self.staged / 'Image').write_bytes(b'wrong kernel')
        self.fails_unchanged('metadata differs')
        self.pack('staged', self.new)
        (self.staged / 'initramfs.img').write_bytes(b'wrong archive')
        self.fails_unchanged('ramdisk checksum differs')


if __name__ == '__main__':
    unittest.main()
