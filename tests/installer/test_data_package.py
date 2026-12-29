#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The fixed package path in a real mkapfs container and a bitmap-backed store."""
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / 'tools/installer'), str(REPO / 'image'), str(REPO / 'tests/image')]
import data_package
import system_disk
from test_system_swap import add_record

PAGE = 4096


class Package(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        root = Path(cls.folder.name)
        pin = tomllib.loads((REPO / 'pins/image-tools.lock.toml').read_text())['apfsprogs']
        source = root / 'apfsprogs'
        source.mkdir()
        archive = subprocess.run(['git', '-C', os.environ['APFSPROGS'], 'archive', pin['commit']],
                                 stdout=subprocess.PIPE, check=True)
        subprocess.run(['tar', '-x', '-C', source], input=archive.stdout, check=True)
        for patch in pin['patches']:
            subprocess.run(['patch', '-s', '-p1', '-d', source, '-i', REPO / 'image' / patch], check=True)
        subprocess.run(['make', '-s', '-C', source / 'mkapfs'], check=True, stdout=subprocess.DEVNULL)
        image = root / 'data.img'
        with image.open('wb') as handle:
            handle.truncate(512 << 20)
        mkapfs = source / 'mkapfs/mkapfs'
        subprocess.run(['unshare', '-r', mkapfs, '-s', '-u', str(data_package.uuid.UUID(bytes=data_package.DATA_UUID)), image],
                       check=True, stdout=subprocess.DEVNULL)
        cls.tools = tools = system_disk.volume_tools(mkapfs)
        disk = tools.Image(image)
        txn = tools.Transaction(tools.Blocks(disk))
        (_, _, block, apsb), = txn.volumes()
        struct.pack_into('<H', apsb, tools.APSB_ROLE, tools.ROLES['D'])
        volume = tools.Volume(txn.source, block, apsb, files=True)
        node, = volume.fs_nodes
        cls.payload = b'package payload\0' * 350
        cls.data_block, = txn.place([(0, 2)])
        record = lambda oid, kind, rest=b'': struct.pack('<Q', kind << 60 | oid) + rest
        for parent, oid, name, mode in ((2, 20, b'Users', stat.S_IFDIR), (20, 21, b'Shared', stat.S_IFDIR),
                                        (21, 22, b'MacOS4ARM.zip', stat.S_IFREG)):
            add_record(node.data, record(parent, 9, struct.pack('<I', len(name) + 1) + name + b'\0'),
                       struct.pack('<QQH', oid, 0, 4 if mode == stat.S_IFDIR else 8))
            inode = bytearray(92)
            struct.pack_into('<QQ', inode, 0, parent, 23)
            struct.pack_into('<H', inode, 80, mode | 0o755)
            if mode == stat.S_IFREG:
                inode += struct.pack('<HHBBHQQQQQ', 1, 40, 8, 0, 40, len(cls.payload), 2 * PAGE, 0, 0, 0)
            add_record(node.data, record(oid, 3), inode)
        for offset in (0, PAGE):
            add_record(node.data, record(23, 8, struct.pack('<Q', offset)),
                       struct.pack('<QQQ', PAGE, cls.data_block + offset // PAGE, 0))
        cls.fs_block, cls.fs_oid = node.block, node.name
        cls.omap_block = volume.omap_nodes[0].block
        txn.put(node.block, node.data)
        txn.put(block, apsb)
        disk.map[cls.data_block * PAGE:(cls.data_block + 2) * PAGE] = cls.payload.ljust(2 * PAGE, b'\0')
        txn.apply(disk)
        cls.xid = txn.xid
        cls.blocks = {}
        for start, end in system_disk.data_ranges(disk.handle, 512 << 20):
            for at in range(start, end, PAGE):
                cls.blocks[at // PAGE] = bytes(disk.map[at:at + PAGE])
        disk.map.close()
        disk.handle.close()

    def setUp(self):
        self.blocks = dict(self.blocks)
        pages = (512 << 20) // PAGE
        base = 1 + system_disk.bitmap_blocks(pages)
        bitmap = bytearray((base - 1) * PAGE)
        for block in self.blocks:
            bitmap[block >> 3] |= 1 << (block & 7)
        partition = {0: system_disk.store_header(pages, len(self.blocks))}
        partition.update({i + 1: bytes(bitmap[i * PAGE:(i + 1) * PAGE]) for i in range(base - 1)})
        def read(numbers):
            return {n: partition[n] if n < base else self.blocks.get(n - base, bytes(PAGE)) for n in numbers}
        store = system_disk.Store(read, pages)
        self.system = types.SimpleNamespace(tools=self.tools, xid=self.xid, store=store, first=0, live=store.window(0))

    def test_exact_file_and_limit(self):
        self.assertEqual(data_package.read_package(self.system, len(self.payload)), self.payload)
        for limit in (0, -1, len(self.payload) - 1, 'large'):
            with self.assertRaises(ValueError):
                data_package.read_package(self.system, limit)

    def test_absent_page_does_not_read_stale_backing(self):
        self.system.store.bitmap[self.data_block >> 3] &= ~(1 << (self.data_block & 7))
        self.assertEqual(self.blocks[self.data_block][:16], self.payload[:16])
        with self.assertRaisesRegex(ValueError, 'absent'):
            data_package.read_package(self.system, len(self.payload))

    def test_truncated_page(self):
        self.blocks[self.data_block] = b'partial'
        with self.assertRaisesRegex(ValueError, 'short'):
            data_package.read_package(self.system, len(self.payload))

    def test_inode_and_extent_refusals(self):
        original = self.blocks[self.fs_block]
        records = self.tools.Node(0, 0, original, None).records
        inode_at = next(vo for ko, _, vo, _ in records if self.tools.u64(original, ko) == 3 << 60 | 22)
        extent_at = next(vo for ko, _, vo, _ in records if self.tools.u64(original, ko) == 8 << 60 | 23)
        for offset, fmt, value in ((inode_at + 80, '<H', stat.S_IFLNK | 0o777),
                                   (inode_at + 68, '<I', 0x20),
                                   (inode_at + 100, '<Q', len(self.payload) + 1),
                                   (extent_at + 8, '<Q', 0),
                                   (extent_at + 16, '<Q', 1)):
            with self.subTest(offset=offset, value=value):
                data = bytearray(original)
                struct.pack_into(fmt, data, offset, value)
                self.blocks[self.fs_block] = bytes(self.tools.seal(data))
                with self.assertRaises(ValueError):
                    data_package.read_package(self.system, len(self.payload))

    def test_omap_range_across_leaf_boundary(self):
        tools = self.tools
        original = self.blocks[self.omap_block]
        first = self.data_block + 2
        # The same object's versions straddle a separator; an unrelated subtree is absent.
        def node(level, entries, root=False):
            data = bytearray(PAGE)
            struct.pack_into('<QQII', data, 8, first, self.xid, 2 if root else 3, 11)
            struct.pack_into('<HHIHH', data, 32, (1 if root else 0) | (0 if level else 2) | 4,
                             level, len(entries), 0, 32)
            for i, (oid, xid, value) in enumerate(entries):
                struct.pack_into('<HH', data, 56 + 4 * i, 16 * i, len(value) * (i + 1))
                struct.pack_into('<QQ', data, 88 + 16 * i, oid, xid)
                end = PAGE - (40 if root else 0) - len(value) * (i + 1)
                data[end:end + len(value)] = value
            if root:
                struct.pack_into('<IIII', data, PAGE - 40, 0, PAGE, 16, 16)
            return bytes(tools.seal(data))
        for address, entries in ((first, [(self.fs_oid, self.xid - 1, struct.pack('<IIQ', 0, PAGE, 0))]),
                                  (first + 1, [(self.fs_oid, self.xid, struct.pack('<IIQ', 0, PAGE, self.fs_block))])):
            self.blocks[address] = node(0, entries)
            self.system.store.bitmap[address >> 3] |= 1 << (address & 7)
        self.blocks[self.omap_block] = node(1, [(self.fs_oid, 0, struct.pack('<Q', first)),
                                               (self.fs_oid, self.xid, struct.pack('<Q', first + 1)),
                                               (self.fs_oid + 1, 0, struct.pack('<Q', first + 2))], True)
        self.assertEqual(data_package.read_package(self.system, len(self.payload)), self.payload)
        self.blocks[self.omap_block] = original

    def test_newest_visible_omap_record(self):
        tools = self.tools
        old = bytearray(self.blocks[self.fs_block])
        for ko, kl, _, _ in tools.Node(0, 0, old, None).records:
            if b'MacOS4ARM.zip' in old[ko:ko + kl]:
                old[ko + 12:ko + 24] = b'OldPackage.x'
        old_block = self.data_block + 2
        self.blocks[old_block] = bytes(tools.seal(old))
        self.system.store.bitmap[old_block >> 3] |= 1 << (old_block & 7)
        # A fixed-size OMAP leaf with old, current and not-yet-visible versions of the same oid.
        node = bytearray(self.blocks[self.omap_block])
        flags = struct.unpack_from('<H', node, 32)[0]
        self.assertTrue(flags & tools.BTNODE_FIXED_KV_SIZE)
        toc = 56 + struct.unpack_from('<H', node, 40)[0]
        keys = toc + struct.unpack_from('<H', node, 42)[0]
        values = PAGE - 40
        struct.pack_into('<I', node, 36, 3)
        for i, (xid, address) in enumerate(((self.xid - 1, old_block), (self.xid, self.fs_block),
                                           (self.xid + 1, old_block))):
            struct.pack_into('<HH', node, toc + 4 * i, 16 * i, 16 * (i + 1))
            struct.pack_into('<QQ', node, keys + 16 * i, self.fs_oid, xid)
            struct.pack_into('<IIQ', node, values - 16 * (i + 1), 0, PAGE, address)
        self.blocks[self.omap_block] = bytes(tools.seal(node))
        self.assertEqual(data_package.read_package(self.system, len(self.payload)), self.payload)
        # A deletion at the current checkpoint must not revive the previous version.
        struct.pack_into('<I', node, values - 32, 1)
        self.blocks[self.omap_block] = bytes(tools.seal(node))
        with self.assertRaisesRegex(ValueError, 'deleted'):
            data_package.read_package(self.system, len(self.payload))


if __name__ == '__main__':
    unittest.main()
