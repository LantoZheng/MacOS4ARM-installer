# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read the local installer package directly from the installed system's Data volume."""
import stat
import struct
import uuid

from build_volumes import UUID
from system_disk import PAGE, RUN

DATA_UUID = uuid.UUID(UUID['Data']).bytes


class Reader:
    def __init__(self, system):
        self.system, self.tools = system, system.tools

    def pages(self, numbers):
        numbers = list(numbers)
        if any(n < 0 or self.system.first + n >= self.system.store.pages or
               not self.system.store.has(self.system.first + n) for n in numbers):
            raise ValueError('local package refers to an absent store page')
        blocks = self.system.live.read(numbers)
        if any(len(blocks[n]) != PAGE for n in numbers):
            raise ValueError('short local package read')
        return blocks

    def object(self, block, kind=None):
        data = self.tools.object_block(self.pages([block])[block], block, kind)
        if self.tools.u64(data, 16) > self.system.xid:
            raise ValueError('local package metadata is newer than the checkpoint')
        return data

    def records(self, root, target, omap=None):
        """Visit only children whose key prefix range includes TARGET (oid, record type)."""
        pending, seen, fixed = [root], set(), None
        while pending:
            name = pending.pop()
            if name in seen:
                raise ValueError('cycle in local package tree')
            seen.add(name)
            block = self.resolve(omap, name) if omap is not None else name
            data = self.object(block)
            if struct.unpack_from('<I', data, 24)[0] & 0xffff not in (2, 3):
                raise ValueError('local package object is not a B-tree node')
            flags = struct.unpack_from('<H', data, 32)[0]
            if flags & (self.tools.BTNODE_HASHED | self.tools.BTNODE_NOHEADER):
                raise ValueError('unsupported local package tree')
            if fixed is None:
                fixed = struct.unpack_from('<II', data, PAGE - 32)
            node = self.tools.Node(name, block, data, fixed)
            entries = []
            for ko, kl, vo, vl in node.records:
                if kl < 8 or ko < 56 or ko + kl > PAGE or vo < 56 or vo + vl > PAGE:
                    raise ValueError('invalid local package tree record')
                key, value = bytes(data[ko:ko + kl]), bytes(data[vo:vo + vl])
                raw = self.tools.u64(key, 0)
                prefix = (raw, 0) if omap is None else (raw & self.tools.OBJ_ID_MASK, raw >> 60)
                entries.append((prefix, key, value))
            if any(a[0] > b[0] for a, b in zip(entries, entries[1:])):
                raise ValueError('unordered local package tree')
            for i, (prefix, key, value) in enumerate(entries):
                if node.level:
                    if prefix <= target and (i + 1 == len(entries) or entries[i + 1][0] >= target):
                        if len(value) != 8:
                            raise ValueError('invalid local package child')
                        pending.append(self.tools.u64(value, 0))
                elif prefix == target:
                    yield key, value

    def resolve(self, root, oid):
        latest = None
        for key, value in self.records(root, (oid, 0)):
            if len(key) != 16 or len(value) != 16:
                raise ValueError('invalid local package object map')
            xid = self.tools.u64(key, 8)
            if xid <= self.system.xid and (latest is None or xid > latest[0]):
                latest = (xid, value)
        if latest is None:
            raise ValueError('missing local package object')
        flags, size, block = struct.unpack('<IIQ', latest[1])
        # apfs_raw.h: SAVED does not change the physical object's representation.
        if flags & ~2 or size != PAGE or not block:
            raise ValueError('unsupported or deleted local package object')
        return block

    def read(self, limit):
        tools = self.tools
        volumes = tools.Transaction(self.system.live).volumes()
        matches = [apsb for _, _, _, apsb in volumes
                   if struct.unpack_from('<H', apsb, tools.APSB_ROLE)[0] == tools.ROLES['D'] and
                   apsb[tools.APSB_UUID:tools.APSB_UUID + 16] == DATA_UUID]
        if len(matches) != 1:
            raise ValueError('macOS Data volume not found')
        apsb, = matches
        if not tools.u64(apsb, tools.APSB_FS_FLAGS) & tools.APFS_FS_UNENCRYPTED:
            raise ValueError('encrypted macOS Data volume')
        omap = self.object(tools.u64(apsb, tools.APSB_OMAP), tools.OBJECT_TYPE_OMAP)
        omap_root, fs_root = tools.u64(omap, 48), tools.u64(apsb, tools.APSB_ROOT_TREE)
        hashed = tools.u64(apsb, tools.APSB_INCOMPAT) & 9
        oid = 2  # apfs_raw.h APFS_ROOT_DIR_INO_NUM
        for name in (b'Users', b'Shared', b'MacOS4ARM.zip'):
            found = []
            for key, value in self.records(fs_root, (oid, 9), omap_root):
                start = 12 if hashed else 10
                length = (struct.unpack_from('<I', key, 8)[0] & 0x3ff) if hashed else struct.unpack_from('<H', key, 8)[0]
                if len(key) != start + length or not length or key[-1:] != b'\0' or len(value) < 18:
                    raise ValueError('invalid local package directory record')
                if key[start:-1] == name:
                    found.append(tools.u64(value, 0))
            if len(found) != 1:
                raise ValueError('Users/Shared/MacOS4ARM.zip not found')
            oid, = found
            inodes = list(self.records(fs_root, (oid, 3), omap_root))
            if len(inodes) != 1 or len(inodes[0][0]) != 8 or len(inodes[0][1]) < 92:
                raise ValueError('invalid local package inode')
            inode = inodes[0][1]
            mode = struct.unpack_from('<H', inode, 80)[0]
            if not (stat.S_ISREG(mode) if name == b'MacOS4ARM.zip' else stat.S_ISDIR(mode)):
                raise ValueError('local package path is not a regular file in directories')
        if struct.unpack_from('<I', inode, 68)[0] & 0x20:  # UF_COMPRESSED
            raise ValueError('compressed local package is unsupported')
        count, used = struct.unpack_from('<HH', inode, 92)
        offset, size = 96 + 4 * count, None
        if offset + used > len(inode):
            raise ValueError('invalid local package inode fields')
        for i in range(count):
            kind, _, length = struct.unpack_from('<BBH', inode, 96 + 4 * i)
            if offset + length > len(inode):
                raise ValueError('invalid local package inode field')
            if kind == 8:  # apfs_raw.h APFS_INO_EXT_TYPE_DSTREAM
                if length != 40 or size is not None or tools.u64(inode, offset + 16):
                    raise ValueError('unsupported local package data stream')
                size = tools.u64(inode, offset)
            offset += (length + 7) & ~7
        if size is None or not 0 < size <= limit:
            raise ValueError('local package size exceeds the allowed limit or is empty')
        stream = tools.u64(inode, 8)
        extents = []
        for key, value in self.records(fs_root, (stream, 8), omap_root):
            if len(key) != 16 or len(value) != 24:
                raise ValueError('invalid local package extent')
            length, block, crypto = struct.unpack('<QQQ', value)
            if length >> 56 or crypto or not block or not length or length % PAGE:
                raise ValueError('unsupported local package extent')
            extents.append((tools.u64(key, 8), length, block))
        result = bytearray()
        for offset, length, block in sorted(extents):
            if offset != len(result) or offset >= size:
                raise ValueError('local package has overlapping or missing extents')
            take = min(length, size - offset)
            for start in range(0, (take + PAGE - 1) // PAGE, RUN):
                numbers = range(block + start, block + min(start + RUN, (take + PAGE - 1) // PAGE))
                pages = self.pages(numbers)
                result.extend(b''.join(pages[n] for n in numbers)[:size - len(result)])
        if len(result) != size:
            raise ValueError('local package data is incomplete')
        return bytes(result)


def read_package(system, limit):
    """Return the exact regular file Users/Shared/MacOS4ARM.zip, bounded by LIMIT bytes."""
    if not isinstance(limit, int) or limit <= 0:
        raise ValueError('invalid local package size limit')
    try:
        return Reader(system).read(limit)
    except (SystemExit, struct.error, IndexError, KeyError) as error:
        raise ValueError(f'invalid local package filesystem: {error}') from None
