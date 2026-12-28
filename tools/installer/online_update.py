# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Carry local installer changes into a compatible, verified upstream RAM image."""
import ast
import difflib
import hashlib
import json
import lzma
from pathlib import Path, PurePosixPath
import re
import stat

SOURCE = 'opt/erhai/src/'
INSTALLER = SOURCE + 'tools/installer/'
PATCHED = tuple(INSTALLER + name + '.py' for name in ('main', 'layout', 'isc_volumes', 'tablet', 'setup_server')) + \
    ('bin/erhai-self-image',)
ADDED = tuple(INSTALLER + name + '.py' for name in ('data_package', 'local_update', 'online_update'))
UNCHANGED = ('init', INSTALLER + 'setup_server.py', INSTALLER + 'transport.py')
INTERFACES = (SOURCE + 'tools/build-support/tablet.py', SOURCE + 'image/system_disk.py',
              SOURCE + 'image/apfs-tools/scripts/apfs-add-volumes.py')
UI = 'opt/erhai/ui/erhai-installer-ui'
META = 'etc/erhai-installer.json'
RELEASE = 'opt/erhai/release.json'
UPSTREAM = 'https://github.com/yzddmr6/onepluspad-2pro-macos/releases/download/'


def read_newc(data):
    """Read newc records, retaining every field and symlink body."""
    result, offset = {}, 0
    while True:
        header = data[offset:offset + 110]
        if len(header) != 110 or header[:6] != b'070701':
            raise ValueError('unsupported installer newc header')
        fields = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        start = offset + 110
        name = data[start:start + fields[11]]
        if not name or len(name) != fields[11] or name[-1:] != b'\0':
            raise ValueError('truncated installer newc name')
        name = name[:-1].decode('utf-8')
        start = (start + fields[11] + 3) & ~3
        body = data[start:start + fields[6]]
        if len(body) != fields[6]:
            raise ValueError('truncated installer newc data')
        offset = (start + fields[6] + 3) & ~3
        if name == 'TRAILER!!!':
            if any(data[offset:]):
                raise ValueError('unsupported installer newc trailer')
            return result
        path = PurePosixPath(name)
        if not name or path.is_absolute() or '..' in path.parts or name in result:
            raise ValueError('invalid or duplicate installer newc path')
        result[name] = (fields, body)


def write_newc(entries):
    result = bytearray()
    for name, (fields, body) in [*entries.items(), ('TRAILER!!!', ([0] * 13, b''))]:
        fields = fields.copy()
        encoded = name.encode() + b'\0'
        fields[6], fields[11] = len(body), len(encoded)
        result.extend(b'070701' + b''.join(f'{n:08x}'.encode() for n in fields) + encoded)
        result.extend(bytes(-len(result) % 4))
        result.extend(body)
        result.extend(bytes(-len(result) % 4))
    return bytes(result)


def regular(entries, name):
    if name not in entries or not stat.S_ISREG(entries[name][0][1]):
        raise ValueError(f'installer needs a regular file: {name}')
    return entries[name][1]


def signatures(data):
    found = {}

    def visit(nodes, prefix=''):
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found[prefix + node.name] = ast.dump(node.args, include_attributes=False)
            elif isinstance(node, ast.ClassDef):
                found[prefix + node.name] = tuple(ast.dump(base) for base in node.bases)
                visit(node.body, prefix + node.name + '.')
    visit(ast.parse(data).body)
    return found


def apply_changes(before, local, target, name):
    """Apply uniquely located unified-diff groups with three unchanged context lines."""
    old, changed, new = (data.decode('utf-8').splitlines(keepends=True) for data in (before, local, target))
    replacements = []
    for group in difflib.SequenceMatcher(a=old, b=changed, autojunk=False).get_grouped_opcodes(3):
        a, b, c, d = group[0][1], group[-1][2], group[0][3], group[-1][4]
        needle = old[a:b]
        positions = [i for i in range(len(new) - len(needle) + 1) if new[i:i + len(needle)] == needle]
        if not needle or len(positions) != 1:
            raise ValueError(f'upstream installer change needs local adaptation: {name}')
        replacements.append((positions[0], positions[0] + len(needle), changed[c:d]))
    replacements.sort()
    if any(first[1] > second[0] for first, second in zip(replacements, replacements[1:])):
        raise ValueError(f'overlapping installer changes: {name}')
    for start, end, body in reversed(replacements):
        new[start:end] = body
    result = ''.join(new).encode()
    compile(result, name, 'exec')
    return result


def unpack(directory):
    ramdisk = (directory / 'initramfs.img').read_bytes()
    words = (directory / 'cmdline').read_text().split()
    digests = [word.split('=', 1)[1] for word in words if word.startswith('erhai.initrd_sha256=')]
    if digests != [hashlib.sha256(ramdisk).hexdigest()]:
        raise ValueError('upstream installer ramdisk checksum differs')
    entries = read_newc(lzma.decompress(ramdisk))
    meta, release = (json.loads(regular(entries, name)) for name in (META, RELEASE))
    version = regular(entries, SOURCE + 'VERSION').decode().strip()
    if not re.fullmatch(r'\d+\.\d+\.\d+', version) or meta['version'] != version or release['version'] != version or \
            meta['url'] != UPSTREAM + f'v{version}/installer.img' or release['assets'] != UPSTREAM + f'v{version}':
        raise ValueError('upstream installer release metadata differs')
    for name, field in (('Image', 'kernel_sha256'), ('erhai.dtb', 'dtb_sha256')):
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != meta[field]:
            raise ValueError(f'upstream installer metadata differs: {name}')
    return entries, meta, words


def adapt(reference, staged, version, root=Path('/'), sums=None):
    """Adapt verified stock STAGED using running local changes from stock REFERENCE."""
    reference, staged, root = Path(reference), Path(staged), Path(root)
    old, old_meta, old_words = unpack(reference)
    target, meta, words = unpack(staged)
    command = [word for word in words if not word.startswith('erhai.initrd_sha256=')]
    old_command = [word for word in old_words if not word.startswith('erhai.initrd_sha256=')]
    if command != old_command or 'rdinit=/init' not in command or 'erhai.installer=1' not in command:
        raise ValueError('upstream installer boot command changed')
    running = json.loads((root / META).read_text())
    if meta['version'] != version or running['version'] != old_meta['version'] or \
            (root / (SOURCE + 'VERSION')).read_text().strip() != old_meta['version'] or \
            json.loads((root / RELEASE).read_text())['version'] != old_meta['version'] or \
            any(running[key] != old_meta[key] for key in ('url', 'kernel_sha256', 'dtb_sha256', 'kernel_release')):
        raise ValueError('reference does not match the running installer')
    embedded = {}
    for line in regular(target, 'opt/erhai/prebuilt.sha256').decode('ascii').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (\S+)', line)
        if not match or match[2] in embedded:
            raise ValueError('invalid embedded upstream checksums')
        embedded[match[2]] = match[1]
    required = {'erhai-prebuilt-' + name + '.tar.zst' for name in ('boot', 'host-tools', 'kernel', 'userland')}
    if not required <= embedded.keys() or \
            (sums is not None and embedded != {k: v for k, v in sums.items() if k != 'installer.img'}):
        raise ValueError('embedded upstream checksums differ from the release')
    for name in UNCHANGED:
        if regular(old, name) != regular(target, name):
            raise ValueError(f'upstream installer contract changed: {name}')
    for name in (*PATCHED, *INTERFACES):
        before, after = signatures(regular(old, name)), signatures(regular(target, name))
        if any(after.get(key) != value for key, value in before.items()):
            raise ValueError(f'upstream installer interface changed: {name}')
    replacements = {}
    for name in PATCHED:
        replacements[name] = apply_changes(regular(old, name), (root / name).read_bytes(), regular(target, name), name)
    for name in ADDED:
        if name in old or name in target:
            raise ValueError(f'upstream installer now owns local file: {name}')
        data = (root / name).read_bytes()
        compile(data, name, 'exec')
        replacements[name] = data
    replacements[UI] = (root / UI).read_bytes()
    if 'retain_initrd' not in command:
        command.append('retain_initrd')
    meta['cmdline'] = ' '.join(command)
    replacements[META] = (json.dumps(meta, indent=2) + '\n').encode()
    for name, body in replacements.items():
        if name in target:
            fields = target[name][0]
            regular(target, name)
            if fields[4] != 1:
                raise ValueError(f'cannot replace a hard-linked installer file: {name}')
        else:
            mode = (root / name).stat().st_mode
            if not stat.S_ISREG(mode):
                raise ValueError(f'local installer source is not regular: {name}')
            fields = [max(item[0][0] for item in target.values()) + 1, mode, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        target[name] = (fields, body)
    packed = lzma.compress(write_newc(target), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32)
    checked = read_newc(lzma.decompress(packed))
    if any(regular(checked, name) != body for name, body in replacements.items()):
        raise ValueError('repacked installer files differ')
    (staged / 'initramfs.img').write_bytes(packed)
    (staged / 'cmdline').write_text(' '.join(command + ['erhai.initrd_sha256=' + hashlib.sha256(packed).hexdigest()]) + '\n')
