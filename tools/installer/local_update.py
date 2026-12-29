# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read the signed installer package copied to the tablet's Data volume."""
import hashlib
import io
from pathlib import Path
import re
import runpy
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PUBLIC_KEY = bytes.fromhex('afe476f0eaca1b54db42bf356efb04c28fadf1840c23bce89a320219da015046')
NAMES = ('VERSION', 'PREBUILT-SHA256SUMS', 'installer.img', 'SIGNATURE')


def unpack(data, boot_bytes):
    """Verify the bounded, stored ZIP before returning its version and installer bytes."""
    if len(data) > boot_bytes + 4096:
        raise ValueError('local installer package is too large')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) != len(NAMES) or {entry.filename for entry in entries} != set(NAMES):
            raise ValueError('local installer package has unexpected members')
        if any(entry.compress_type != zipfile.ZIP_STORED or entry.flag_bits & 1 for entry in entries):
            raise ValueError('local installer package must contain unencrypted stored members')
        if sum(entry.file_size for entry in entries) > boot_bytes + 4096 or archive.getinfo('installer.img').file_size != boot_bytes:
            raise ValueError('local installer image has the wrong boot size')
        version, sums, image, signature = (archive.read(name) for name in NAMES)
    if not re.fullmatch(rb'\d+\.\d+\.\d+\n', version):
        raise ValueError('local installer package has an invalid version')
    Ed25519PublicKey.from_public_bytes(PUBLIC_KEY).verify(signature, version + sums)
    parse = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'build-support/tablet.py'))['parse_sha256sums']
    expected = parse(sums.decode('ascii')).get('installer.img')
    actual = hashlib.sha256(image).hexdigest()
    if expected != actual:
        raise ValueError('local installer image differs from signed PREBUILT-SHA256SUMS')
    return dict(version=version.decode('ascii').strip(), image=image, sha256=actual)
