# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Select compatible upstream system assets while retaining the local installer."""
import hashlib
import json
from pathlib import Path
import re
import tomllib
import urllib.request

REPO = Path(__file__).resolve().parents[2]
UPSTREAM = 'https://github.com/yzddmr6/onepluspad-2pro-macos/releases/download/'
# Compare from the upstream release we merged, not the fork's own release number.
UPSTREAM_BASE = '1.1.0'
RAW = 'https://raw.githubusercontent.com/yzddmr6/onepluspad-2pro-macos/'
RELEASES_API = 'https://api.github.com/repos/yzddmr6/onepluspad-2pro-macos/releases'
ARCHIVES = {role: f'erhai-prebuilt-{name}.tar.zst' for role, name in
            (('boot', 'boot'), ('kernel', 'kernel'), ('userland', 'userland'), ('host_tools', 'host-tools'))}
REQUIRED = {'PREBUILT-SHA256SUMS', 'prebuilt-manifest.json', *ARCHIVES.values()}
# System assembly runs the retained sources and board inputs packaged by tools/installer-build.
ASSEMBLY_DIRS = ('boards/erhai/', 'boot/adt/', 'tools/build-support/', 'image/', 'firmware/vendor/erhai/',
                 'drivers/soc/usb/host/tooling/k27/')
ASSEMBLY_FILES = {
    'tools/board.py', 'tools/build', 'tools/boot-build-kc.py', 'tools/boot-hook.py', 'tools/boot-build-diagnostics.py',
    'pins/firmware.lock.toml', 'kernel/config/desktop-kc-keep.txt', 'tools/project_identity.py',
    'userland/firmware-loader/org.unixnu.adreno-firmware.plist', 'drivers/board/erhai/gpu/StockFirmware.h',
    'drivers/soc/sensors/make-erhai-sensor-pack.py', 'drivers/soc/bluetooth/Sm8750Bluetooth.json',
}


def read(url):
    request = urllib.request.Request(url, headers={'Accept': 'application/vnd.github+json',
                                                 'User-Agent': 'MacOS4ARM-installer'})
    # Linux TCP sends SYN at 0, 1, 3 and 7 seconds before the next attempt at 15.
    with urllib.request.urlopen(request, timeout=15) as response:
        return response.read()


def latest_release(releases_url=RELEASES_API):
    """Return the newest complete stable system release, after validating compatibility in RAM."""
    entries = json.loads(read(releases_url))
    candidates = []
    for entry in entries:
        if entry.get('draft') or entry.get('prerelease'):
            continue
        tag = entry.get('tag_name', '')
        match = re.fullmatch(r'v(\d+)\.(\d+)\.(\d+)', tag)
        if not match:
            continue
        assets = {asset.get('name'): asset.get('browser_download_url') for asset in entry.get('assets', [])}
        base = UPSTREAM + tag
        if all(assets.get(name) == base + '/' + name for name in REQUIRED):
            candidates.append((tuple(map(int, match.groups())), base, tag))
    if not candidates:
        return None
    numbers, base, tag = max(candidates)
    version = '.'.join(map(str, numbers))
    sums = read(base + '/PREBUILT-SHA256SUMS').decode('utf-8')
    digests = {}
    for line in sums.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r'([0-9a-f]{64}) [ *](\S+)', line.strip())
        if not match or match[2] in digests:
            raise ValueError('Invalid upstream PREBUILT-SHA256SUMS')
        digests[match[2]] = match[1]
    names = {'prebuilt-manifest.json', *ARCHIVES.values()}
    if not names <= digests.keys():
        raise ValueError('Upstream checksums omit required system assets')
    data = read(base + '/prebuilt-manifest.json')
    if hashlib.sha256(data).hexdigest() != digests['prebuilt-manifest.json']:
        raise ValueError('Upstream manifest SHA-256 differs')
    manifest = json.loads(data)
    archives = manifest.get('archives', {})
    if manifest.get('format') != 1 or manifest.get('version') != version or set(archives) != set(ARCHIVES):
        raise ValueError('Unsupported upstream system manifest')
    for role, name in ARCHIVES.items():
        record = archives[role]
        if record.get('filename') != name or record.get('sha256') != digests[name]:
            raise ValueError(f'Upstream manifest differs from checksums for {name}')
    for name in ('apple.lock.toml', 'kernel-build.lock.toml'):
        target = tomllib.loads(read(RAW + tag + '/pins/' + name).decode('utf-8'))
        local = tomllib.loads((REPO / 'pins' / name).read_text(encoding='utf-8'))
        if target != local:
            raise ValueError(f'{version} changes {name}; update the local installer first')
    result = dict(version=version, assets=base, sums=sums)
    if numbers > tuple(map(int, UPSTREAM_BASE.split('.'))):
        url = RELEASES_API.rsplit('/', 1)[0] + f'/compare/v{UPSTREAM_BASE}...{tag}'
        comparison = json.loads(read(url))
        files, commits = comparison.get('files'), comparison.get('commits')
        if (comparison.get('status') != 'ahead' or not isinstance(files, list) or len(files) >= 300 or
                not commits or comparison.get('total_commits') != len(commits)):
            raise ValueError('Incomplete upstream comparison; update the local installer first')
        for record in files:
            for path in (record.get('filename', ''), record.get('previous_filename', '')):
                if path in ASSEMBLY_FILES or path.startswith(ASSEMBLY_DIRS):
                    raise ValueError(f'{version} changes {path}; update the local installer first')
        revision = commits[-1].get('sha', '')
        if not re.fullmatch(r'[0-9a-f]{40}', revision):
            raise ValueError('Invalid upstream comparison revision')
        result['revision'] = revision[:12]
    return result


INSTALLER_API = 'https://api.github.com/repos/LantoZheng/MacOS4ARM-installer/releases'
INSTALLER_ASSETS = 'https://github.com/LantoZheng/MacOS4ARM-installer/releases/download/'


def latest_installer():
    """Select the newest public, stable signed installer package without fetching it."""
    candidates = []
    for entry in json.loads(read(INSTALLER_API)):
        tag = entry.get('tag_name', '')
        match = re.fullmatch(r'v(\d+)\.(\d+)\.(\d+)', tag)
        if entry.get('draft') or entry.get('prerelease') or not match:
            continue
        url = INSTALLER_ASSETS + tag + '/MacOS4ARM.zip'
        for asset in entry.get('assets', []):
            size = asset.get('size')
            if asset.get('name') == 'MacOS4ARM.zip' and asset.get('browser_download_url') == url and \
                    isinstance(size, int) and size > 0:
                numbers = tuple(map(int, match.groups()))
                candidates.append((numbers, dict(version='.'.join(map(str, numbers)), url=url, size=size)))
    return max(candidates, key=lambda item: item[0])[1] if candidates else None


def download_installer(release, boot_bytes, progress):
    """Read the bounded package in RAM and verify its signature before returning an image."""
    import local_update
    size = release['size']
    if size > boot_bytes + 4096:
        raise ValueError('Online installer package exceeds the boot partition limit')
    request = urllib.request.Request(release['url'], headers={'User-Agent': 'MacOS4ARM-installer'})
    # Use the same release connection timeout as read().
    with urllib.request.urlopen(request, timeout=15) as response:
        data = bytearray()
        while True:
            part = response.read(min(1 << 20, size + 1 - len(data)))
            if not part:
                break
            data.extend(part)
            if len(data) > size:
                raise ValueError('Online installer package exceeds its published size')
            if progress('download', len(data), size) is False:
                raise InterruptedError('Installer download cancelled')
    if len(data) != size:
        raise ValueError('Online installer package is incomplete')
    result = local_update.unpack(bytes(data), boot_bytes)
    if result['version'] != release['version']:
        raise ValueError('Signed installer version differs from the selected release')
    return result
