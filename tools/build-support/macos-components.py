#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build the independent userland components with Xcode on a macOS host."""
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tomllib

SUPPORT = Path(__file__).resolve().parent
PROJECT = SUPPORT.parents[1]


def build(work):
    sdk = Path(os.environ['SDK'])
    pin = tomllib.loads((PROJECT / 'pins/kernel-build.lock.toml').read_text())['mac_sdk']
    if hashlib.sha256((sdk / 'SDKSettings.json').read_bytes()).hexdigest() != pin['settings_sha256']:
        raise SystemExit(f"Expected {pin['directory']}, got {sdk}")

    wifi = runpy.run_path(str(SUPPORT / 'wifi.py'))
    rotate = runpy.run_path(str(SUPPORT / 'rotate.py'))
    cc = os.environ['CC']
    wifi['compile_services'](work / 'wifi', sdk, cc)
    root = work / 'wifi/install'
    for name in wifi['BIN']:
        verify(root / 'usr/local/libexec' / name, 'arm64')
    for path, mode in wifi['install_entries'](root):
        if 'Firmware' not in path.parts and not path.is_file():
            raise FileNotFoundError(path)

    agent = work / 'rotate'
    agent.mkdir()
    subprocess.run([sys.executable, rotate['SENSORS'] / 'board-header.py', wifi['board']()['TOML'],
                    agent / 'ErhaiSensorsBoard.h'], check=True)
    rotate['compile_agent'](agent, sdk, [cc], os.environ['LD'], os.environ['SIGNER'])
    verify(agent / rotate['NAME'], 'arm64e')
    for (target, mode), src in zip(rotate['install_entries'](agent / 'install'),
                                   (agent / rotate['NAME'], rotate['AUTO'] / 'daemon' / rotate['JOB']), strict=True):
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        target.chmod(mode)

    for name in ('osk', 'video-service'):
        module = runpy.run_path(str(PROJECT / 'userland' / name / 'build.py'))
        folder = work / name
        folder.mkdir()
        module['build'](folder)
        if name == 'osk':
            verify(folder / 'install/usr/local/libexec/erhai-osk', 'arm64e')
        bundle = folder / 'install' / (module['APP'] if name == 'osk' else module['BUNDLE'])
        verify(bundle / 'Contents/MacOS' / module['NAME'], 'arm64e')
    for plist in work.glob('*/install/**/*.plist'):
        subprocess.run(['plutil', '-lint', plist], check=True)


def verify(binary, arch):
    subprocess.run(['lipo', binary, '-verify_arch', arch], check=True)
    subprocess.run(['codesign', '--verify', '--verbose', binary], check=True)


if __name__ == '__main__':
    build(Path(sys.argv[1]).resolve())
