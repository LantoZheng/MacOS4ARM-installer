#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""System release discovery retains the installer and refuses incompatible metadata."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tools/installer'))
import online_update as update


class SystemReleases(unittest.TestCase):
    def setUp(self):
        self.base = update.UPSTREAM + 'v1.0.1'
        self.entry = dict(tag_name='v1.0.1', assets=[dict(name=name, browser_download_url=self.base + '/' + name)
                                                  for name in sorted(update.REQUIRED)])
        self.manifest = dict(format=1, version='1.0.1', archives={
            role: dict(filename=name, sha256=hashlib.sha256(name.encode()).hexdigest())
            for role, name in update.ARCHIVES.items()})
        self.responses = {update.RELEASES_API: json.dumps([self.entry]).encode()}
        for name in ('apple.lock.toml', 'kernel-build.lock.toml'):
            self.responses[update.RAW + 'v1.0.1/pins/' + name] = (REPO / 'pins' / name).read_bytes()
        self.seal()
        self.asked = []

    def seal(self):
        data = json.dumps(self.manifest).encode()
        self.responses[self.base + '/prebuilt-manifest.json'] = data
        self.sums = ''.join(record['sha256'] + '  ' + record['filename'] + '\n'
                            for record in self.manifest['archives'].values())
        self.sums += hashlib.sha256(data).hexdigest() + '  prebuilt-manifest.json\n'
        self.responses[self.base + '/PREBUILT-SHA256SUMS'] = self.sums.encode()

    def discover(self, entries=None):
        if entries is not None:
            self.responses[update.RELEASES_API] = json.dumps(entries).encode()

        def open_(request, timeout):
            self.asked.append(request.full_url)
            self.assertEqual(timeout, 15)
            return io.BytesIO(self.responses[request.full_url])
        with mock.patch.object(update.urllib.request, 'urlopen', side_effect=open_):
            return update.latest_release()

    def future(self, files=()):
        self.base = update.UPSTREAM + 'v1.0.2'
        self.responses = {key.replace('v1.0.1', 'v1.0.2'): value.replace(b'v1.0.1', b'v1.0.2')
                          for key, value in self.responses.items()}
        self.manifest['version'] = '1.0.2'
        self.seal()
        self.compare_url = update.RELEASES_API.rsplit('/', 1)[0] + '/compare/v1.0.1...v1.0.2'
        self.comparison = dict(status='ahead', total_commits=1, files=list(files), commits=[dict(sha='a' * 40)])
        self.responses[self.compare_url] = json.dumps(self.comparison).encode()

    def test_newer_compatible_system_uses_one_compare_and_returns_revision(self):
        self.future([dict(filename='drivers/soc/gpu/driver.cpp')])
        result = self.discover()
        self.assertEqual((result['version'], result['revision']), ('1.0.2', 'a' * 12))
        self.assertEqual(self.asked.count(self.compare_url), 1)

    def test_assembly_file_changes_and_renames_require_installer_update(self):
        paths = [*update.ASSEMBLY_FILES, 'boards/erhai/modules.toml', 'boot/adt/erhai.py',
                 'boards/erhai/status-profile.json5', 'tools/build-support/normalize-bluetooth-codeless.py',
                 'drivers/soc/usb/host/tooling/k27/xhci-abi.py', 'image/macos_release.py']
        for path in paths:
            for field in ('filename', 'previous_filename'):
                with self.subTest(path=path, field=field):
                    self.future([{field: path}])
                    with self.assertRaisesRegex(ValueError, 'changes .*update the local installer'):
                        self.discover()

    def test_truncated_or_non_ahead_comparison_and_invalid_revision_are_rejected(self):
        for change in (dict(files=[dict(filename='CHANGELOG.md')] * 300), dict(status='diverged'),
                       dict(files=None), dict(total_commits=251), dict(commits=[]), dict(commits=[dict(sha='short')])):
            with self.subTest(change=change):
                self.future()
                self.comparison.update(change)
                self.responses[self.compare_url] = json.dumps(self.comparison).encode()
                with self.assertRaises(ValueError):
                    self.discover()

    def test_returns_verified_system_assets_without_fetching_installer(self):
        self.assertEqual(self.discover(), dict(version='1.0.1', assets=self.base, sums=self.sums))
        self.assertEqual(len(self.asked), 5)
        self.assertFalse(any(url.endswith('installer.img') for url in self.asked))

    def test_only_complete_official_stable_releases(self):
        draft, preview, incomplete, foreign = [copy.deepcopy(self.entry) for _ in range(4)]
        draft.update(tag_name='v3.0.0', draft=True)
        preview.update(tag_name='v2.0.0', prerelease=True)
        incomplete['assets'].pop()
        foreign['assets'][0]['browser_download_url'] = 'https://example.org/asset'
        self.assertIsNone(self.discover([draft, preview, incomplete, foreign]))
        self.assertEqual(len(self.asked), 1)

    def test_newest_complete_stable_release_is_selected(self):
        older = copy.deepcopy(self.entry)
        older['tag_name'] = 'v1.0.0'
        for asset in older['assets']:
            asset['browser_download_url'] = asset['browser_download_url'].replace('v1.0.1', 'v1.0.0')
        self.assertEqual(self.discover([older, self.entry])['version'], '1.0.1')

    def test_damaged_manifest_is_rejected(self):
        self.responses[self.base + '/prebuilt-manifest.json'] += b' '
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            self.discover()

    def test_changed_manifest_format_or_version_is_rejected(self):
        for key, value in (('format', 2), ('version', '1.0.0')):
            with self.subTest(key=key):
                original = self.manifest[key]
                self.manifest[key] = value
                self.seal()
                with self.assertRaisesRegex(ValueError, 'Unsupported'):
                    self.discover()
                self.manifest[key] = original

    def test_manifest_archive_name_or_digest_must_match_sums(self):
        original = self.manifest['archives']['boot'].copy()
        for key, value in (('filename', '../other.tar.zst'), ('sha256', 'f' * 64)):
            with self.subTest(key=key):
                self.manifest['archives']['boot'] = dict(original, **{key: value})
                data = json.dumps(self.manifest).encode()
                self.responses[self.base + '/prebuilt-manifest.json'] = data
                # Retain the archive sums while authenticating the modified manifest.
                lines = self.sums.splitlines()
                lines[-1] = hashlib.sha256(data).hexdigest() + '  prebuilt-manifest.json'
                self.responses[self.base + '/PREBUILT-SHA256SUMS'] = ('\n'.join(lines) + '\n').encode()
                with self.assertRaisesRegex(ValueError, 'differs from checksums'):
                    self.discover()

    def test_missing_or_duplicate_checksums_are_rejected(self):
        for sums in (self.sums.split('\n', 1)[1], self.sums + self.sums.splitlines()[0] + '\n'):
            self.responses[self.base + '/PREBUILT-SHA256SUMS'] = sums.encode()
            with self.assertRaises(ValueError):
                self.discover()

    def test_changed_apple_or_build_pins_require_local_installer_update(self):
        for name in ('apple.lock.toml', 'kernel-build.lock.toml'):
            with self.subTest(name=name):
                url = update.RAW + 'v1.0.1/pins/' + name
                saved = self.responses[url]
                self.responses[url] = b'changed = true\n'
                with self.assertRaisesRegex(ValueError, name + '; update the local installer'):
                    self.discover()
                self.responses[url] = saved

    def test_toml_line_endings_do_not_change_compatibility(self):
        for name in ('apple.lock.toml', 'kernel-build.lock.toml'):
            url = update.RAW + 'v1.0.1/pins/' + name
            self.responses[url] = self.responses[url].replace(b'\r\n', b'\n')
        self.assertEqual(self.discover()['version'], '1.0.1')


class InstallerReleases(unittest.TestCase):
    def test_only_stable_canonical_signed_packages_are_selected(self):
        def entry(version, **changes):
            result = dict(tag_name='v' + version, assets=[dict(name='MacOS4ARM.zip', size=123,
                browser_download_url=update.INSTALLER_ASSETS + 'v' + version + '/MacOS4ARM.zip')])
            result.update(changes)
            return result
        entries = [entry('1.0.2'), entry('2.0.0', draft=True), entry('3.0.0', prerelease=True),
                   entry('4.0.0', assets=[])]
        with mock.patch.object(update, 'read', return_value=json.dumps(entries).encode()) as read:
            self.assertEqual(update.latest_installer()['version'], '1.0.2')
            read.assert_called_once_with(update.INSTALLER_API)
        with mock.patch.object(update, 'read', return_value=b'[]'):
            self.assertIsNone(update.latest_installer())

    def test_confirmed_download_checks_signed_image_and_selected_version(self):
        import local_update
        from test_local_update import Package
        case = Package('test_signed_package')
        case.setUp()
        self.addCleanup(case.doCleanups)
        package = case.archive()
        selected = dict(version='1.2.3', size=len(package), url='https://release.example/MacOS4ARM.zip')
        def download(data=package, selection=selected, progress=lambda *args: None):
            with mock.patch.object(update.urllib.request, 'urlopen', return_value=io.BytesIO(data)):
                return update.download_installer(selection, len(case.image), progress)
        self.assertEqual(download()['image'], case.image)
        for data, message in ((package[:-1], 'incomplete'), (package+b'x', 'published size')):
            with self.assertRaisesRegex(ValueError, message):
                download(data)
        with self.assertRaisesRegex(ValueError, 'version differs'):
            download(selection=dict(selected, version='1.2.4'))
        with self.assertRaises(InterruptedError):
            download(progress=lambda *args: False)
        from cryptography.exceptions import InvalidSignature
        with self.assertRaises(InvalidSignature):
            download(case.archive({'SIGNATURE': bytes(64)}))
        with mock.patch.object(update.urllib.request, 'urlopen') as open_url:
            with self.assertRaisesRegex(ValueError, 'partition limit'):
                update.download_installer(dict(selected, size=len(case.image)+4097), len(case.image), lambda *args: None)
            open_url.assert_not_called()


if __name__ == '__main__':
    unittest.main()
