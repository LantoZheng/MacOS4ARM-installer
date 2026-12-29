#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The HTTP proxy typed on the Wi-Fi screen: the server's checks of it, and every request of the session through it
(erhai-net's clock, the release's assets, Apple's members and FCS key). A network that fails while Apple's FCS key or a
release asset is fetched, and the environment's own image among those."""
import errno
import gzip
import hashlib
import http.client
import http.server
import importlib.machinery
import importlib.util
import io
import json
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tools/installer'))
import setup_server as setup  # noqa: E402

PROXY_VARIABLES = ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY', 'no_proxy',
                   'NO_PROXY')
# erhai-self-image as the tablet runs it, with its two inputs from the tablet's files read from the test's.
SELF_IMAGE = '''
import pathlib, runpy, sys
files = {'/etc/erhai-installer.json': sys.argv[1], '/proc/cmdline': sys.argv[2]}
read = pathlib.Path.read_text
pathlib.Path.read_text = lambda self, *a, **k: read(pathlib.Path(files.get(str(self), self)), *a, **k)
read_bytes = pathlib.Path.read_bytes
meta_path = sys.argv[1]
pathlib.Path.read_bytes = lambda self: read_bytes(pathlib.Path(meta_path).parent / 'retained' if str(self) == '/sys/firmware/initrd' else self)
sys.argv = sys.argv[3:]
runpy.run_path(sys.argv[0], run_name='__main__')
'''


ASSEMBLY = runpy.run_path(str(REPO / 'tools/build-support/tablet.py'))
HOOK = runpy.run_path(str(REPO / 'tools/boot-hook.py'))
FCS_METADATA = {'com.apple.wkms.fcs-key-url': b'https://wkms-public.apple.com/fcs-keys/key'}


class Proxy(threading.Thread):
    """An HTTP proxy that keeps the first line of each request and refuses it."""

    def __init__(self):
        super().__init__(daemon=True)
        self.socket = socket.create_server(('127.0.0.1', 0))
        self.port = self.socket.getsockname()[1]
        self.lines = []

    def run(self):
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            with connection, connection.makefile('rb') as stream:
                lines = iter(stream.readline, b'')
                first = next(lines, b'').decode().strip()
                if not first:
                    continue
                self.lines.append(first)
                for line in lines:
                    if line in (b'\r\n', b'\n'):
                        break
                connection.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')

    def stop(self):
        # Closing alone leaves accept() blocked on a descriptor number the next test's socket may take over:
        # shutdown wakes it, and the join keeps this proxy from accepting that socket's connections.
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError as error:
            if error.errno != errno.ENOTCONN:
                raise
        self.socket.close()
        self.join()


def erhai_net():
    loader = importlib.machinery.SourceFileLoader('erhai_net', str(REPO / 'boot/installer/erhai-net'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader('erhai_net', loader))
    loader.exec_module(module)
    return module


class DecryptionKey(unittest.TestCase):
    """fcs_key_pem over a network that ANSWERS as listed: an exception, or the key's bytes."""

    def setUp(self):
        self.get = runpy.run_path(str(REPO / 'tools/apple_aea.py'))['fcs_key_pem']
        sleep = mock.patch.object(self.get.__globals__['time'], 'sleep')
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)

    def opener(self, answers):
        self.asked = []

        def open_(request, timeout):
            self.asked.append(request.full_url)
            answer = answers[min(len(self.asked), len(answers)) - 1]
            if isinstance(answer, Exception):
                raise answer
            reply = io.BytesIO(answer)
            reply.geturl = lambda: request.full_url
            return reply
        return open_

    def test_a_lost_connection_is_tried_again(self):
        lost = [http.client.RemoteDisconnected('Remote end closed connection without response'),
                urllib.error.URLError(ConnectionResetError(104, 'Connection reset by peer')),
                http.client.IncompleteRead(b'-----')]
        self.assertEqual(self.get(FCS_METADATA, self.opener([*lost, b'PEM'])), b'PEM')
        self.assertEqual((len(self.asked), self.sleep.call_count), (4, 3))

    def test_the_error_names_the_server_and_what_is_missing(self):
        lost = http.client.RemoteDisconnected('Remote end closed connection without response')
        with self.assertRaises(OSError) as caught:
            self.get(FCS_METADATA, self.opener([lost]))
        self.assertGreater(len(self.asked), 1)
        # setup_server.fail shows the first 300 characters.
        for part in ('decryption key', 'wkms-public.apple.com', 'closed connection', 'image itself is kept', 'try again'):
            self.assertIn(part, str(caught.exception)[:300])

    def test_a_refusal_is_not_repeated(self):
        refused = urllib.error.HTTPError('https://wkms-public.apple.com/', 404, 'Not Found', {}, None)
        with self.assertRaises(OSError):
            self.get(FCS_METADATA, self.opener([refused]))
        self.assertEqual(len(self.asked), 1)


class Asset(http.server.BaseHTTPRequestHandler):
    """A release asset, over server.answers connections that close after server.each bytes."""

    def do_GET(self):
        server, at = self.server, 0
        end = len(server.content)
        if (asked := self.headers.get('Range')) and server.ranges:
            at, last = map(int, asked.removeprefix('bytes=').split('-'))
            end = min(end, last + 1)
        server.asked.append(at)
        time.sleep(server.silent)
        if len(server.asked) > server.answers:
            self.send_error(503)
            return
        if server.refuse or at >= len(server.content):
            self.send_error(server.refuse or 416)
            return
        self.send_response(206 if server.ranges else 200)
        if server.sized:
            self.send_header('Content-Length', str(end - at))
        else:
            self.close_connection = True
        if server.ranges:
            self.send_header('Content-Range', f'bytes {at}-{end - 1}/{len(server.content)}')
        self.end_headers()
        self.wfile.write(server.content[at:min(end, at + server.each)])

    def log_message(self, *args):
        pass


class ReleaseAssets(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Asset)
        self.server.content, self.server.each, self.server.ranges, self.server.sized = os.urandom(1 << 20), 1 << 30, True, True
        self.server.refuse, self.server.asked, self.server.silent, self.server.answers = None, [], 0, 1 << 30
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f'http://127.0.0.1:{self.server.server_port}/asset'
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.aea = ASSEMBLY['_fetch_inputs']()['apple_aea']
        sleep = mock.patch.object(self.aea, 'time', mock.Mock())
        sleep.start()
        self.addCleanup(sleep.stop)

    def get(self):
        self.signs = []
        self.progress = ASSEMBLY['Progress'](lambda *a: self.signs.append(a), 'download', 1 << 30)
        return ASSEMBLY['_get'](self.url, self.dir / 'asset', self.progress,
                                hashlib.sha256(self.server.content).hexdigest())

    def fetched(self, asked):
        self.assertEqual(self.get().read_bytes(), self.server.content)
        self.assertEqual(self.server.asked, asked)
        self.assertEqual(self.progress.done, len(self.server.content))
        self.assertEqual([p.name for p in self.dir.iterdir()], ['asset'])

    def test_interrupted_asset_is_left_for_resume(self):
        progress = ASSEMBLY['Progress'](lambda *args: False, 'download', len(self.server.content))
        with self.assertRaises(InterruptedError):
            ASSEMBLY['_get'](self.url, self.dir / 'asset', progress)
        self.assertFalse((self.dir / 'asset').exists())
        self.assertTrue((self.dir / 'asset.part').exists())
        self.assertEqual(self.get().read_bytes(), self.server.content)

    def test_a_closed_connection_is_taken_up_where_it_stopped(self):
        self.server.each = 300 << 10
        self.fetched([0, 300 << 10, 600 << 10, 900 << 10])

    def test_a_large_file_comes_over_several_connections(self):
        piece = ASSEMBLY['PIECE']
        self.server.content, self.server.each = os.urandom(12 * piece + 5), piece - 1   # and each is lost once
        self.assertEqual(self.get().read_bytes(), self.server.content)
        self.assertEqual(sorted(self.server.asked), sorted(n * piece + lost for n in range(13) for lost in (0, piece - 1) if n < 12 or not lost))
        self.assertEqual(self.progress.done, len(self.server.content))

    def test_a_connection_that_always_closes_soon_still_gets_there(self):
        self.server.each = (1 << 20) // (3 * self.aea.RETRIES)
        self.assertEqual(self.get().read_bytes(), self.server.content)

    def test_a_later_attempt_takes_up_what_an_earlier_one_left(self):
        (self.dir / 'asset.part').write_bytes(self.server.content[:4096])
        self.fetched([4096])
        # Stopped between the last byte and the check.
        (self.dir / 'asset').rename(self.dir / 'asset.part')
        self.server.asked.clear()
        self.fetched([1 << 20])

    def test_a_server_without_ranges_sends_it_again(self):
        self.server.ranges = False
        (self.dir / 'asset.part').write_bytes(self.server.content[:4096])
        self.fetched([0])

    def test_a_server_without_length_delivers_the_file(self):
        errors = []
        previous = threading.excepthook
        threading.excepthook = errors.append
        self.addCleanup(setattr, threading, 'excepthook', previous)
        self.server.ranges = self.server.sized = False
        self.fetched([0])
        self.assertEqual(errors, [])

    def test_a_part_of_another_file_is_fetched_whole(self):
        (self.dir / 'asset.part').write_bytes(bytes(4096))
        self.fetched([4096, 0])

    def test_what_does_not_match_is_not_kept(self):
        with mock.patch.object(hashlib, 'sha256', return_value=mock.Mock(hexdigest=lambda: 'other')), \
                self.assertRaisesRegex(ValueError, 'expected other'):
            self.get()
        self.assertEqual((self.server.asked, list(self.dir.iterdir())), ([0], []))

    def test_what_arrived_before_the_server_was_gone_is_kept(self):
        self.server.each, self.server.answers = 300 << 10, 2
        with self.assertRaisesRegex(OSError, 'Service Unavailable.*goes on after 1 MiB'):
            self.get()
        self.assertEqual((self.dir / 'asset.part').read_bytes(), self.server.content[:600 << 10])

    def test_the_error_says_what_is_missing_and_that_the_rest_is_kept(self):
        self.server.shutdown()
        self.server.server_close()
        (self.dir / 'asset.part').write_bytes(self.server.content[:4096])
        with self.assertRaisesRegex(OSError, 'asset: the download keeps failing .*refused.*try again.*goes on after 0 MiB'):
            self.get()
        self.assertEqual((self.dir / 'asset.part').stat().st_size, 4096)

    def test_a_server_that_says_nothing_yet_does_not_look_like_a_hang(self):
        self.server.silent = 2.5
        self.fetched([0])
        self.assertGreater(len(self.signs), 3)

    def test_a_refusal_is_not_repeated(self):
        self.server.refuse = 404
        with self.assertRaisesRegex(OSError, 'Not Found'):
            self.get()
        self.assertEqual(self.server.asked, [0])

    @unittest.skipUnless(os.path.exists('/dev/full'), 'needs /dev/full')
    def test_a_full_disk_is_reported_as_such(self):
        (self.dir / 'asset.part').symlink_to('/dev/full')
        with self.assertRaisesRegex(RuntimeError, 'asset: .*No space left'):
            self.get()
        self.assertEqual(self.server.asked, [0])


class TabletReleases(unittest.TestCase):
    def test_only_complete_stable_releases(self):
        assets = [dict(name=n, browser_download_url='https://example.org/' + n)
                  for n in ('installer.img', 'PREBUILT-SHA256SUMS')]
        entries = [dict(tag_name='v2.0.0', draft=True, assets=assets), dict(tag_name='v1.3.0', assets=assets[:1]),
                   dict(tag_name='v1.2.0', prerelease=True, assets=assets), dict(tag_name='v1.1.0', assets=assets),
                   dict(tag_name='v1.0.0', assets=assets)]
        with mock.patch.object(urllib.request, 'urlopen', return_value=io.BytesIO(json.dumps(entries).encode())):
            self.assertEqual(setup.tablet.latest_release()['version'], '1.1.0')

    def test_incompatible_or_damaged_download_never_opens_esp(self):
        import online_update
        app = mock.Mock(spec=setup.tablet.TabletInstaller)
        app.own_env.return_value = (dict(version='1.0.0', url='base/installer.img'), 'directory')
        app.target_release = dict(version='1.1.0', image_url='new/installer.img', sums_url='new/PREBUILT-SHA256SUMS')
        app.fb = mock.Mock()
        app.fb.variable.return_value = '4'
        app.channel, app.events = mock.Mock(), setup.tablet.Events()
        app.stage_online = lambda staged, own: setup.tablet.TabletInstaller.stage_online(app, staged, own)

        def download(url, path, progress, check):
            if url.endswith('SUMS'):
                path.write_text(hashlib.sha256(b'good').hexdigest() + '  installer.img\n')
            else:
                path.write_bytes(b'bad!' if url == damaged else b'good')
            check(path)

        app.assembly.return_value = dict(ASSEMBLY, download=download)
        for damaged in ('base/installer.img', 'new/installer.img', None):
            with self.subTest(damaged=damaged), tempfile.TemporaryDirectory() as folder, \
                    mock.patch.object(online_update, 'adapt', side_effect=ValueError('incompatible')) as adapt:
                app.work = Path(folder)
                with self.assertRaisesRegex(ValueError, 'SHA-256' if damaged else 'incompatible'):
                    setup.tablet.TabletInstaller.update_installer(app)
                self.assertEqual(adapt.call_count, int(not damaged))
                app.esp.assert_not_called()

    def test_usb_seed_runs_the_same_self_image_check(self):
        app = mock.Mock(spec=setup.tablet.TabletInstaller)
        app.own_env.return_value = (dict(url='unused'), 'environment')
        app.fb, app.channel = mock.Mock(), mock.Mock()
        app.fb.variable.return_value = '4'
        with tempfile.TemporaryDirectory() as folder:
            app.work = Path(folder)
            image = app.work / 'installer.img'
            image.write_bytes(b'seed')
            app.channel.run.side_effect = ValueError('damaged seed')
            with self.assertRaisesRegex(ValueError, 'damaged seed'):
                setup.tablet.TabletInstaller.prepare_env(app, False)
            self.assertIn('erhai-self-image', app.channel.run.call_args.args[0])
            self.assertNotIn('--any', app.channel.run.call_args.args[0])


class SelfImage(unittest.TestCase):
    """The environment knows its own files, on the ESP and in the release's image."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.files = {'Image': b'kernel' * 999, 'initramfs.img': b'initramfs' * 999, 'erhai.dtb': b'dtb' * 999}
        digest = {name: hashlib.sha256(data).hexdigest() for name, data in self.files.items()}
        self.line = 'rdinit=/init erhai.initrd_sha256=' + digest['initramfs.img']
        self.image = self.dir / 'installer.img'
        self.image.write_bytes(HOOK['write_v2_boot'](gzip.compress(self.files['Image']), self.files['initramfs.img'],
                                                     self.files['erhai.dtb'], self.line.encode(), 0, (0, 0, 0, 0)))
        (self.dir / 'meta.json').write_text(json.dumps(dict(kernel_sha256=digest['Image'], dtb_sha256=digest['erhai.dtb'])))
        (self.dir / 'cmdline').write_text('androidboot.mode=normal ' + self.line + '\n')

    def run_tool(self, *args):
        return subprocess.run([sys.executable, '-c', SELF_IMAGE, self.dir / 'meta.json', self.dir / 'cmdline',
                               REPO / 'boot/installer/erhai-self-image', *args], capture_output=True, text=True)

    def test_files_from_its_image_are_the_ones_it_knows(self):
        env = self.dir / 'env'
        self.assertEqual(self.run_tool(env).returncode, 1)
        self.assertEqual(self.run_tool(env, '--from', self.image).returncode, 0)
        self.assertEqual({p.name: p.read_bytes() for p in env.iterdir()},
                         {**self.files, 'cmdline': self.line.encode() + b'\n'})
        self.assertEqual(self.run_tool(env).returncode, 0)
        for name in (*self.files, 'cmdline'):
            with self.subTest(damaged=name):
                whole = (env / name).read_bytes()
                (env / name).write_bytes(whole[:-9])
                self.assertEqual(self.run_tool(env).returncode, 1)
                (env / name).write_bytes(whole)

    def test_another_versions_image_is_refused(self):
        data = bytearray(self.image.read_bytes())
        data[data.index(b'dtbdtb')] ^= 1
        self.image.write_bytes(data)
        result = self.run_tool(self.dir / 'env', '--from', self.image)
        self.assertIn('erhai.dtb differs from the running environment', result.stderr)
        self.assertFalse((self.dir / 'env').exists())

    def retained(self):
        meta = self.dir / 'meta.json'
        meta.write_text(json.dumps(dict(json.loads(meta.read_text()), cmdline='rdinit=/init retain_initrd')))
        (self.dir / 'cmdline').write_text('androidboot.mode=normal retain_initrd ' + self.line)
        (self.dir / 'retained').write_bytes(self.files['initramfs.img'])
        self.image.write_bytes(HOOK['write_v2_boot'](gzip.compress(self.files['Image']), b'upstream ramdisk',
                              self.files['erhai.dtb'], b'upstream=arguments', 0, (0, 0, 0, 0)))

    def test_retained_environment_uses_only_upstream_kernel_and_dtb(self):
        self.retained()
        env = self.dir / 'env'
        result = self.run_tool(env, '--from', self.image)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((env / 'initramfs.img').read_bytes(), self.files['initramfs.img'])
        self.assertEqual((env / 'cmdline').read_text(), self.line.replace('rdinit=/init', 'rdinit=/init retain_initrd') + '\n')
        self.assertEqual(self.run_tool(env).returncode, 0)

    def test_retained_environment_refuses_missing_or_damaged_initrd(self):
        self.retained()
        for content in (None, b'damaged'):
            with self.subTest(content=content):
                retained = self.dir / 'retained'
                retained.unlink(missing_ok=True)
                if content is not None:
                    retained.write_bytes(content)
                result = self.run_tool(self.dir / 'env', '--from', self.image)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.dir / 'env').exists())

    def test_retained_environment_still_checks_kernel_and_dtb(self):
        self.retained()
        for name in ('Image', 'erhai.dtb'):
            with self.subTest(name=name):
                parts = dict(self.files, **{name: b'wrong'})
                self.image.write_bytes(HOOK['write_v2_boot'](gzip.compress(parts['Image']), b'upstream',
                                      parts['erhai.dtb'], b'upstream=arguments', 0, (0, 0, 0, 0)))
                result = self.run_tool(self.dir / 'env', '--from', self.image)
                self.assertIn(name + ' differs', result.stderr)
                self.assertFalse((self.dir / 'env').exists())

    def test_retained_environment_requires_local_command_line(self):
        self.retained()
        (self.dir / 'cmdline').write_text(self.line)
        result = self.run_tool(self.dir / 'env', '--from', self.image)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.dir / 'env').exists())

    def test_any_unpacks_another_release_and_checks_initrd_sha256(self):
        env = self.dir / 'other'
        result = subprocess.run([sys.executable, REPO / 'boot/installer/erhai-self-image', env, '--from', self.image, '--any'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({p.name: p.read_bytes() for p in env.iterdir()},
                         {**self.files, 'cmdline': self.line.encode() + b'\n'})
        # Tampered initramfs breaks erhai.initrd_sha256 check.
        bad = self.dir / 'bad.img'
        raw = bytearray(self.image.read_bytes())
        raw[raw.index(b'initrd')] ^= 1
        bad.write_bytes(raw)
        rejected = subprocess.run([sys.executable, REPO / 'boot/installer/erhai-self-image', self.dir / 'bad-out', '--from', bad, '--any'],
                                  capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn('erhai.initrd_sha256', rejected.stderr)
        self.assertFalse((self.dir / 'bad-out').exists())


class SessionProxy(unittest.TestCase):
    def setUp(self):
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for name in PROXY_VARIABLES:
            os.environ.pop(name, None)
        self.addCleanup(urllib.request.install_opener, None)
        self.proxy = Proxy()
        self.proxy.start()
        self.addCleanup(self.proxy.stop)
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ['rm', '-rf', str(self.dir)])
        self.calls = self.dir / 'calls'
        net = self.dir / 'erhai-net'
        net.write_text(f'#!/bin/sh\necho "$@" >>{self.calls}\n[ "$3" = no-dns ] && {{ echo dns; exit 1; }}\nexit 0\n')
        net.chmod(0o755)
        self.sent = []
        self.server = setup.Server(self.sent.append, net=str(net), release={}, reboot=lambda action: None,
                                   installer_options={}, mark=lambda: None)
        self.server.confirm = lambda: dict(screen='confirm')

    def join(self, proxy, ssid='home', psk='secret'):
        self.server.handle(dict(action='wifi_connect', ssid=ssid, psk=psk, proxy=proxy))
        message = json.loads(self.sent[-1])
        return message.get('error') or message['screen']

    def test_every_request_of_the_session_goes_through_the_proxy(self):
        # A request before the proxy is typed leaves urllib an opener without one.
        page = self.dir / 'page'
        page.write_text('')
        urllib.request.urlopen(page.as_uri()).close()
        self.assertEqual(self.join(f'http://127.0.0.1:{self.proxy.port}'), 'confirm')

        erhai_net().set_clock()
        aea = ASSEMBLY['_fetch_inputs']()['apple_aea']
        with mock.patch.object(aea, 'RETRIES', 1), self.assertRaises(OSError):
            ASSEMBLY['_get']('https://release.example/installer.img', self.dir / 'installer.img',
                             ASSEMBLY['Progress'](None, 'download', 1))
        with self.assertRaises(OSError):
            runpy.run_path(str(REPO / 'tools/fetch-inputs.py'))['request']('https://updates.cdn-apple.com/r.ipsw', 0, 1)
        fcs_key_pem = runpy.run_path(str(REPO / 'tools/apple_aea.py'))['fcs_key_pem']
        with mock.patch.dict(fcs_key_pem.__globals__, RETRIES=1), self.assertRaises(OSError):
            fcs_key_pem(FCS_METADATA)

        self.assertEqual([line.split()[:2] for line in self.proxy.lines], [
            ['HEAD', 'http://captive.apple.com/hotspot-detect.html'], ['CONNECT', 'release.example:443'],
            ['CONNECT', 'updates.cdn-apple.com:443'], ['CONNECT', 'wkms-public.apple.com:443']])

    def test_the_clock_counts_the_age_of_a_cached_answer(self):
        reply = mock.MagicMock(headers={'Date': 'Thu, 24 Dec 2026 03:38:31 GMT', 'Age': '40291'})
        reply.__enter__.return_value = reply
        with mock.patch('urllib.request.urlopen', return_value=reply), mock.patch('time.clock_settime') as settime, \
                mock.patch('time.time', return_value=0):
            erhai_net().set_clock()
        settime.assert_called_once_with(time.CLOCK_REALTIME, 1798123802)

    def test_an_empty_field_takes_the_proxy_away(self):
        self.assertEqual(self.join(f'127.0.0.1:{self.proxy.port}'), 'confirm')
        self.assertEqual(os.environ.get('https_proxy'), f'http://127.0.0.1:{self.proxy.port}')
        self.assertEqual(self.join(''), 'confirm')
        self.assertFalse(set(PROXY_VARIABLES) & set(os.environ))

    def test_a_proxy_not_host_and_port_is_refused_before_joining(self):
        for typed in ('192.168.1.2', '192.168.1.2:0', '192.168.1.2:65536', 'socks5://192.168.1.2:1080',
                      'http://192.168.1.2:7890/', 'proxy lan:8080'):
            self.assertEqual(self.join(typed), 'proxy', typed)
        self.assertFalse(self.calls.exists())

    def test_a_proxy_that_does_not_answer_is_reported_after_joining(self):
        closed = socket.create_server(('127.0.0.1', 0))
        port = closed.getsockname()[1]
        closed.close()
        self.assertEqual(self.join(f'127.0.0.1:{port}'), 'proxy')
        self.assertEqual(self.calls.read_text().split(), ['connect', '--', 'home', 'secret'])

    def test_hyphen_prefixed_wifi_credentials_use_end_of_options(self):
        self.assertEqual(self.join('', ssid='-Home', psk='-example01'), 'confirm')
        self.assertEqual(self.calls.read_text().split(), ['connect', '--', '-Home', '-example01'])
        net = erhai_net()
        connected = []
        with mock.patch.object(net, 'interface', return_value='wlan0'), \
                mock.patch.object(net, 'Supplicant', return_value=object()), \
                mock.patch.object(net, 'connect', side_effect=lambda w, s, p: connected.append((s, p))), \
                mock.patch.object(sys, 'argv', ['erhai-net', 'connect', '--', '-Home', '-example01']):
            net.main()
        self.assertEqual(connected, [('-Home', '-example01')])

    def test_a_network_without_dns_is_reported(self):
        self.assertEqual(self.join('', ssid='no-dns'), 'dns')


if __name__ == '__main__':
    unittest.main()
