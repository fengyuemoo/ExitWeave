import tempfile
import unittest
import json
import socket
import threading
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from exitweave import config
from exitweave.manager import ExitWeaveManager
from exitweave.proxy_settings import ProxySettings
from exitweave.web import ExitWeaveHTTPServer, make_handler


class ProxySettingsTests(unittest.TestCase):
    def test_new_deployment_keeps_proxy_on_loopback(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = ProxySettings(Path(directory) / 'proxy.json')
            self.assertEqual(settings.snapshot()['listen_host'], '127.0.0.1')

    def test_remote_settings_survive_restart_and_normalize_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'proxy.json'
            settings = ProxySettings(path)
            settings.save(True, 'proxy.example.com', '203.0.113.9, 198.51.100.0/24')
            result = ProxySettings(path).snapshot()
            self.assertEqual(result['listen_host'], '0.0.0.0')
            self.assertEqual(result['public_host'], 'proxy.example.com')
            self.assertEqual(result['allowed_sources'], ['203.0.113.9/32', '198.51.100.0/24'])

    def test_invalid_settings_leave_previous_configuration_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = ProxySettings(Path(directory) / 'proxy.json')
            for host, sources in [('127.0.0.1', '203.0.113.9'),
                                  ('0.0.0.0', '203.0.113.9'),
                                  ('proxy.example.com:20000', '203.0.113.9'),
                                  ('proxy.example.com', '0.0.0.0/0'),
                                  ('proxy.example.com', '::/0')]:
                with self.subTest(host=host, sources=sources), self.assertRaises(ValueError):
                    settings.save(True, host, sources, True)
                self.assertFalse(settings.snapshot()['remote_enabled'])

    def test_corrupt_settings_prevent_silent_wildcard_listener(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'proxy.json'
            path.write_text('{bad json', encoding='utf-8')
            with self.assertRaises(ValueError):
                ProxySettings(path)

    def test_remote_access_can_be_enabled_without_source_ip_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = ProxySettings(Path(directory) / 'proxy.json')
            settings.save(True, 'proxy.example.com', '')
            self.assertFalse(settings.snapshot()['restrict_sources'])
            self.assertEqual(settings.snapshot()['allowed_sources'], [])

    def test_source_ip_limit_requires_an_allowed_address(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = ProxySettings(Path(directory) / 'proxy.json')
            with self.assertRaisesRegex(ValueError, '来源限制'):
                settings.save(True, 'proxy.example.com', '', True)


class ProxyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.patch = patch.object(config, 'DATA_DIR', Path(self.directory.name))
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.manager = ExitWeaveManager()
        self.manager.tunnel.supported = lambda: (True, '')
        self.manager.tunnel.disconnect = lambda: None
        self.addCleanup(self.manager.close)

    def connect(self):
        node = {'id': 'node', 'hostname': 'test', 'ip': '192.0.2.9'}
        self.manager.classify_one = lambda _: node
        self.manager.tunnel.connect = lambda _: None
        self.manager.tunnel.status = lambda: {'status': 'up'}
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        with patch.object(config, 'PROXY_BASE_PORT', port):
            return self.manager.connect('node')

    def test_manager_uses_remote_address_and_preserves_authentication(self):
        self.manager.set_proxy_settings(True, 'proxy.example.com', '203.0.113.9', True)
        result = self.connect()
        self.assertEqual(self.manager.socks.host, '0.0.0.0')
        self.assertEqual(result['proxy_host'], 'proxy.example.com')
        self.assertNotIn('password', result)
        self.assertNotIn('username', result)
        with socket.create_connection(('127.0.0.1', result['port']), timeout=2) as client:
            client.sendall(b'\x05\x01\x00')
            self.assertEqual(client.recv(2), b'\x05\xff')
        self.manager.set_proxy_settings(False, 'proxy.example.com', '203.0.113.9', True)
        self.assertIsNone(self.manager.exit)
        self.assertIsNone(self.manager.socks)
        result = self.connect()
        self.assertEqual(result['proxy_host'], '127.0.0.1')

    def test_invalid_save_leaves_active_exit_running(self):
        self.connect()
        listener = self.manager.socks
        with self.assertRaises(ValueError):
            self.manager.set_proxy_settings(True, 'proxy.example.com', '', True)
        self.assertIs(self.manager.socks, listener)
        self.assertIsNotNone(self.manager.exit)

    def test_settings_api_requires_token_and_saves_only_valid_configuration(self):
        server = ExitWeaveHTTPServer(('127.0.0.1', 0), make_handler(self.manager, 'admin-test'))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        def stop():
            server.shutdown()
            server.server_close()
        self.addCleanup(stop)
        url = 'http://127.0.0.1:' + str(server.server_address[1])
        body = {'remote_enabled': True, 'public_host': 'proxy.example.com',
                'allowed_sources': '203.0.113.9'}
        headers = {'Authorization': 'Bearer admin-test', 'Content-Type': 'application/json'}
        with self.assertRaises(HTTPError) as error:
            urlopen(Request(url + '/api/proxy/settings', json.dumps(body).encode()), timeout=2)
        self.assertEqual(error.exception.code, 401)
        error.exception.close()
        request = Request(url + '/api/proxy/settings', json.dumps(body).encode(), headers)
        with urlopen(request, timeout=2) as response:
            self.assertTrue(json.load(response)['proxy_settings']['remote_enabled'])
        body['remote_enabled'] = 'true'
        with self.assertRaises(HTTPError) as error:
            urlopen(Request(url + '/api/proxy/settings', json.dumps(body).encode(), headers), timeout=2)
        self.assertEqual(error.exception.code, 400)
        error.exception.close()
        with urlopen(Request(url + '/api/status', headers=headers), timeout=2) as response:
            status = json.load(response)
        self.assertEqual(status['client_ip'], '127.0.0.1')
        self.assertTrue(status['proxy_settings']['remote_enabled'])
