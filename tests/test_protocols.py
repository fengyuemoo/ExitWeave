import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from exitweave import config
from exitweave.protocols import ProtocolGateway


class ProtocolGatewayTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.data_patch = patch.object(config, 'DATA_DIR', Path(self.directory.name))
        self.data_patch.start()
        self.addCleanup(self.data_patch.stop)
        self.gateway = ProtocolGateway()
        self.credentials = self.gateway.new_credentials()

    def test_domain_is_saved_and_reloaded(self):
        self.gateway.set_domain('proxy.example.com')
        self.assertEqual(ProtocolGateway().settings()['domain'], 'proxy.example.com')

    def test_invalid_domain_is_rejected(self):
        for domain in ('', 'http://proxy.example.com', 'localhost', 'proxy.example.com:443'):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                self.gateway.set_domain(domain)

    def test_sing_box_config_has_tls_websocket_inbounds_for_three_protocols(self):
        document = self.gateway.config_document('proxy.example.com', self.credentials)
        self.assertEqual([item['type'] for item in document['inbounds']],
                         ['vless', 'vmess', 'trojan'])
        self.assertEqual([item['transport']['type'] for item in document['inbounds']],
                         ['ws', 'ws', 'ws'])
        self.assertTrue(all(item['tls']['enabled'] for item in document['inbounds']))
        self.assertEqual(document['outbounds'][0]['bind_interface'], config.PROXY_INTERFACE)
        self.assertEqual(document['dns']['servers'][0], {'type': 'local', 'tag': 'local'})
        self.assertEqual(document['outbounds'][0]['domain_resolver'],
                         {'server': 'local', 'strategy': 'ipv4_only'})
        self.assertNotIn('domain_strategy', document['outbounds'][0])

    def test_client_links_and_base64_subscription_are_generated(self):
        self.gateway.set_domain('proxy.example.com')
        self.gateway._credentials = self.credentials
        links = self.gateway.links('proxy.example.com', {
            'remote_enabled': True, 'username': 'user', 'password': 'pass', 'port': '20000'})
        self.assertTrue(links['vless'].startswith('vless://'))
        self.assertTrue(links['vmess'].startswith('vmess://'))
        self.assertTrue(links['trojan'].startswith('trojan://'))
        self.assertTrue(links['socks5'].startswith('socks5://user:pass@'))
        decoded = base64.b64decode(self.gateway.subscription(links)).decode()
        self.assertEqual(decoded.splitlines(), list(links.values()))
        vmess_data = json.loads(base64.b64decode(links['vmess'][8:]))
        self.assertEqual(vmess_data['net'], 'ws')
        self.assertEqual(vmess_data['tls'], 'tls')

    def test_socks_is_omitted_when_remote_access_is_off(self):
        self.gateway.set_domain('proxy.example.com')
        self.gateway._credentials = self.credentials
        links = self.gateway.links('proxy.example.com', {
            'remote_enabled': False, 'username': 'user', 'password': 'pass', 'port': '20000'})
        self.assertNotIn('socks5', links)


if __name__ == '__main__':
    unittest.main()
