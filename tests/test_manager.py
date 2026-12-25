import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from exitweave import config, nodes
from exitweave.manager import ExitWeaveManager


class ManagerTests(unittest.TestCase):
    def test_switching_nodes_restarts_gateway_with_same_credentials(self):
        events = []

        class FakeProtocols:
            def __init__(self):
                self.running = False
                self.start_calls = []
                self.stop_calls = 0
                self.credential_calls = 0
                self.credentials = {
                    'vless_uuid': 'stable-vless',
                    'vmess_uuid': 'stable-vmess',
                    'trojan_password': 'stable-trojan',
                    'subscription_token': 'stable-subscription',
                }

            def new_credentials(self):
                self.credential_calls += 1
                return dict(self.credentials)

            def settings(self):
                return {'domain': ''}

            def status(self):
                return {'available': self.running, 'domain': '', 'error': '', 'log': []}

            def start(self, domain, credentials, slots=None):
                events.append('protocol-start')
                self.start_calls.append(dict(credentials))
                self.running = True
                return ''

            def stop(self):
                events.append('protocol-stop')
                self.stop_calls += 1
                self.running = False

            def links(self, domain, socks, label='', credentials=None):
                return {}

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        data_patch = patch.object(config, 'DATA_DIR', Path(directory.name))
        data_patch.start()
        self.addCleanup(data_patch.stop)
        manager = ExitWeaveManager()
        protocols = FakeProtocols()
        manager.protocols = protocols
        manager.tunnel.supported = lambda: (True, '')
        manager.tunnel.connect = lambda _: events.append('tunnel-ready')
        manager.tunnel.status = lambda: {'status': 'up'}
        manager.classify_one = lambda node_id: {
            'id': node_id, 'hostname': node_id, 'ip': '192.0.2.9',
        }
        self.addCleanup(manager.close)

        with patch.object(config, 'PROXY_BASE_PORT', 0):
            manager.connect('first')
            first_credentials = dict(manager.exit)
            events.clear()
            manager.connect('second')

        self.assertEqual(events, ['protocol-stop', 'tunnel-ready', 'protocol-start'])
        self.assertEqual(protocols.credential_calls, 1)
        self.assertEqual(protocols.start_calls[0], protocols.start_calls[1])
        self.assertEqual(len(protocols.start_calls), 2)
        self.assertEqual(protocols.stop_calls, 2)
        self.assertEqual(manager.exit['vless_uuid'], first_credentials['vless_uuid'])
        self.assertEqual(manager.exit['vmess_uuid'], first_credentials['vmess_uuid'])
        self.assertEqual(manager.exit['trojan_password'], first_credentials['trojan_password'])
        self.assertEqual(manager.exit['subscription_token'], first_credentials['subscription_token'])

    def test_snapshot_redacts_proxy_credentials(self):
        manager = ExitWeaveManager()
        manager.exit = {
            "id": "id", "node_id": "node", "hostname": "test", "port": 20000,
            "username": "secret-user", "password": "secret-password", "status": "up",
        }
        manager.tunnel.status = lambda: {"status": "up", "log": ["OpenVPN diagnostic line"]}
        manager.tunnel.supported = lambda: (True, "")
        snapshot = manager.snapshot()
        exit_data = snapshot["exit"]
        self.assertNotIn("username", exit_data)
        self.assertNotIn("password", exit_data)
        self.assertEqual(snapshot["tunnel_status"], "up")
        self.assertEqual(snapshot["tunnel_log"], ["OpenVPN diagnostic line"])
        self.assertEqual(manager.credentials()["password"], "secret-password")

    def test_failed_switch_stops_protocol_gateway(self):
        class FakeProtocols:
            def __init__(self):
                self.stop_calls = 0

            def status(self):
                return {'available': True}

            def stop(self):
                self.stop_calls += 1

        manager = ExitWeaveManager()
        protocols = FakeProtocols()
        manager.protocols = protocols
        manager.classify_one = lambda _: {
            'id': 'replacement', 'hostname': 'replacement', 'ip': '192.0.2.10',
        }
        manager.tunnel.supported = lambda: (True, '')
        manager.tunnel.connect = lambda _: (_ for _ in ()).throw(RuntimeError('handshake failed'))
        manager.exit = {
            'node_id': 'old', 'vless_uuid': 'stable-vless',
            'vmess_uuid': 'stable-vmess', 'trojan_password': 'stable-trojan',
            'subscription_token': 'stable-subscription',
        }

        with self.assertRaisesRegex(RuntimeError, 'handshake failed'):
            manager.connect('replacement')

        self.assertGreaterEqual(protocols.stop_calls, 1)
        self.assertIsNone(manager.exit)
        manager.close()

    def test_explicit_disconnect_stops_protocol_gateway(self):
        manager = ExitWeaveManager()
        calls = []
        manager.protocols.stop = lambda: calls.append('stopped')
        manager.disconnect()
        self.assertEqual(calls, ['stopped'])
        manager.close()

    def test_proxy_server_is_bound_to_the_vpn_interface(self):
        manager = ExitWeaveManager()
        manager.proxy_settings.save(False, '', '')
        manager.classify_one = lambda _: {'id': 'node', 'hostname': 'test', 'ip': '192.0.2.9'}
        manager.tunnel.supported = lambda: (True, '')
        manager.tunnel.connect = lambda _: None
        manager.tunnel.status = lambda: {'status': 'up'}
        manager.connect('node')
        self.addCleanup(manager.close)
        self.assertEqual(manager.socks.outbound_interface, config.PROXY_INTERFACE)

    def test_refresh_accumulates_node_pool_across_rounds(self):
        manager = ExitWeaveManager()
        self.addCleanup(manager.close)
        rounds = [
            [{'id': 'jp1', 'hostname': 'jp1', 'ip': '8.8.8.8', 'country_short': 'JP', 'country': '日本'}],
            [{'id': 'us1', 'hostname': 'us1', 'ip': '8.8.4.4', 'country_short': 'US', 'country': '美国'}],
        ]
        with patch.object(nodes, 'fetch_candidates', side_effect=rounds), \
             patch.object(nodes, 'enrich_ip_info', return_value=None):
            manager.refresh()
            manager._classifier.join(2)
            manager.refresh()
            manager._classifier.join(2)
        self.assertEqual({n['id'] for n in manager.nodes}, {'jp1', 'us1'})
        manager.tunnel.status = lambda: {'status': 'down', 'log': []}
        manager.tunnel.supported = lambda: (True, '')
        snapshot = manager.snapshot()
        self.assertEqual(snapshot['node_pool_size'], 2)
        self.assertEqual(snapshot['country_counts']['US']['count'], 1)
        self.assertIn('risk_level', snapshot['nodes'][0])


if __name__ == "__main__":
    unittest.main()
