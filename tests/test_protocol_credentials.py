import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from exitweave import config
from exitweave.manager import ExitWeaveManager


class ProtocolCredentialTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        data_patch = patch.object(config, 'DATA_DIR', Path(directory.name))
        data_patch.start()
        self.addCleanup(data_patch.stop)
        socks_patch = patch('exitweave.manager.Socks5Server')
        self.socks = socks_patch.start()
        self.addCleanup(socks_patch.stop)
        self.manager = ExitWeaveManager()
        self.addCleanup(self.manager.close)
        self.manager.classify_one = lambda node_id: {
            'id': node_id, 'hostname': node_id, 'ip': '192.0.2.9'}
        self.manager.tunnel.connect = Mock()
        self.manager.tunnel.status = lambda: {'status': 'up', 'generation': 1}
        self.manager.protocols.settings = lambda: {'domain': 'proxy.example.com'}
        self.manager.protocols.status = lambda: {
            'available': bool(self.manager.protocols._credentials),
            'domain': 'proxy.example.com', 'error': ''}
        def start(domain, credentials, slots=None):
            self.manager.protocols._domain = domain
            self.manager.protocols._credentials = dict(credentials)
            return ''
        self.manager.protocols.start = Mock(side_effect=start)

    def test_two_auth_failures_then_success_keep_actual_links_and_subscription(self):
        manager = self.manager
        manager.connect('working')
        original = manager.credentials()
        token = manager.exit['subscription_token']
        subscription = manager.subscription(token)
        for node in ('unavailable-one', 'unavailable-two'):
            manager.tunnel.connect.side_effect = RuntimeError('AUTH_FAILED')
            with self.assertRaisesRegex(RuntimeError, 'AUTH_FAILED'):
                manager.connect(node)
            self.assertIsNone(manager.exit)
            self.assertIsNone(manager.subscription(token))
        manager.tunnel.connect.side_effect = None
        manager.connect('replacement')
        self.assertEqual(manager.credentials()['links'], original['links'])
        self.assertEqual(manager.credentials()['subscription_url'], original['subscription_url'])
        self.assertEqual(manager.subscription(token), subscription)

    def test_background_process_exit_keeps_identity_for_next_connection(self):
        manager = self.manager
        manager.connect('working')
        original = manager.credentials()['links']
        manager.tunnel.status = lambda: {'status': 'down', 'generation': 1}
        manager._check_tunnel()
        self.assertIsNone(manager.exit)
        manager.tunnel.status = lambda: {'status': 'up', 'generation': 2}
        manager.connect('replacement')
        self.assertEqual(manager.credentials()['links'], original)

    def test_explicit_disconnect_keeps_identity_for_client_configs(self):
        manager = self.manager
        manager.connect('working')
        original = manager.credentials()
        manager.disconnect()
        manager.connect('replacement')
        self.assertEqual(manager.credentials()['links']['vless'], original['links']['vless'])
        self.assertEqual(manager.credentials()['subscription_url'], original['subscription_url'])

    def test_first_connections_can_fail_without_starting_protocols(self):
        manager = self.manager
        manager.tunnel.connect.side_effect = RuntimeError('AUTH_FAILED')
        with self.assertRaisesRegex(RuntimeError, 'AUTH_FAILED'):
            manager.connect('unavailable')
        manager.protocols.start.assert_not_called()
        manager.tunnel.connect.side_effect = None
        manager.connect('working')
        self.assertTrue(manager.credentials()['links']['vless'].startswith('vless://'))

    def test_disconnect_after_failed_switch_keeps_retained_identity(self):
        manager = self.manager
        manager.connect('working')
        original = manager.credentials()
        manager.tunnel.connect.side_effect = RuntimeError('AUTH_FAILED')
        with self.assertRaisesRegex(RuntimeError, 'AUTH_FAILED'):
            manager.connect('unavailable')
        self.assertIsNotNone(manager._retained_protocol_credentials)
        manager.disconnect()
        self.assertIsNotNone(manager._retained_protocol_credentials)
        manager.tunnel.connect.side_effect = None
        manager.connect('replacement')
        self.assertEqual(manager.credentials()['links']['vless'], original['links']['vless'])

    def test_retained_identity_is_not_an_active_exit_or_public_state(self):
        manager = self.manager
        manager.connect('working')
        token = manager.exit['subscription_token']
        uuid = manager.exit['vless_uuid']
        manager.tunnel.connect.side_effect = RuntimeError('AUTH_FAILED')
        with self.assertRaisesRegex(RuntimeError, 'AUTH_FAILED'):
            manager.connect('unavailable')
        # Runtime identity retention must not publish working credentials
        # or claim an active connection after the tunnel failed.
        manager.tunnel.supported = lambda: (True, '')
        snapshot = manager.snapshot()
        self.assertIsNone(snapshot['exit'])
        self.assertNotIn(token, str(snapshot))
        self.assertNotIn(uuid, str(snapshot))
        with self.assertRaisesRegex(ValueError, '当前没有活动出口'):
            manager.credentials()
        self.assertIsNone(manager.subscription(token))
