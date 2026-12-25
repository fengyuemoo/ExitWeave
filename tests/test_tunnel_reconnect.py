import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from exitweave.manager import ExitWeaveManager
from exitweave.tunnel import TunnelManager


class ReconnectTests(unittest.TestCase):
    def test_normal_tls_renewal_does_not_change_tunnel_generation(self):
        tunnel = TunnelManager()
        process = Mock()
        process.poll.return_value = None
        tunnel._process = process
        process.stdout = iter(['Initialization Sequence Completed\n'])
        tunnel._read_output(process)
        generation = tunnel.status()['generation']
        process.stdout = iter(['TLS: soft reset sec=3600/3600\n',
                               'Control Channel: TLSv1.3\n'])
        tunnel._read_output(process)
        self.assertEqual(tunnel.status()['status'], 'up')
        self.assertEqual(tunnel.status()['generation'], generation)

    def test_real_log_reader_triggers_background_recovery_without_snapshot(self):
        manager = ExitWeaveManager()
        process = Mock()
        process.poll.return_value = None
        manager.tunnel._process = process
        process.stdout = iter(['Initialization Sequence Completed\n'])
        manager.tunnel._read_output(process)
        manager._protocol_generation = manager.tunnel.status()['generation']
        manager.exit = dict.fromkeys(('vless_uuid', 'vmess_uuid',
                                     'trojan_password', 'subscription_token'), 'stable')
        before = dict(manager.exit)
        manager.protocols = Mock()
        manager.protocols.settings.return_value = {'domain': 'proxy.example.com'}
        manager.protocols.start.return_value = ''
        with patch.object(manager, '_write_access_file'):
            process.stdout = iter(['Closing TUN/TAP interface\n'])
            manager.tunnel._read_output(process)
            manager._check_tunnel()
            manager.protocols.start.assert_not_called()
            process.stdout = iter(['TUN/TAP device tun0 opened\n',
                                   'Initialization Sequence Completed\n'])
            manager.tunnel._read_output(process)
            manager._check_tunnel()
            args = manager.protocols.start.call_args; self.assertEqual(args[0][:2], ('proxy.example.com', before))
            self.assertEqual(manager._protocol_generation, manager.tunnel.status()['generation'])

    def test_stopped_manager_never_restarts_protocols(self):
        manager = ExitWeaveManager()
        manager.exit = {'node_id': 'node'}
        manager._stop.set()
        manager.protocols = Mock()
        manager._check_tunnel()
        manager.protocols.start.assert_not_called()

    def test_down_tunnel_cleans_up_through_serialized_disconnect(self):
        manager = ExitWeaveManager()
        manager.exit = {'node_id': 'node'}
        manager.tunnel.status = lambda: {'status': 'down'}
        manager.protocols = Mock()
        with patch.object(manager, '_clear_access_file'):
            manager._check_tunnel()
        self.assertIsNone(manager.exit)
        manager.protocols.stop.assert_called_once()
        manager.protocols.start.assert_not_called()

    def test_replay_reconnect_tracks_readiness_and_ignores_old_reader(self):
        tunnel = TunnelManager()
        process = Mock()
        process.poll.return_value = None
        tunnel._process = process
        process.stdout = iter(['Initialization Sequence Completed\n'])
        tunnel._read_output(process)
        first = tunnel.status()
        self.assertEqual(first['status'], 'up')
        process.stdout = iter([
            'SIGUSR1[soft,ping-restart] received, process restarting\n',
            'Closing TUN/TAP interface\n',
        ])
        tunnel._read_output(process)
        self.assertEqual(tunnel.status()['status'], 'connecting')
        process.stdout = iter([
            'TUN/TAP device tun0 opened\n',
            'Initialization Sequence Completed\n',
        ])
        tunnel._read_output(process)
        second = tunnel.status()
        self.assertEqual(second['status'], 'up')
        self.assertGreater(second['generation'], first['generation'])
        stale = Mock(stdout=iter(['Closing TUN/TAP interface\n']))
        tunnel._read_output(stale)
        self.assertEqual(tunnel.status()['status'], 'up')

    def test_reconnect_preserves_credentials_and_rebinds_gateway(self):
        manager = ExitWeaveManager()
        credentials = {key: 'stable-' + key for key in (
            'vless_uuid', 'vmess_uuid', 'trojan_password', 'subscription_token')}
        manager.exit = dict(credentials, node_id='node', status='up')
        manager._protocol_generation = 1
        state = {'status': 'connecting', 'generation': 1}
        manager.tunnel.status = lambda: dict(state)
        manager.tunnel.supported = lambda: (True, '')
        # Model the gateway holding an obsolete interface index until restarted.
        gateway = SimpleNamespace(index=1)
        def start(domain, supplied, slots=None):
            self.assertEqual(supplied, credentials)
            gateway.index = state['generation']
            return ''
        manager.protocols = Mock()
        manager.protocols.settings.return_value = {'domain': 'proxy.example.com'}
        manager.protocols.start.side_effect = start
        manager.protocols.status.return_value = {'available': True}
        with patch.object(manager, '_write_access_file'), patch.object(manager, '_clear_access_file'):
            manager._check_tunnel()
            self.assertIsNotNone(manager.snapshot()['exit'])
            self.assertEqual(manager.exit['status'], 'connecting')
            manager.protocols.start.assert_not_called()
            state.update(status='up', generation=2)
            manager._check_tunnel()
            self.assertEqual(gateway.index, 2)
            self.assertEqual(manager.exit['subscription_token'], credentials['subscription_token'])
            self.assertEqual(manager.exit['status'], 'up')
            manager._check_tunnel()
            manager.protocols.start.assert_called_once()

    def test_failed_recovery_retries_with_backoff_and_disconnect_cancels(self):
        manager = ExitWeaveManager()
        manager.exit = dict.fromkeys(('vless_uuid', 'vmess_uuid',
                                     'trojan_password', 'subscription_token'), 'stable')
        manager._protocol_generation = 1
        manager.tunnel.status = lambda: {'status': 'up', 'generation': 2}
        manager.protocols = Mock()
        manager.protocols.settings.return_value = {'domain': 'proxy.example.com'}
        manager.protocols.start.side_effect = ['temporary failure', '']
        with patch.object(manager, '_write_access_file'), patch.object(manager, '_clear_access_file'), \
                patch('exitweave.manager.time.monotonic', return_value=100) as clock:
            manager._check_tunnel()
            self.assertEqual(manager.exit['protocol_error'], 'temporary failure')
            manager._check_tunnel()
            self.assertEqual(manager.protocols.start.call_count, 1)
            clock.return_value = 106
            manager._check_tunnel()
            self.assertEqual(manager.protocols.start.call_count, 2)
            self.assertEqual(manager._protocol_generation, 2)
            manager.disconnect()
            manager._check_tunnel()
            self.assertEqual(manager.protocols.start.call_count, 2)
