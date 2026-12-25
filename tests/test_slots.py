import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import unquote

from exitweave import config
from exitweave.manager import ExitWeaveManager
from exitweave.protocols import ProtocolGateway


class MultiSlotTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.data_dir = Path(directory.name)
        data_patch = patch.object(config, 'DATA_DIR', self.data_dir)
        data_patch.start()
        self.addCleanup(data_patch.stop)
        socks_patch = patch('exitweave.manager.Socks5Server')
        self.socks_cls = socks_patch.start()
        self.addCleanup(socks_patch.stop)
        self.manager = ExitWeaveManager()
        self.addCleanup(self.manager.close)
        self.manager.classify_one = lambda node_id: {
            'id': node_id, 'hostname': node_id, 'ip': '192.0.2.' + node_id[-1],
            'country': '日本', 'country_short': 'JP', 'config': 'client'}
        for slot in self.manager.slots:
            slot.tunnel.connect = Mock()
            slot.tunnel.status = lambda: {'status': 'up', 'generation': 1}
            slot.tunnel.active_node = lambda: None
        self.manager.protocols.settings = lambda: {'domain': 'proxy.example.com'}
        self.manager.protocols.status = lambda: {
            'available': bool(self.manager.protocols._credentials),
            'domain': 'proxy.example.com', 'error': ''}

        def start(domain, credentials, slots=None):
            self.manager.protocols._domain = domain
            self.manager.protocols._credentials = dict(credentials)
            self.manager._started_slots = slots
            return ''
        self.manager.protocols.start = Mock(side_effect=start)
        self.manager._restore_delay = 0

    def test_enabled_slots_persist_and_validate(self):
        self.assertEqual(self.manager.enabled_slots, 1)
        self.manager.set_enabled_slots(10)
        self.assertEqual(ExitWeaveManager().enabled_slots, 10)
        with self.assertRaises(ValueError):
            self.manager.set_enabled_slots(11)
        with self.assertRaises(ValueError):
            self.manager.set_enabled_slots(0)

    def test_two_slots_independent_ports_interfaces_credentials(self):
        manager = self.manager
        manager.set_enabled_slots(3)
        manager.connect('node1')          # auto -> slot 1
        manager.connect('node2')          # auto -> slot 2
        manager.connect('node3', slot=3)
        slots = manager.snapshot()['slots']
        self.assertEqual([s['socks_port'] for s in slots[:3]], [20000, 21002, 21003])
        self.assertEqual([s['interface'] for s in slots[:3]], ['tun0', 'tun1', 'tun2'])
        self.assertEqual(manager.snapshot()['connected_slots'], 3)
        uuids = [manager.slots[i].exit['vless_uuid'] for i in range(3)]
        self.assertEqual(len(set(uuids)), 3)
        socks_ports = [c.args[0] for c in self.socks_cls.call_args_list]
        self.assertEqual(socks_ports, [20000, 21002, 21003])
        socks_ifaces = [c.kwargs['outbound_interface'] for c in self.socks_cls.call_args_list]
        self.assertEqual(socks_ifaces, ['tun0', 'tun1', 'tun2'])
        # sing-box got one user per enabled slot
        self.assertEqual([s['slot'] for s in manager._started_slots], [1, 2, 3])

    def test_subscription_one_vless_per_connected_slot(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.connect('node1')
        manager.connect('node2')
        token = manager.slots[0].exit['subscription_token']
        decoded = base64.b64decode(manager.subscription(token)).decode()
        lines = decoded.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(line.startswith('vless://') for line in lines))
        self.assertIn('槽位1', unquote(lines[0]))
        self.assertIn('槽位2', unquote(lines[1]))
        self.assertIn('日本', unquote(lines[0]))
        self.assertNotEqual(lines[0].split('@')[0], lines[1].split('@')[0])
        # disconnecting slot 2 leaves slot 1 in the subscription
        manager.disconnect(slot=2)
        lines = base64.b64decode(manager.subscription(token)).decode().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIsNotNone(manager.slots[0].exit)
        self.assertIsNone(manager.slots[1].exit)

    def test_credentials_grouped_by_slot(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.connect('node1')
        manager.connect('node2')
        credentials = manager.credentials()
        self.assertEqual([s['slot'] for s in credentials['slots']], [1, 2])
        self.assertEqual([s['port'] for s in credentials['slots']], [20000, 21002])
        self.assertIn('vless', credentials['slots'][1]['links'])
        self.assertTrue(credentials['subscription_url'].endswith(
            manager.slots[0].exit['subscription_token']))

    def test_watchdog_restores_dead_slot_with_standby(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.nodes = [
            {'id': 'node1', 'hostname': 'node1', 'ip': '192.0.2.1', 'config': 'c', 'ping': 1},
            {'id': 'node2', 'hostname': 'node2', 'ip': '192.0.2.2', 'config': 'c', 'ping': 1},
            {'id': 'standby1', 'hostname': 'standby1', 'ip': '192.0.2.9',
             'country': '日本', 'config': 'c', 'ping': 1},
        ]
        manager._standby_ids = ['standby1']
        manager.connect('node1')
        manager.connect('node2')
        slot2 = manager.slots[1]
        slot2.tunnel.active_node = lambda: dict(manager.nodes[1])
        slot2.tunnel.status = lambda: {'status': 'down', 'generation': 1}
        # original node now fails, standby succeeds
        def connect(node):
            if node['id'] == 'node2':
                raise RuntimeError('AUTH_FAILED')
            slot2.tunnel.status = lambda: {'status': 'up', 'generation': 2}
        slot2.tunnel.connect = Mock(side_effect=connect)
        manager._check_tunnel()
        self.assertEqual(slot2.exit['node_id'], 'standby1')
        self.assertEqual(manager.slots[0].exit['node_id'], 'node1')

    def test_standby_excludes_connected_nodes(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.connect('node1')
        self.assertFalse(manager._standby_ok(
            {'id': 'node1', 'config': 'c'}))
        self.assertTrue(manager._standby_ok({'id': 'other', 'config': 'c'}))

    def test_singbox_config_routes_each_user_to_its_tun(self):
        gateway = ProtocolGateway()
        slots = [{'slot': n, 'interface': config.slot_interface(n),
                  'credentials': gateway.new_credentials()} for n in range(1, 11)]
        document = gateway.config_document('proxy.example.com',
                                           slots[0]['credentials'], slots)
        for inbound in document['inbounds']:
            self.assertEqual(len(inbound['users']), 10)
            self.assertEqual(inbound['users'][1]['name'], 'slot2')
        self.assertEqual([o['bind_interface'] for o in document['outbounds']],
                         ['tun0', 'tun1', 'tun2', 'tun3', 'tun4',
                          'tun5', 'tun6', 'tun7', 'tun8', 'tun9'])
        self.assertEqual(document['route']['rules'][1],
                         {'auth_user': ['slot2'], 'outbound': 'direct-slot2'})
        ports = {i['type']: i['listen_port'] for i in document['inbounds']}
        self.assertEqual(ports, {'vless': 20001, 'vmess': 20002, 'trojan': 20003})


if __name__ == '__main__':
    unittest.main()
