import base64
import json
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

    def test_subscription_split_by_protocol_no_slot_name(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.connect('node1')
        manager.connect('node2')
        token = manager.slots[0].exit['subscription_token']
        # legacy bare token defaults to VLESS only, one per connected slot
        for protocol, prefix in (('vless', 'vless://'), ('vmess', 'vmess://'),
                                 ('trojan', 'trojan://'), ('socks5', 'socks5://')):
            decoded = base64.b64decode(
                manager.subscription(token, protocol)).decode()
            lines = decoded.splitlines()
            self.assertEqual(len(lines), 2, protocol)
            self.assertTrue(all(x.startswith(prefix) for x in lines), protocol)
            self.assertNotIn('槽位', unquote(decoded))
        lines = base64.b64decode(manager.subscription(token)).decode().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(x.startswith('vless://') for x in lines))
        self.assertIn('日本 192.0.2.1-VLESS', unquote(lines[0]))
        self.assertIn('日本 192.0.2.2-VLESS', unquote(lines[1]))
        self.assertNotEqual(lines[0].split('@')[0], lines[1].split('@')[0])
        vmess = base64.b64decode(
            manager.subscription(token, 'vmess')).decode().splitlines()
        self.assertEqual(json.loads(base64.b64decode(
            vmess[0][len('vmess://'):]))['ps'], '日本 192.0.2.1-VMess')
        self.assertIsNone(manager.subscription(token, 'bogus'))
        manager.disconnect(slot=2)
        lines = base64.b64decode(
            manager.subscription(token, 'trojan')).decode().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIsNotNone(manager.slots[0].exit)
        self.assertIsNone(manager.slots[1].exit)

    def test_client_subscriptions_clash_singbox_surge(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.connect('node1')
        manager.connect('node2')
        token = manager.slots[0].exit['subscription_token']
        for protocol in ('vless', 'vmess', 'trojan', 'socks5'):
            clash = manager.subscription(token, protocol, 'clash')
            self.assertIn('proxies:', clash, protocol)
            self.assertIn('日本 192.0.2.1-', clash, protocol)
            self.assertIn('日本 192.0.2.2-', clash, protocol)
            self.assertNotIn('槽位', clash, protocol)
            singbox = json.loads(manager.subscription(token, protocol, 'sing-box'))
            tags = [o['tag'] for o in singbox['outbounds']]
            self.assertEqual(len(tags), 4, protocol)  # 2 nodes + selector + direct
            self.assertTrue(any('192.0.2.1' in t for t in tags), protocol)
            surge = manager.subscription(token, protocol, 'surge')
            self.assertIn('[Proxy]', surge, protocol)
            self.assertIn('FINAL,ExitWeave', surge, protocol)
            self.assertNotIn('槽位', surge, protocol)
        self.assertIn('type: vless', manager.subscription(token, 'vless', 'clash'))
        self.assertIn('ws-opts:', manager.subscription(token, 'vless', 'clash'))
        self.assertIn('type: socks5', manager.subscription(token, 'socks5', 'clash'))
        self.assertIn('= socks5, proxy.example.com, 20000,',
                      manager.subscription(token, 'socks5', 'surge'))
        self.assertIsNone(manager.subscription(token, 'vless', 'bogus'))
        self.assertIsNone(manager.subscription(token, 'bogus', 'clash'))
        clients = manager.credentials()['subscription_clients']
        self.assertEqual(set(clients), {'v2ray', 'clash', 'sing-box', 'surge'})
        for client, urls in clients.items():
            self.assertEqual(set(urls), {'vless', 'vmess', 'trojan', 'socks5'}, client)
        self.assertTrue(clients['v2ray']['vless'].endswith('/sub/' + token + '/vless'))
        self.assertTrue(clients['clash']['trojan'].endswith('/clash/trojan'))
        self.assertTrue(clients['sing-box']['vmess'].endswith('/sing-box/vmess'))
        self.assertTrue(clients['surge']['socks5'].endswith('/surge/socks5'))

    def test_connected_node_rejected_for_other_slot(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.connect('node1', slot=1)
        with self.assertRaises(ValueError):
            manager.queue_connection('node1', 'req-other', slot=2)
        with self.assertRaises(ValueError):
            manager.queue_connection('node1', 'req-auto')

    def test_standby_per_slot_settings_shared_probe_insufficient_pool(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.set_routing('fixed_region', 'JP', 'all', slot=1)
        manager.set_routing('fixed_region', 'KR', 'all', slot=2)
        def node(nid, cc):
            return {'id': nid, 'hostname': nid, 'country_short': cc,
                    'ip': '192.0.2.1', 'config': 'c', 'ping': 1,
                    'ip_type': 'residential', 'risk_level': 'low'}
        # JP: only 2 eligible (<3); KR: 4 eligible, one fails
        manager.nodes = [node('jp1', 'JP'), node('jp2', 'JP'),
                         node('kr1', 'KR'), node('kr2', 'KR'),
                         node('kr3', 'KR'), node('krbad', 'KR')]
        probed = []
        def probe(candidate):
            probed.append(candidate['id'])
            return {'ok': candidate['id'] != 'krbad'}
        manager.tunnel.probe_node = probe
        manager._maintain_standby()
        self.assertEqual(sorted(manager._standby_by_slot[1]), ['jp1', 'jp2'])
        self.assertEqual(sorted(manager._standby_by_slot[2]),
                         ['kr1', 'kr2', 'kr3'])
        self.assertEqual(sorted(probed),
                         ['jp1', 'jp2', 'kr1', 'kr2', 'kr3', 'krbad'])
        # same-settings slots share one probe, counted in each
        manager.set_routing('fixed_region', 'JP', 'all', slot=2)
        manager._standby_by_slot[1] = []
        manager._standby_by_slot[2] = []
        probed.clear()
        manager._maintain_standby()
        self.assertEqual(sorted(manager._standby_by_slot[1]), ['jp1', 'jp2'])
        self.assertEqual(sorted(manager._standby_by_slot[2]), ['jp1', 'jp2'])
        self.assertEqual(sorted(probed), ['jp1', 'jp2'])

    def test_per_slot_settings_persist_and_enforce_independently(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.set_routing('fixed_region', 'JP', 'all', slot=1)
        manager.set_routing('fixed_region', 'KR', 'hosting', slot=2,
                            residential_only=True)
        jp = {'id': 'jp', 'country_short': 'JP', 'ip_type': 'residential',
              'ip_type_confidence': 'high', 'risk_level': 'low', 'config': 'c'}
        kr_hosting = {'id': 'kr', 'country_short': 'KR', 'ip_type': 'hosting',
                      'ip_type_confidence': 'high', 'risk_level': 'low', 'config': 'c'}
        self.assertTrue(manager._slot_allows(jp, manager.slots[0]))
        self.assertFalse(manager._slot_allows(jp, manager.slots[1]))
        self.assertFalse(manager._slot_allows(kr_hosting, manager.slots[1]))  # residential_only
        manager.set_residential_only(False, slot=2)
        self.assertTrue(manager._slot_allows(kr_hosting, manager.slots[1]))
        self.assertFalse(manager._slot_allows(kr_hosting, manager.slots[0]))
        # standby eligibility is per slot
        self.assertTrue(manager._standby_ok(jp, slot=1))
        self.assertFalse(manager._standby_ok(jp, slot=2))
        self.assertTrue(manager._standby_ok(kr_hosting, slot=2))
        # persisted in slots.json and reloaded
        saved = json.loads((self.data_dir / 'slots.json').read_text())
        self.assertEqual(saved['slot_settings']['1']['force_country'], 'JP')
        self.assertEqual(saved['slot_settings']['2']['force_country'], 'KR')
        reloaded = ExitWeaveManager()
        self.assertEqual(reloaded.slots[0].settings['force_country'], 'JP')
        self.assertEqual(reloaded.slots[1].settings['ip_type'], 'hosting')
        snapshot = manager.snapshot()
        self.assertEqual(snapshot['slot_settings']['2']['force_country'], 'KR')
        self.assertEqual(snapshot['slots'][1]['settings']['mode'], 'fixed_region')
        self.assertIn('standby_by_slot', snapshot)

    def test_legacy_global_routing_migrates_to_slot1(self):
        (self.data_dir / 'routing.json').write_text(json.dumps({
            'mode': 'fixed_region', 'force_country': 'JP', 'ip_type': 'residential',
            'favorite_node_ids': ['fav1']}))
        (self.data_dir / 'slots.json').write_text(json.dumps({'enabled_slots': 3}))
        manager = ExitWeaveManager()
        self.assertEqual(manager.enabled_slots, 3)
        self.assertEqual(manager.slots[0].settings['mode'], 'fixed_region')
        self.assertEqual(manager.slots[0].settings['force_country'], 'JP')
        self.assertEqual(manager.slots[1].settings['mode'], 'auto')
        self.assertEqual(manager.routing['favorite_node_ids'], ['fav1'])

    def test_routing_change_disconnects_only_that_slot(self):
        manager = self.manager
        manager.set_enabled_slots(2)
        manager.connect('node1')
        manager.connect('node2')
        manager.nodes = [
            {'id': 'node1', 'country_short': 'JP', 'ip_type': 'residential',
             'ip_type_confidence': 'high', 'risk_level': 'low', 'config': 'c'},
            {'id': 'node2', 'country_short': 'JP', 'ip_type': 'residential',
             'ip_type_confidence': 'high', 'risk_level': 'low', 'config': 'c'}]
        manager.set_routing('fixed_region', 'KR', 'all', slot=2)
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
            manager.slots[0].exit['subscription_token'] + '/vless'))
        for kind in ('vless', 'vmess', 'trojan', 'socks5'):
            self.assertTrue(credentials['subscription_urls'][kind].endswith(
                '/' + kind))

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
