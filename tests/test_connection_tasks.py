import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.request import Request, urlopen

from exitweave import config
from exitweave.manager import ExitWeaveManager
from exitweave.web import ExitWeaveHTTPServer, make_handler


class ConnectionTaskTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        settings = patch.object(config, 'DATA_DIR', Path(directory.name))
        settings.start()
        self.addCleanup(settings.stop)
        socks = patch('exitweave.manager.Socks5Server')
        socks.start()
        self.addCleanup(socks.stop)
        self.manager = ExitWeaveManager()
        self.addCleanup(self.manager.close)
        self.manager.nodes = [dict(id=name, hostname=name, ip='192.0.2.1', config='test')
                              for name in ('old', 'new')]
        self.manager.classify_one = self.manager._find_node
        self.manager.tunnel.status = lambda: {'status': 'up', 'generation': 1}
        self.manager.tunnel.supported = lambda: (True, '')
        self.manager.tunnel.connect = Mock()
        self.manager.protocols.start = Mock(return_value='')
        self.manager._restore_delay = 0

    def wait_task(self):
        self.manager._connection_worker.join(3)
        self.assertFalse(self.manager._connection_worker.is_alive())
        return self.manager.snapshot()['connection_task']

    def test_queue_does_not_interrupt_proxy_before_response_is_written(self):
        manager = self.manager
        task = manager.queue_connection('new', 'request-one')
        manager.tunnel.connect.assert_not_called()
        self.assertTrue(task['running'])
        manager.start_connection(task['id'])
        self.assertEqual(self.wait_task()['state'], 'succeeded')
        manager.tunnel.connect.assert_called_once()

    def test_duplicate_request_id_never_restarts_completed_switch(self):
        manager = self.manager
        task = manager.queue_connection('new', 'request-one')
        self.assertEqual(manager.queue_connection('new', 'request-one')['id'], task['id'])
        # A second task may queue behind the first (sequential workers).
        second = manager.queue_connection('old', 'request-two')
        self.assertTrue(second['running'])
        manager.start_connection(task['id'])
        self.wait_task()
        self.assertEqual(manager.queue_connection('new', 'request-one')['id'], task['id'])
        manager.start_connection(task['id'])
        # Both queued tasks ran exactly once; duplicate id did not re-run.
        self.assertEqual(manager.tunnel.connect.call_count, 2)

    def test_failed_switch_restores_original_node_and_protocol_identity(self):
        manager = self.manager
        manager.connect('old')
        original = dict(manager.exit)
        manager.tunnel.active_node = lambda: dict(manager.nodes[0])
        def connect(node):
            if node['id'] == 'new':
                raise RuntimeError('AUTH_FAILED')
        manager.tunnel.connect.side_effect = connect
        task = manager.queue_connection('new', 'request-one')
        manager.start_connection(task['id'])
        result = self.wait_task()
        self.assertEqual(result['state'], 'failed')
        self.assertTrue(result['restored'])
        self.assertEqual(manager.exit['node_id'], 'old')
        for key in ('vless_uuid', 'vmess_uuid', 'trojan_password', 'subscription_token'):
            self.assertEqual(manager.exit[key], original[key])
        self.assertIn('AUTH_FAILED', result['message'])
        self.assertNotIn(original['subscription_token'], str(manager.snapshot()))

    def test_restore_failure_is_reported_and_identity_survives_retry(self):
        manager = self.manager
        manager.connect('old')
        original = manager.exit['vless_uuid']
        manager.tunnel.active_node = lambda: dict(manager.nodes[0])
        manager.tunnel.connect.side_effect = RuntimeError('handshake failed')
        task = manager.queue_connection('new', 'request-one')
        manager.start_connection(task['id'])
        result = self.wait_task()
        self.assertFalse(result['restored'])
        self.assertIn('恢复原出口也失败', result['message'])
        self.assertIsNone(manager.exit)
        manager.tunnel.connect.side_effect = None
        manager.connect('new')
        self.assertEqual(manager.exit['vless_uuid'], original)

    def test_restore_retries_then_falls_back_to_other_node(self):
        manager = self.manager
        manager.nodes.append(dict(id='fallback', hostname='fallback', ip='192.0.2.2', config='test', ping=5))
        manager.connect('old')
        manager.tunnel.active_node = lambda: dict(manager.nodes[0])
        calls = []
        def connect(node):
            calls.append(node['id'])
            if node['id'] in ('new', 'old'):
                raise RuntimeError('AUTH_FAILED')
        manager.tunnel.connect.side_effect = connect
        task = manager.queue_connection('new', 'request-one')
        manager.start_connection(task['id'])
        result = self.wait_task()
        self.assertTrue(result['restored'])
        self.assertEqual(manager.exit['node_id'], 'fallback')
        self.assertEqual(calls.count('old'), 3)
        self.assertIn('备用出口', result['message'])

    def test_unknown_node_does_not_queue_or_disconnect(self):
        with self.assertRaises(ValueError):
            self.manager.queue_connection('missing', 'request-one')
        self.manager.tunnel.connect.assert_not_called()

    def test_request_id_cannot_be_reused_for_another_node(self):
        self.manager.queue_connection('new', 'request-one')
        with self.assertRaisesRegex(ValueError, '其他节点'):
            self.manager.queue_connection('old', 'request-one')

    def test_disconnect_cancels_queued_work(self):
        self.manager.queue_connection('new', 'request-one')
        self.manager.disconnect()
        self.manager.start_connection('request-one')
        self.manager.tunnel.connect.assert_not_called()
        self.assertEqual(self.manager.snapshot()['connection_task']['state'], 'cancelled')

    def start_http(self, handler=None):
        server = ExitWeaveHTTPServer(
            ('127.0.0.1', 0), handler or make_handler(self.manager, 'test-token'))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def stop():
            server.shutdown()
            server.server_close()
            thread.join(2)
        self.addCleanup(stop)
        return 'http://127.0.0.1:' + str(server.server_address[1])

    def test_http_response_precedes_switch_and_status_stays_responsive(self):
        entered, release = threading.Event(), threading.Event()
        def connect(node):
            entered.set()
            if not release.wait(3):
                raise RuntimeError('test release timed out')
        self.manager.tunnel.connect.side_effect = connect
        self.addCleanup(release.set)
        base = self.start_http()
        headers = {'Authorization': 'Bearer test-token', 'Content-Type': 'application/json'}
        request = Request(base + '/api/connect',
                          json.dumps({'node_id': 'new', 'request_id': 'http-one'}).encode(),
                          headers)
        try:
            with urlopen(request, timeout=2) as response:
                self.assertEqual(response.status, 202)
                self.assertEqual(json.load(response)['connection_task']['id'], 'http-one')
            self.assertTrue(entered.wait(2))
            with urlopen(Request(base + '/api/status', headers=headers), timeout=2) as response:
                self.assertTrue(json.load(response)['connection_task']['running'])
            with urlopen(request, timeout=2) as response:
                self.assertEqual(response.status, 202)
        finally:
            release.set()
        self.assertEqual(self.wait_task()['state'], 'succeeded')
        self.manager.tunnel.connect.assert_called_once()

    def test_lost_http_response_still_starts_task(self):
        base_handler = make_handler(self.manager, 'test-token')
        started = threading.Event()
        self.manager.tunnel.connect.side_effect = lambda node: started.set()
        class LostResponseHandler(base_handler):
            def _json(self, status, body):
                if status == 202:
                    raise BrokenPipeError('simulated response loss')
                return super()._json(status, body)
        base = self.start_http(LostResponseHandler)
        request = Request(base + '/api/connect',
                          b'{"node_id":"new","request_id":"lost-one"}',
                          {'Authorization': 'Bearer test-token'})
        with self.assertRaises(Exception):
            urlopen(request, timeout=2)
        self.assertTrue(started.wait(2))
        self.assertEqual(self.wait_task()['state'], 'succeeded')
        self.manager.tunnel.connect.assert_called_once()
