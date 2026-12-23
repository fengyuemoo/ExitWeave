import unittest

from exitweave import config
from exitweave.manager import ExitWeaveManager


class ManagerTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
