import unittest

from exitweave.manager import ExitWeaveManager


class ManagerTests(unittest.TestCase):
    def test_snapshot_redacts_proxy_credentials(self):
        manager = ExitWeaveManager()
        manager.exit = {
            "id": "id", "node_id": "node", "hostname": "test", "port": 20000,
            "username": "secret-user", "password": "secret-password", "status": "up",
        }
        manager.tunnel.status = lambda: {"status": "up"}
        manager.tunnel.supported = lambda: (True, "")
        exit_data = manager.snapshot()["exit"]
        self.assertNotIn("username", exit_data)
        self.assertNotIn("password", exit_data)
        self.assertEqual(manager.credentials()["password"], "secret-password")


if __name__ == "__main__":
    unittest.main()
