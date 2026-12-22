import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import patch

from exitweave.update import UpdateManager
from exitweave.web import ExitWeaveHTTPServer, make_handler


class Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self, limit=-1):
        return json.dumps(self.payload).encode("utf-8")


class UpdateTests(unittest.TestCase):
    def test_check_reports_remote_commit_and_update(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = UpdateManager(repo_dir=Path(directory))
            manager.current_commit = "a" * 40
            payload = {
                "sha": "b" * 40,
                "commit": {
                    "message": "Add panel update check\n\nDetails",
                    "committer": {"date": "2026-12-22T00:00:00Z"},
                },
            }
            with patch("exitweave.update.urllib.request.urlopen", return_value=Response(payload)):
                result = manager.check()
        self.assertTrue(result["ok"])
        self.assertTrue(result["update_available"])
        self.assertFalse(result["can_update"])
        self.assertEqual(result["current_commit_short"], "aaaaaaa")
        self.assertEqual(result["latest_commit_short"], "bbbbbbb")
        self.assertEqual(result["latest_message"], "Add panel update check")
        self.assertIn("仓库", result["blocked_reason"])

    def test_check_reports_missing_git(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = UpdateManager(repo_dir=Path(directory))
            result = manager.check()
        self.assertFalse(result["ok"])
        self.assertFalse(result["can_update"])
        self.assertIn("Git", result["error"])

    def test_apply_requires_a_recent_check(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = UpdateManager(repo_dir=Path(directory))
            with self.assertRaisesRegex(RuntimeError, "先检查更新"):
                manager.apply()

    def test_authenticated_update_api_passes_checked_commit(self):
        commit = "c" * 40

        class FakeManager:
            def __init__(self):
                self.applied = None

            def snapshot(self):
                return {"update": {"task_status": {"state": "idle", "running": False}}}

            def check_update(self):
                return {
                    "ok": True, "update_available": True, "can_update": True,
                    "latest_commit": commit, "latest_commit_short": commit[:7],
                    "current_commit_short": "a" * 7,
                    "task_status": {"state": "idle", "running": False},
                }

            def apply_update(self, expected_commit):
                self.applied = expected_commit
                return {"ok": True, "status": "started"}

        manager = FakeManager()
        server = ExitWeaveHTTPServer(("127.0.0.1", 0), make_handler(manager, "token"))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            request = Request(base + "/api/update/check", headers={"Authorization": "Bearer token"})
            with urlopen(request) as response:
                checked = json.loads(response.read())
            self.assertEqual(checked["latest_commit"], commit)

            request = Request(
                base + "/api/update/apply",
                data=json.dumps({"commit": commit}).encode(),
                headers={"Authorization": "Bearer token", "Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(request) as response:
                applied = json.loads(response.read())
            self.assertTrue(applied["ok"])
            self.assertEqual(manager.applied, commit)

            with self.assertRaises(HTTPError) as context:
                urlopen(base + "/api/update/check")
            self.assertEqual(context.exception.code, 401)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
