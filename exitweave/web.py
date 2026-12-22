"""本机 Web 管理界面 API，采用标准库 HTTP 服务。"""

from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import config
from .manager import ExitWeaveManager

WEB_DIR = Path(__file__).resolve().parent / "web"


class ExitWeaveHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(manager: ExitWeaveManager, token: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "ExitWeave/0.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _json(self, status: int, body: dict[str, Any]) -> None:
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def _authorized(self) -> bool:
            supplied = self.headers.get("Authorization", "")
            expected = "Bearer " + token
            if not secrets.compare_digest(supplied, expected):
                self._json(401, {"error": "管理令牌无效"})
                return False
            return True

        def _body(self) -> dict[str, Any]:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 0 or size > 16_384:
                raise ValueError("请求内容过大")
            raw = self.rfile.read(size) if size else b"{}"
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("请求内容必须是 JSON 对象")
            return data

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/api/status":
                if self._authorized():
                    self._json(200, {**manager.snapshot(), 'client_ip': self.client_address[0]})
                return
            if path == "/api/update/check":
                if self._authorized():
                    self._json(200, manager.check_update())
                return
            if path == "/" or path == "/index.html":
                filename = WEB_DIR / "index.html"
            elif path in {"/app.js", "/style.css"}:
                filename = WEB_DIR / path.lstrip("/")
            else:
                self.send_error(404)
                return
            try:
                payload = filename.read_bytes()
            except OSError:
                self.send_error(503, "Web 文件尚未准备好")
                return
            mime = "text/html; charset=utf-8" if filename.suffix == ".html" else "text/javascript; charset=utf-8" if filename.suffix == ".js" else "text/css; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:
            if not self._authorized():
                return
            path = urlsplit(self.path).path
            try:
                body = self._body()
                if path == "/api/refresh":
                    manager.refresh()
                    result: dict[str, Any] = {"ok": True}
                elif path == "/api/classify":
                    result = {"ok": True, "node": manager.classify_one(str(body.get("node_id", "")))}
                elif path == "/api/settings":
                    if not isinstance(body.get("residential_only"), bool):
                        raise ValueError("residential_only 必须为布尔值")
                    manager.set_residential_only(body["residential_only"])
                    result = {"ok": True}
                elif path == '/api/proxy/settings':
                    result = {'ok': True, 'proxy_settings': manager.set_proxy_settings(
                        body.get('remote_enabled'), body.get('public_host', ''),
                        body.get('allowed_sources', ''))}
                elif path == "/api/connect":
                    result = {"ok": True, "exit": manager.connect(str(body.get("node_id", "")))}
                elif path == "/api/disconnect":
                    manager.disconnect()
                    result = {"ok": True}
                elif path == "/api/credentials":
                    result = {"ok": True, **manager.credentials()}
                elif path == "/api/update/apply":
                    expected_commit = body.get("commit")
                    if not isinstance(expected_commit, str):
                        raise ValueError("请先检查更新并提供确认的提交编号")
                    result = manager.apply_update(expected_commit)
                else:
                    self._json(404, {"error": "API 路径不存在"})
                    return
                self._json(200, result)
            except (ValueError, OSError, RuntimeError) as exc:
                self._json(400, {"error": str(exc)})
            except Exception as exc:
                self._json(500, {"error": f"服务内部错误：{exc}"})

    return Handler


def serve(manager: ExitWeaveManager, token: str) -> ExitWeaveHTTPServer:
    server = ExitWeaveHTTPServer((config.UI_HOST, config.UI_PORT), make_handler(manager, token))
    return server
