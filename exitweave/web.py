"""本机 Web 管理界面 API，采用标准库 HTTP 服务。"""

from __future__ import annotations

import gzip
import json
import secrets
import socket
import ssl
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
    request_queue_size = 128
    ssl_context = None

    def get_request(self):
        while True:
            sock, addr = super().get_request()
            if self.ssl_context is None:
                return sock, addr
            sock.settimeout(10)
            try:
                sock = self.ssl_context.wrap_socket(sock, server_side=True)
            except Exception:
                try:
                    sock.close()
                except Exception:
                    pass
                continue
            sock.settimeout(60)
            return sock, addr

    def __init__(self, server_address, handler):
        if ':' in server_address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(server_address, handler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except (AttributeError, OSError):
                pass
        super().server_bind()


class SubscriptionHTTPServer:
    """Small HTTPS-only endpoint for importing a private, tokenized subscription."""
    def __init__(self, manager: ExitWeaveManager, token: str = '') -> None:
        self.manager = manager
        self.token = token
        self._lock = __import__('threading').RLock()
        self._server: ThreadingHTTPServer | None = None

    def refresh(self) -> None:
        with self._lock:
            if self._server:
                self._server.shutdown()
                self._server.server_close()
                self._server = None
            settings = self.manager.protocols.settings()
            if not settings['domain'] or not self.manager.protocols.certificate_ready(settings['domain']):
                return
            manager = self.manager

            class Handler(make_handler(manager, self.token)):
                def log_message(self, fmt: str, *args: Any) -> None:
                    return

                def do_GET(self) -> None:
                    path = urlsplit(self.path).path
                    prefix = '/sub/'
                    if not path.startswith(prefix):
                        super().do_GET()
                        return
                    rest = path[len(prefix):]
                    parts = [x for x in rest.split('/') if x]
                    client = 'v2ray'
                    if len(parts) == 1:
                        payload = manager.subscription(parts[0])
                    elif len(parts) == 2:
                        payload = manager.subscription(parts[0], parts[1])
                    elif len(parts) == 3:
                        client = parts[1]
                        payload = manager.subscription(parts[0], parts[2], client)
                    else:
                        payload = None
                    if payload is None:
                        self.send_error(404)
                        return
                    body = payload.encode('utf-8')
                    self.send_response(200)
                    content_type = {'clash': 'application/yaml; charset=utf-8',
                                    'sing-box': 'application/json; charset=utf-8'}.get(
                                        client, 'text/plain; charset=utf-8')
                    self.send_header('Content-Type', content_type)
                    self.send_header('Content-Length', str(len(body)))
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    self.wfile.write(body)

            server = ExitWeaveHTTPServer(('::', config.SUBSCRIPTION_PORT), Handler)
            server.daemon_threads = True
            try:
                cert, key = self.manager.protocols.certificate_paths(settings['domain'])
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(cert), str(key))
                server.ssl_context = context
                self._server = server
                __import__('threading').Thread(target=server.serve_forever, daemon=True).start()
            except Exception:
                server.server_close()
                raise

    def close(self) -> None:
        with self._lock:
            server, self._server = self._server, None
            if server:
                server.shutdown()
                server.server_close()


def make_handler(manager: ExitWeaveManager, token: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "ExitWeave/0.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _json(self, status: int, body: dict[str, Any]) -> None:
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            gzipped = 'gzip' in self.headers.get('Accept-Encoding', '')
            if gzipped:
                payload = gzip.compress(payload)
            self.send_response(status)
            if gzipped:
                self.send_header("Content-Encoding", "gzip")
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
                    self._json(200, {**manager.snapshot(), 'client_ip': self.client_address[0],
                                     'panel_domain': config.PANEL_DOMAIN})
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
            connection_task_id = None
            try:
                body = self._body()
                if path == "/api/refresh":
                    manager.refresh()
                    result: dict[str, Any] = {"ok": True}
                elif path == "/api/add-node":
                    result = {"ok": True, **manager.add_node(str(body.get("name", "")), str(body.get("country", "")), str(body.get("config", "")))}
                elif path == "/api/routing":
                    result = {"ok": True, "routing": manager.set_routing(str(body.get("mode", "auto")), str(body.get("force_country", "")), str(body.get("ip_type", "all")), slot=(int(body['slot']) if body.get('slot') else None), residential_only=(body['residential_only'] if isinstance(body.get('residential_only'), bool) else None))}
                elif path == "/api/favorite":
                    result = {"ok": True, **manager.toggle_favorite(str(body.get("node_id", "")))}
                elif path == "/api/delete-node":
                    result = {"ok": True, **manager.delete_node(str(body.get("node_id", "")))}
                elif path == "/api/test-node":
                    result = {"ok": True, **manager.test_node(str(body.get("node_id", "")))}
                elif path == "/api/classify":
                    result = {"ok": True, "node": manager.classify_one(str(body.get("node_id", "")))}
                elif path == "/api/settings":
                    if not isinstance(body.get("residential_only"), bool):
                        raise ValueError("residential_only 必须为布尔值")
                    manager.set_residential_only(body["residential_only"], slot=(int(body['slot']) if body.get('slot') else None))
                    result = {"ok": True}
                elif path == '/api/proxy/settings':
                    result = {'ok': True, 'proxy_settings': manager.set_proxy_settings(
                        body.get('remote_enabled'), body.get('public_host', ''),
                        body.get('allowed_sources', ''), body.get('restrict_sources', False))}
                elif path == '/api/protocol/settings':
                    result = {'ok': True, 'protocol_settings': manager.set_protocol_domain(
                        body.get('domain', ''))}
                elif path == '/api/protocol/certificate':
                    result = {'ok': True, **manager.request_certificate()}
                elif path == "/api/slots":
                    result = {"ok": True, **manager.set_enabled_slots(int(body.get('enabled_slots', 1)))}
                elif path == "/api/connect":
                    task = manager.queue_connection(str(body.get('node_id', '')),
                                                    body.get('request_id', secrets.token_hex(16)),
                                                    slot=(int(body['slot']) if body.get('slot') else None))
                    connection_task_id = task['id']
                    result = {'ok': True, 'connection_task': task}
                elif path == "/api/disconnect":
                    manager.disconnect(slot=(int(body['slot']) if body.get('slot') else None))
                    result = {"ok": True}
                elif path == "/api/credentials":
                    result = {"ok": True, **manager.credentials(
                        slot=(int(body['slot']) if body.get('slot') else None))}
                elif path == "/api/update/apply":
                    expected_commit = body.get("commit")
                    if not isinstance(expected_commit, str):
                        raise ValueError("请先检查更新并提供确认的提交编号")
                    result = manager.apply_update(expected_commit)
                else:
                    self._json(404, {"error": "API 路径不存在"})
                    return
                self._json(202 if connection_task_id else 200, result)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            except (ValueError, OSError, RuntimeError) as exc:
                self._json(400, {"error": str(exc)})
            except Exception as exc:
                self._json(500, {"error": f"服务内部错误：{exc}"})
            finally:
                if connection_task_id:
                    manager.start_connection(connection_task_id)

    return Handler


def serve(manager: ExitWeaveManager, token: str) -> ExitWeaveHTTPServer:
    server = ExitWeaveHTTPServer((config.UI_HOST, config.UI_PORT), make_handler(manager, token))
    return server
