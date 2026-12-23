"""ExitWeave 状态协调器，MVP 仅维护一个活动出口。"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from typing import Any

from . import config, nodes
from .socks import Socks5Server
from .proxy_settings import ProxySettings
from .tunnel import TunnelManager
from .update import UpdateManager
from .protocols import ProtocolGateway


class ExitWeaveManager:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self._connection_lock = threading.RLock()
        self.proxy_settings = ProxySettings(config.DATA_DIR / 'proxy-settings.json')
        self.tunnel = TunnelManager()
        self.nodes: list[dict[str, Any]] = []
        self.residential_only = config.RESIDENTIAL_ONLY
        self.refreshing = False
        self.last_refresh: float | None = None
        self.source = ""
        self.error = ""
        self.socks: Socks5Server | None = None
        self.exit: dict[str, Any] | None = None
        self.events: list[dict[str, str]] = []
        self.updater = UpdateManager()
        self.protocols = ProtocolGateway()
        self.subscription_server: Any = None
        self._stop = threading.Event()
        self._classifier: threading.Thread | None = None
        self._clear_access_file()

    @property
    def _access_file(self):
        return config.DATA_DIR / 'active-access.json'

    def _clear_access_file(self) -> None:
        try:
            self._access_file.unlink(missing_ok=True)
        except OSError:
            pass

    def _write_access_file(self, exit_data: dict[str, Any]) -> None:
        payload = {
            'proxy_host': exit_data.get('proxy_host', '127.0.0.1'),
            'proxy_port': exit_data.get('port'),
            'username': exit_data.get('username'),
            'password': exit_data.get('password'),
            'vless_uuid': exit_data.get('vless_uuid'),
            'vmess_uuid': exit_data.get('vmess_uuid'),
            'trojan_password': exit_data.get('trojan_password'),
            'subscription_token': exit_data.get('subscription_token'),
            'domain': self.protocols.status().get('domain', ''),
        }
        protocol = self.protocols.status()
        if protocol.get('available') and payload['domain']:
            socks = {
                'remote_enabled': bool(exit_data.get('remote_enabled')),
                'username': exit_data.get('username', ''),
                'password': exit_data.get('password', ''),
                'port': str(exit_data.get('port', '')),
            }
            payload['protocol_links'] = self.protocols.links(str(payload['domain']), socks)
            payload['subscription_url'] = (
                f"https://{payload['domain']}:{config.SUBSCRIPTION_PORT}/sub/"
                f"{exit_data.get('subscription_token', '')}"
            )
        self._access_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._access_file.with_suffix('.tmp')
        temporary.write_text(json.dumps(payload, ensure_ascii=False) + '\n', encoding='utf-8')
        os.chmod(temporary, 0o600)
        os.replace(temporary, self._access_file)

    def _event(self, message: str) -> None:
        with self.lock:
            self.events.insert(0, {"time": time.strftime("%H:%M:%S"), "message": message})
            del self.events[50:]

    def start(self) -> None:
        threading.Thread(target=self.refresh, daemon=True).start()
        threading.Thread(target=self._refresh_loop, daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        self.disconnect()

    def _refresh_loop(self) -> None:
        while not self._stop.wait(max(60, config.FETCH_INTERVAL)):
            self.refresh()

    def refresh(self) -> None:
        with self.lock:
            if self.refreshing:
                return
            self.refreshing = True
        try:
            found = nodes.fetch_candidates()
            with self.lock:
                if found:
                    self.nodes = found
                    self.last_refresh = time.time()
                    self.source = "VPNGate"
                    self.error = ""
                    self._event(f"已加载 {len(found)} 个 VPNGate 节点，正在识别出口类型")
                else:
                    self.error = "节点源暂不可用，保留现有列表"
            if found:
                self._classifier = threading.Thread(target=self._classify, args=(found,), daemon=True)
                self._classifier.start()
        except Exception as exc:
            with self.lock:
                self.error = f"节点刷新失败：{exc}"
        finally:
            with self.lock:
                self.refreshing = False

    def _classify(self, target: list[dict[str, Any]]) -> None:
        try:
            nodes.enrich_ip_info(target)
            with self.lock:
                if target is self.nodes:
                    self._event("出口 IP 类型识别完成")
        except Exception as exc:
            self._event(f"IP 类型识别遇到问题：{exc}")

    def _find_node(self, node_id: str) -> dict[str, Any]:
        with self.lock:
            for item in self.nodes:
                if item.get("id") == node_id:
                    return item
        raise ValueError("找不到该节点，请先刷新节点列表")

    def classify_one(self, node_id: str) -> dict[str, Any]:
        node = self._find_node(node_id)
        nodes.enrich_ip_info([node])
        return node

    def connect(self, node_id: str) -> dict[str, Any]:
        with self._connection_lock:
            return self._connect(node_id)

    def _connect(self, node_id: str) -> dict[str, Any]:
        node = self.classify_one(node_id)
        if self.residential_only and node.get("ip_type") != "residential":
            raise ValueError("已开启仅家宽筛选，该节点类型不符合条件")
        # Keep the public protocol endpoint and its credentials while switching
        # the VPN underneath it. Clients such as v2rayN keep using the same
        # VLESS link during a node switch. A full disconnect here would stop
        # sing-box and invalidate those clients before the replacement tunnel
        # is ready, which makes the panel and browser observe a transient 503.
        previous_credentials = None
        protocol_running = False
        with self.lock:
            if self.exit:
                previous_credentials = {key: self.exit[key] for key in (
                    'vless_uuid', 'vmess_uuid', 'trojan_password', 'subscription_token'
                )}
                protocol_running = bool(self.protocols.status().get('available'))
        self._disconnect(stop_protocol=False)
        hostname = str(node.get("hostname") or node_id)
        self._event(f"正在连接 {hostname}")
        try:
            self.tunnel.connect(node)
            port = config.PROXY_BASE_PORT
            username = "ew" + secrets.token_urlsafe(6).replace("-", "a").replace("_", "b")[:8]
            password = secrets.token_urlsafe(18)
            proxy = self.proxy_settings.snapshot()
            protocol_credentials = previous_credentials or self.protocols.new_credentials()
            socks = Socks5Server(port, username, password,
                                 tunnel_ready=lambda: self.tunnel.status()["status"] == "up",
                                 host=proxy['listen_host'],
                                 allowed_sources=['127.0.0.0/8', *proxy['allowed_sources']],
                                 restrict_sources=proxy['restrict_sources'],
                                 outbound_interface=config.PROXY_INTERFACE)
            socks.start()
        except Exception as exc:
            # The replacement tunnel did not become usable. Do not leave the
            # old protocol gateway serving credentials for an absent or failed
            # VPN exit. An explicit reconnect can create a clean gateway.
            self.protocols.stop()
            self.tunnel.disconnect()
            self._event(f"连接 {hostname} 失败：{exc}")
            raise
        with self.lock:
            self.socks = socks
            self.exit = {
                "id": secrets.token_hex(8), "node_id": node_id, "hostname": node.get("hostname"),
                "port": port, "username": username, "password": password, "status": "up",
                **protocol_credentials,
                'proxy_host': proxy['public_host'] if proxy['remote_enabled'] else '127.0.0.1',
                'remote_enabled': proxy['remote_enabled'],
                "ip": node.get("ip"), "ip_type": node.get("ip_type", "unknown"),
                "ip_type_reason": node.get("ip_type_reason", ""),
                "ip_type_confidence": node.get("ip_type_confidence", "low"),
                "ip_type_sources": node.get("ip_type_sources", []),
            }
            self._write_access_file(self.exit)
        protocol_error = '' if protocol_running else self._start_protocol_safely(protocol_credentials)
        with self.lock:
            if self.exit:
                self.exit['protocol_error'] = protocol_error
                self._write_access_file(self.exit)
        self._refresh_subscription_safely()
        self._event(f"已连接 {node.get('hostname')}，SOCKS5 监听 {proxy['listen_host']}:{port}")
        return self._public_exit() or {}

    def disconnect(self) -> None:
        with self._connection_lock:
            self._disconnect()

    def _disconnect(self, stop_protocol: bool = True) -> None:
        with self.lock:
            socks, self.socks = self.socks, None
            had_exit = self.exit is not None or self.tunnel.active_node() is not None
            self.exit = None
            self._clear_access_file()
        if socks:
            socks.stop()
        if stop_protocol:
            self.protocols.stop()
        self.tunnel.disconnect()
        if had_exit:
            self._event("已断开当前出口")

    def _refresh_subscription_safely(self) -> None:
        if not self.subscription_server:
            return
        try:
            self.subscription_server.refresh()
        except Exception as exc:
            # Port 443 is an optional convenience endpoint. Its failure must
            # not invalidate SOCKS5 or the three protocol inbounds.
            self._event(f'订阅 HTTPS 服务暂不可用：{exc}')

    def _start_protocol_safely(self, credentials: dict[str, str]) -> str:
        try:
            settings = self.protocols.settings()
            return self.protocols.start(settings['domain'], credentials)
        except Exception as exc:
            # Protocol services are optional. A malformed local setting or a
            # filesystem error must never take down a working SOCKS5 tunnel.
            self.protocols.stop()
            return f'协议服务暂不可用：{exc}'

    def set_proxy_settings(self, enabled: bool, host: str, sources: str | list[str],
                           restrict_sources: bool = False) -> dict:
        with self._connection_lock:
            with self.lock:
                self.proxy_settings.save(enabled, host, sources, restrict_sources)
            # Reconnect explicitly so old sessions and credentials cannot survive a policy change.
            self.disconnect()
            self._event('远程代理设置已保存，请重新选择节点连接')
            return self.proxy_settings.snapshot()

    def set_protocol_domain(self, domain: str) -> dict[str, str]:
        with self._connection_lock:
            result = self.protocols.set_domain(domain)
            if self.exit:
                credentials = {key: self.exit[key] for key in
                               ('vless_uuid', 'vmess_uuid', 'trojan_password', 'subscription_token')}
                self.exit['protocol_error'] = self._start_protocol_safely(credentials)
            self._refresh_subscription_safely()
            return result

    def request_certificate(self) -> dict[str, str]:
        result = self.protocols.request_certificate()
        with self._connection_lock:
            if self.exit:
                credentials = {key: self.exit[key] for key in
                               ('vless_uuid', 'vmess_uuid', 'trojan_password', 'subscription_token')}
                self.exit['protocol_error'] = self._start_protocol_safely(credentials)
            self._refresh_subscription_safely()
        return result

    def subscription(self, token: str) -> str | None:
        with self.lock:
            if not self.exit or not secrets.compare_digest(
                    str(self.exit.get('subscription_token', '')), token):
                return None
            protocol = self.protocols.status()
            if not protocol['available']:
                return None
            socks = {'remote_enabled': self.proxy_settings.snapshot()['remote_enabled'],
                     'username': str(self.exit['username']), 'password': str(self.exit['password']),
                     'port': str(self.exit['port'])}
            return self.protocols.subscription(self.protocols.links(str(protocol['domain']), socks))

    def set_residential_only(self, enabled: bool) -> None:
        with self.lock:
            self.residential_only = bool(enabled)
            active = dict(self.exit) if self.exit else None
        if enabled and active:
            node = self._find_node(str(active["node_id"]))
            if node.get("ip_type") != "residential":
                self.disconnect()
                self._event("仅家宽已开启，已断开不符合条件的出口")

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            current = self.tunnel.status()
            if self.exit and current["status"] != "up":
                self.exit = None
                self._clear_access_file()
                socks, self.socks = self.socks, None
                if socks:
                    threading.Thread(target=socks.stop, daemon=True).start()
                threading.Thread(target=self.protocols.stop, daemon=True).start()
            supported, reason = self.tunnel.supported()
            visible = nodes.filter_candidates(self.nodes, self.residential_only)
            return {
                "version": config.VERSION, "demo": False, "platform_supported": supported,
                "platform_reason": reason, "residential_only": self.residential_only,
                "refreshing": self.refreshing, "last_refresh": self.last_refresh,
                "source": self.source, "source_stale": bool(self.last_refresh and time.time() - self.last_refresh > config.FETCH_INTERVAL * 2),
                "error": self.error, "nodes": [self._public_node(n) for n in visible],
                "exit": self._public_exit() if self.exit else None, "events": list(self.events),
                "tunnel_status": current["status"], "tunnel_log": current.get("log", []),
                "update": self.updater.snapshot(),
                'proxy_settings': self.proxy_settings.snapshot(),
                'protocol_settings': self._safe_protocol_settings(),
                'protocol_status': self.protocols.status(),
            }

    def _safe_protocol_settings(self) -> dict[str, str]:
        try:
            return self.protocols.settings()
        except (OSError, ValueError) as exc:
            return {'domain': '', 'error': str(exc)}

    def credentials(self) -> dict[str, Any]:
        with self.lock:
            if not self.exit:
                raise ValueError("当前没有活动出口")
            credentials = {"username": str(self.exit["username"]),
                           "password": str(self.exit["password"])}
            protocol = self.protocols.status()
            result: dict[str, Any] = {'username': credentials['username'],
                                      'password': credentials['password'],
                                      'protocol_available': bool(protocol['available']),
                                      'protocol_error': str(protocol['error'])}
            if protocol['available']:
                socks = {**credentials, 'port': str(self.exit['port']),
                         'remote_enabled': self.proxy_settings.snapshot()['remote_enabled']}
                result.update(links=self.protocols.links(str(protocol['domain']), socks),
                              subscription_url=(f"https://{protocol['domain']}:{config.SUBSCRIPTION_PORT}/sub/"
                                                f"{self.exit['subscription_token']}"))
            return result

    def check_update(self) -> dict[str, Any]:
        return self.updater.check()

    def apply_update(self, expected_commit: str) -> dict[str, Any]:
        return self.updater.apply(expected_commit)

    def _public_exit(self) -> dict[str, Any] | None:
        if not self.exit:
            return None
        return {key: value for key, value in self.exit.items() if key not in {
            "username", "password", "vless_uuid", "vmess_uuid", "trojan_password", "subscription_token"}}

    @staticmethod
    def _public_node(node: dict[str, Any]) -> dict[str, Any]:
        return {key: node.get(key) for key in (
            "id", "hostname", "ip", "country", "country_short", "ping", "speed", "score",
            "ip_type", "ip_type_reason", "ip_type_confidence", "ip_type_sources", "owner", "asn", "location",
        )}
