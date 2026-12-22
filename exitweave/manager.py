"""ExitWeave 状态协调器，MVP 仅维护一个活动出口。"""

from __future__ import annotations

import secrets
import threading
import time
from typing import Any

from . import config, nodes
from .socks import Socks5Server
from .proxy_settings import ProxySettings
from .tunnel import TunnelManager
from .update import UpdateManager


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
        self._stop = threading.Event()
        self._classifier: threading.Thread | None = None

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
        self.disconnect()
        hostname = str(node.get("hostname") or node_id)
        self._event(f"正在连接 {hostname}")
        try:
            self.tunnel.connect(node)
            port = config.PROXY_BASE_PORT
            username = "ew" + secrets.token_urlsafe(6).replace("-", "a").replace("_", "b")[:8]
            password = secrets.token_urlsafe(18)
            proxy = self.proxy_settings.snapshot()
            socks = Socks5Server(port, username, password,
                                 tunnel_ready=lambda: self.tunnel.status()["status"] == "up",
                                 host=proxy['listen_host'],
                                 allowed_sources=['127.0.0.0/8', *proxy['allowed_sources']])
            socks.start()
        except Exception as exc:
            self.tunnel.disconnect()
            self._event(f"连接 {hostname} 失败：{exc}")
            raise
        with self.lock:
            self.socks = socks
            self.exit = {
                "id": secrets.token_hex(8), "node_id": node_id, "hostname": node.get("hostname"),
                "port": port, "username": username, "password": password, "status": "up",
                'proxy_host': proxy['public_host'] if proxy['remote_enabled'] else '127.0.0.1',
                'remote_enabled': proxy['remote_enabled'],
                "ip": node.get("ip"), "ip_type": node.get("ip_type", "unknown"),
                "ip_type_reason": node.get("ip_type_reason", ""),
                "ip_type_confidence": node.get("ip_type_confidence", "low"),
                "ip_type_sources": node.get("ip_type_sources", []),
            }
        self._event(f"已连接 {node.get('hostname')}，SOCKS5 监听 {proxy['listen_host']}:{port}")
        return self._public_exit() or {}

    def disconnect(self) -> None:
        with self._connection_lock:
            self._disconnect()

    def _disconnect(self) -> None:
        with self.lock:
            socks, self.socks = self.socks, None
            had_exit = self.exit is not None or self.tunnel.active_node() is not None
            self.exit = None
        if socks:
            socks.stop()
        self.tunnel.disconnect()
        if had_exit:
            self._event("已断开当前出口")

    def set_proxy_settings(self, enabled: bool, host: str, sources: str | list[str]) -> dict:
        with self._connection_lock:
            with self.lock:
                self.proxy_settings.save(enabled, host, sources)
            # Reconnect explicitly so old sessions and credentials cannot survive a policy change.
            self.disconnect()
            self._event('远程代理设置已保存，请重新选择节点连接')
            return self.proxy_settings.snapshot()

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
                socks, self.socks = self.socks, None
                if socks:
                    threading.Thread(target=socks.stop, daemon=True).start()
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
            }

    def credentials(self) -> dict[str, str]:
        with self.lock:
            if not self.exit:
                raise ValueError("当前没有活动出口")
            return {"username": str(self.exit["username"]), "password": str(self.exit["password"])}

    def check_update(self) -> dict[str, Any]:
        return self.updater.check()

    def apply_update(self, expected_commit: str) -> dict[str, Any]:
        return self.updater.apply(expected_commit)

    def _public_exit(self) -> dict[str, Any] | None:
        if not self.exit:
            return None
        return {key: value for key, value in self.exit.items() if key not in {"username", "password"}}

    @staticmethod
    def _public_node(node: dict[str, Any]) -> dict[str, Any]:
        return {key: node.get(key) for key in (
            "id", "hostname", "ip", "country", "country_short", "ping", "speed", "score",
            "ip_type", "ip_type_reason", "ip_type_confidence", "ip_type_sources", "owner", "asn", "location",
        )}
