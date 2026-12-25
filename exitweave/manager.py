"""ExitWeave 状态协调器，MVP 仅维护一个活动出口。"""

from __future__ import annotations

import json
import os
import re
import secrets
import socket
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
        self._deleted_node_ids = nodes.load_deleted_node_ids()
        self.nodes: list[dict[str, Any]] = [n for n in nodes.load_node_pool() if n.get('id') not in self._deleted_node_ids]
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
        self._protocol_generation: int | None = None
        self._protocol_retry_at = 0.0
        # Protocol/SOCKS identity persists across switches, disconnects and
        # restarts so client configs (v2rayN etc.) keep working.
        self._retained_protocol_credentials: dict[str, str] | None = None
        self._load_persistent_credentials()
        self._connection_task: dict[str, Any] = {'state': 'idle', 'running': False}
        self._connection_requests: dict[str, dict[str, Any]] = {}
        self._connection_worker: threading.Thread | None = None
        self._restore_delay = 2.0
        self._restore_attempts = 3
        self._fallback_limit = 5
        self._egress_probe_interval = 15.0
        self._egress_fail_threshold = 2
        self._egress_failures = 0
        self._test_results: dict[str, dict[str, Any]] = {}
        self._testing_node_id: str | None = None
        self._egress_probe_at = 0.0
        self._standby_ids: list[str] = []
        self._standby_at: dict[str, float] = {}
        self._standby_failed_at: dict[str, float] = {}
        self._standby_probing = False
        self._standby_target = 3
        self._standby_ttl = 1800.0
        self._load_standby()
        self.routing = self._load_routing()
        self._clear_access_file()

    @property
    def _access_file(self):
        return config.DATA_DIR / 'active-access.json'

    @property
    def _credentials_file(self):
        return config.DATA_DIR / 'protocol-credentials.json'

    def _load_persistent_credentials(self) -> None:
        try:
            data = json.loads(self._credentials_file.read_text(encoding='utf-8'))
            keys = ('vless_uuid', 'vmess_uuid', 'trojan_password',
                    'subscription_token', 'socks_username', 'socks_password')
            if all(data.get(key) for key in keys):
                self._retained_protocol_credentials = {key: data[key] for key in keys}
        except (OSError, ValueError):
            pass

    def _save_persistent_credentials(self) -> None:
        if not self._retained_protocol_credentials:
            return
        try:
            self._credentials_file.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._credentials_file.with_suffix('.tmp')
            temporary.write_text(
                json.dumps(self._retained_protocol_credentials) + '\n', encoding='utf-8')
            os.chmod(temporary, 0o600)
            os.replace(temporary, self._credentials_file)
        except OSError:
            pass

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
            payload['protocol_links'] = self.protocols.links(str(payload['domain']), socks, self._node_label(exit_data))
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
        self._refresh_subscription_safely()
        threading.Thread(target=self.refresh, daemon=True).start()
        threading.Thread(target=self._refresh_loop, daemon=True).start()
        threading.Thread(target=self._tunnel_loop, daemon=True).start()
        threading.Thread(target=self._standby_loop, daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        self.disconnect()

    def _refresh_loop(self) -> None:
        while not self._stop.wait(max(60, config.FETCH_INTERVAL)):
            self.refresh()

    def _tunnel_loop(self) -> None:
        while not self._stop.wait(1):
            try:
                self._check_tunnel()
            except Exception as exc:
                self._event(f'隧道恢复检查失败：{exc}')
                # Filesystem or status failures must not kill the watchdog
                # or produce a new event every second.
                self._stop.wait(5)

    def _check_tunnel(self) -> None:
        # Serialize with manual connect/disconnect and configuration changes.
        # No snapshot request is required to recover an unattended gateway.
        with self._connection_lock:
            if self._stop.is_set():
                return
            with self.lock:
                if not self.exit:
                    return
                current = self.tunnel.status()
                if current['status'] == 'down':
                    self._disconnect(preserve_credentials=True)
                    return
                self.exit['status'] = current['status']
                if current['status'] != 'up':
                    return
            # OpenVPN process can stay alive while the tunnel silently stops
            # forwarding (clients then see 503). Probe egress periodically
            # and reconnect when it is dead.
            if time.monotonic() >= self._egress_probe_at:
                self._egress_probe_at = time.monotonic() + self._egress_probe_interval
                if self.tunnel.egress_ok():
                    self._egress_failures = 0
                else:
                    self._egress_failures += 1
                    self._event(f'隧道出站探测失败（{self._egress_failures}/{self._egress_fail_threshold}）')
                    if self._egress_failures >= self._egress_fail_threshold:
                        self._egress_failures = 0
                        node = self.tunnel.active_node()
                        if node:
                            self._event('隧道出站已无响应，正在自动重连出口')
                            restored, note = self._restore_exit(node, '')
                            self._event('自动重连结果' + note)
                        return
            with self.lock:
                if not self.exit:
                    return
                current = self.tunnel.status()
                if current['status'] != 'up':
                    return
                generation = current.get('generation', 0)
                if generation == self._protocol_generation:
                    return
                if time.monotonic() < self._protocol_retry_at:
                    return
                credentials = {key: self.exit[key] for key in (
                    'vless_uuid', 'vmess_uuid', 'trojan_password', 'subscription_token'
                )}
            # A deployment with only SOCKS5 intentionally has no protocol
            # domain. Do not try to start optional gateways every five seconds.
            if not self._safe_protocol_settings().get('domain'):
                return
            self._event('检测到 OpenVPN 重连完成，正在恢复协议服务（保留原凭据）')
            error = self._start_protocol_safely(credentials)
            self._protocol_retry_at = time.monotonic() + 5
            if not error:
                self._protocol_generation = generation
            with self.lock:
                self.exit['protocol_error'] = error
                self._write_access_file(self.exit)
            if error:
                self._event(f'协议服务恢复失败，将重试：{error}')
            else:
                self._event('协议服务已在重连后的隧道上恢复，原协议配置和订阅令牌保持不变')

    def refresh(self) -> None:
        with self.lock:
            if self.refreshing:
                return
            self.refreshing = True
        try:
            found = [n for n in nodes.fetch_candidates() if n.get('id') not in self._deleted_node_ids]
            with self.lock:
                if found:
                    # 累积多轮刷新结果（24 小时），扩大国家覆盖
                    self.nodes = nodes.merge_node_pool(self.nodes, found)
                    nodes.save_node_pool(self.nodes)
                    pool = self.nodes
                    self.last_refresh = time.time()
                    self.source = "VPNGate"
                    self.error = ""
                    self._event(f"本次加载 {len(found)} 个节点，节点池共 {len(pool)} 个，正在识别出口类型")
                else:
                    self.error = "节点源暂不可用，保留现有列表"
                    pool = []
            if pool:
                self._classifier = threading.Thread(target=self._classify, args=(pool,), daemon=True)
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

    def test_node(self, node_id: str) -> dict[str, Any]:
        # Async: the probe takes ~12s and long panel requests can be cut
        # by the client's proxy path; result arrives via snapshot polling.
        node = self._find_node(node_id)
        with self.lock:
            if self._testing_node_id or self._standby_probing:
                return {"node_id": self._testing_node_id or node_id, "testing": True}
            self._testing_node_id = node_id
        def run() -> None:
            try:
                probe = self.tunnel.probe_node(node)
                result = {"available": probe["ok"], "message": probe["message"]}
            except Exception as exc:
                result = {"available": False, "message": f"测试失败：{exc}"}
            with self.lock:
                self._test_results[node_id] = result
                self._testing_node_id = None
            self._event(f"测试节点 {node.get('hostname') or node_id}：{result['message']}")
        threading.Thread(target=run, daemon=True).start()
        return {"node_id": node_id, "testing": True}



    def _standby_file(self):
        return config.DATA_DIR / 'standby.json'

    def _load_standby(self) -> None:
        try:
            data = json.loads(self._standby_file().read_text(encoding='utf-8'))
            self._standby_ids = [str(i) for i in data.get('ids', [])][:self._standby_target]
            self._standby_at = {str(k): float(v) for k, v in data.get('at', {}).items()}
        except Exception:
            pass

    def _save_standby(self) -> None:
        try:
            config.DATA_DIR.mkdir(parents=True, exist_ok=True)
            tmp = self._standby_file().with_suffix('.tmp')
            tmp.write_text(json.dumps({'ids': self._standby_ids, 'at': self._standby_at}), encoding='utf-8')
            tmp.replace(self._standby_file())
        except Exception:
            pass

    def _standby_ok(self, node: dict[str, Any]) -> bool:
        if not node.get('config') or not self._routing_allows(node):
            return False
        if self.residential_only and not (node.get('ip_type') == 'residential' and node.get('risk_level') != 'high'):
            return False
        if self.exit and str(self.exit.get('node_id')) == str(node.get('id')):
            return False
        return True

    def _standby_loop(self) -> None:
        while not self._stop.wait(5):
            try:
                self._maintain_standby()
            except Exception as exc:
                self._event(f'预备节点维护失败：{exc}')

    def _maintain_standby(self) -> None:
        now = time.time()
        with self.lock:
            by_id = {str(n.get('id')): n for n in self.nodes}
            self._standby_ids = [i for i in self._standby_ids
                                 if i in by_id and self._standby_ok(by_id[i])
                                 and now - self._standby_at.get(i, 0) < self._standby_ttl]
            if self._testing_node_id:
                return
            if len(self._standby_ids) >= self._standby_target:
                oldest = min(self._standby_ids, key=lambda i: self._standby_at.get(i, 0))
                if now - self._standby_at.get(oldest, 0) < self._standby_ttl * 0.8:
                    return
                candidates = [dict(by_id[oldest])]
                self._standby_probing = True
            else:
                candidates = [dict(n) for n in self.nodes
                              if str(n.get('id')) not in self._standby_ids
                              and self._standby_ok(n)
                              and now - self._standby_failed_at.get(str(n.get('id')), 0) > 300]
                candidates.sort(key=lambda n: n.get('ping') if isinstance(n.get('ping'), (int, float)) and n.get('ping') else 10**9)
                self._standby_probing = True
        try:
            for candidate in candidates[:25]:
                if self._stop.is_set() or len(self._standby_ids) >= self._standby_target:
                    break
                try:
                    probe = self.tunnel.probe_node(candidate)
                    ok = bool(probe.get('ok'))
                except Exception:
                    ok = False
                with self.lock:
                    cid = str(candidate['id'])
                    if ok and self._standby_ok(candidate):
                        if cid not in self._standby_ids:
                            self._standby_ids.append(cid)
                        self._standby_at[cid] = time.time()
                        self._test_results[cid] = {"available": True, "message": "预备节点，隧道与出站均正常"}
                        self._event(f"预备节点就绪：{candidate.get('hostname') or cid}（{len(self._standby_ids)}/{self._standby_target}）")
                    else:
                        self._standby_failed_at[cid] = time.time()
                        if cid in self._standby_ids:
                            self._standby_ids.remove(cid)
                    self._save_standby()
        finally:
            with self.lock:
                self._standby_probing = False

    def add_node(self, name: str, country: str, config_text: str) -> dict[str, Any]:
        config_text = (config_text or '').strip()
        if not config_text or len(config_text) > 200_000:
            raise ValueError('请粘贴 OpenVPN 配置内容')
        # Accept base64-encoded config as copied from VPNGate API too.
        if 'remote ' not in config_text:
            decoded = nodes.decode_config(config_text)
            if 'remote ' in decoded:
                config_text = decoded
        host, port, proto = nodes.parse_remote(config_text)
        if not host or not port:
            # Plain IP / hostname copied from VPNGate site: look it up in the
            # live VPNGate list and import its full config automatically.
            term = config_text.split()[0].strip().strip(',')
            # aimili-style address: domain/IP with optional :port, IPv6 [..]:port
            addr, addr_port = term, 0
            m = re.match(r'^\[(.+)\](?::(\d+))?$', term)
            if m:
                addr, addr_port = m.group(1), int(m.group(2) or 0)
            elif term.count(':') == 1:
                a, _, pp = term.partition(':')
                if pp.isdigit():
                    addr, addr_port = a, int(pp)
            short = addr.split('.')[0] if addr.endswith('.opengw.net') else addr
            pool_match = [n for n in self.nodes if short in (n.get('ip'), n.get('hostname'))]
            for cand in (pool_match or ([] if addr_port else nodes.fetch_candidates())):
                if short in (cand.get('ip'), cand.get('hostname'), cand.get('remote_host')) or addr in (cand.get('ip'), cand.get('hostname')):
                    with self.lock:
                        self._deleted_node_ids.discard(cand['id'])
                        nodes.save_deleted_node_ids(self._deleted_node_ids)
                        self.nodes = nodes.merge_node_pool(self.nodes, [cand])
                        nodes.save_node_pool(self.nodes)
                        pool = self.nodes
                    self._event(f"手动添加节点 {cand.get('hostname')}（{cand.get('ip')}）")
                    threading.Thread(target=self._classify, args=(pool,), daemon=True).start()
                    return {'node_id': cand['id'], 'node_pool_size': len(pool)}
            if addr_port:
                # Not in official list: probe TCP, build config from a template
                # node's generic SoftEther CA/cert, swapping remote/proto.
                proto = 'udp'
                try:
                    with socket.create_connection((addr, addr_port), timeout=2):
                        proto = 'tcp'
                except OSError:
                    pass
                template = next((n.get('config','') for n in self.nodes if n.get('config')), '')
                if not template:
                    raise ValueError('暂无配置模板，请先刷新节点')
                cfg = re.sub(r'(?m)^proto\s+\w+', f'proto {proto}', template)
                cfg = re.sub(r'(?m)^remote\s+\S+\s+\d+', f'remote {addr} {addr_port}', cfg)
                return self.add_node(name or short, country, cfg)
            raise ValueError('找不到这个节点：opengw 域名可省略端口，其他地址请带端口，如 1.2.3.4:1194')
        hostname = (name or '').strip() or host
        node = {
            'id': f"manual_{host}_{port}_{proto}", 'hostname': hostname,
            'ip': host, 'remote_host': host, 'remote_port': port, 'proto': proto,
            'score': 0, 'ping': 0, 'speed': 0, 'num_vpn_sessions': 0,
            'uptime': 0, 'total_users': 0, 'total_traffic': 0, 'log_type': '',
            'operator': '手动添加', 'message': '',
            'country': (country or '').strip(), 'country_short': '',
            'config': config_text, 'ip_type': 'unknown', 'ip_type_reason': 'not_checked',
            'ip_type_confidence': 'low', 'ip_type_sources': [],
            'is_proxy': False, 'is_vpn': False, 'is_tor': False,
            'is_datacenter': False, 'is_mobile': False, 'is_hosting': False,
            'risk_score': None, 'company_type': '', 'abuse_type': '',
            'risk_level': 'unknown', 'risk_reasons': [], 'manual': True,
        }
        with self.lock:
            self._deleted_node_ids.discard(node['id'])
            nodes.save_deleted_node_ids(self._deleted_node_ids)
            self.nodes = nodes.merge_node_pool(self.nodes, [node])
            nodes.save_node_pool(self.nodes)
            pool = self.nodes
        self._event(f"手动添加节点 {hostname}（{host}:{port}/{proto}）")
        threading.Thread(target=self._classify, args=(pool,), daemon=True).start()
        return {'node_id': node['id'], 'node_pool_size': len(pool)}

    def delete_node(self, node_id: str) -> dict[str, Any]:
        with self.lock:
            if self.exit and self.exit.get('node_id') == node_id:
                raise ValueError('当前连接的节点不能删除，请先断开或切换')
            before = len(self.nodes)
            self.nodes = [n for n in self.nodes if n.get('id') != node_id]
            self._deleted_node_ids.add(node_id)
            nodes.save_deleted_node_ids(self._deleted_node_ids)
            nodes.save_node_pool(self.nodes)
            self._test_results.pop(node_id, None)
        self._event(f'已删除节点 {node_id}')
        return {'node_id': node_id, 'deleted': before != len(self.nodes), 'node_pool_size': len(self.nodes)}

    def classify_one(self, node_id: str) -> dict[str, Any]:
        node = self._find_node(node_id)
        nodes.enrich_ip_info([node])
        return node

    def connect(self, node_id: str) -> dict[str, Any]:
        with self._connection_lock:
            return self._connect(node_id)

    def queue_connection(self, node_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(request_id, str) or not 1 <= len(request_id) <= 128:
            raise ValueError('连接请求编号必须为 1 到 128 个字符')
        with self.lock:
            previous = self._connection_requests.get(request_id)
            if previous:
                if previous['node_id'] != node_id:
                    raise ValueError('连接请求编号已用于其他节点')
                return dict(previous)
            if self._stop.is_set():
                raise ValueError('服务正在停止')
            if self._connection_task['running']:
                raise ValueError('正在切换出口，请等待当前任务完成')
            node = self._find_node(node_id)
            if not self._routing_allows(node):
                raise ValueError('当前路由模式不允许连接该节点')
            task = {'id': request_id, 'node_id': node_id, 'state': 'queued',
                    'running': True, 'restored': False, 'message': '连接任务已接收'}
            self._connection_task = task
            self._connection_requests[request_id] = task
            while len(self._connection_requests) > 64:
                del self._connection_requests[next(iter(self._connection_requests))]
            self._event(f'连接任务 {request_id} 已接收，目标 {node_id}')
            return dict(task)

    def start_connection(self, request_id: str) -> None:
        # Called after the HTTP response is flushed, including a lost response.
        # The worker is independent of the browser connection's lifetime.
        with self.lock:
            task = self._connection_task
            if task.get('id') != request_id or task['state'] != 'queued':
                return
            task.update(state='connecting', message='正在连接新出口，网络可能暂时中断')
            self._connection_worker = threading.Thread(
                target=self._run_connection, args=(task,), daemon=True)
            self._connection_worker.start()

    def _run_connection(self, task: dict[str, Any]) -> None:
        with self._connection_lock:
            with self.lock:
                if self._stop.is_set() or not task['running']:
                    task.update(state='cancelled', running=False, message='连接任务已取消')
                    return
                previous_node = self.tunnel.active_node() if self.exit else None
            try:
                self._connect(task['node_id'])
            except Exception as exc:
                message = f'连接新出口失败：{exc}'
                restored = False
                with self.lock:
                    previous_still_active = bool(previous_node and self.exit and
                                                 self.exit.get('node_id') == previous_node['id'])
                if previous_node and not previous_still_active and not self._stop.is_set():
                    with self.lock:
                        task.update(state='restoring', message=message + '，正在恢复原出口')
                    self._event(task['message'])
                    restored, restore_note = self._restore_exit(previous_node, task['node_id'])
                    message += restore_note
                with self.lock:
                    task.update(state='failed', running=False, restored=restored, message=message)
                self._event(message)
            else:
                message = '出口连接完成，原协议凭据和订阅令牌保持不变'
                if self.exit and self.exit.get('protocol_error'):
                    message = '隧道已连接，但协议服务尚未就绪：' + self.exit['protocol_error']
                with self.lock:
                    task.update(state='succeeded', running=False, message=message)
                self._event(message)

    # --- routing settings (aimili-style proxy settings) ---
    def _routing_file(self):
        return config.DATA_DIR / 'routing.json'

    def _load_routing(self) -> dict[str, Any]:
        try:
            data = json.loads(self._routing_file().read_text(encoding='utf-8'))
        except Exception:
            data = {}
        return {
            'mode': data.get('mode') if data.get('mode') in ('auto','favorites','fixed_ip','fixed_region') else 'auto',
            'force_country': str(data.get('force_country') or ''),
            'fixed_node_id': str(data.get('fixed_node_id') or ''),
            'favorite_node_ids': [str(x) for x in data.get('favorite_node_ids', []) if x],
            'ip_type': data.get('ip_type') if data.get('ip_type') in ('all','residential','hosting') else 'all',
        }

    def _save_routing(self) -> None:
        try:
            config.DATA_DIR.mkdir(parents=True, exist_ok=True)
            tmp = self._routing_file().with_suffix('.tmp')
            tmp.write_text(json.dumps(self.routing, ensure_ascii=False), encoding='utf-8')
            tmp.replace(self._routing_file())
        except Exception:
            pass

    def _routing_allows(self, node: dict[str, Any]) -> bool:
        ip_type = self.routing.get('ip_type', 'all')
        if ip_type == 'residential' and not (node.get('ip_type') in ('residential','mobile') and node.get('ip_type_confidence') in ('medium','high')):
            return False
        if ip_type == 'hosting' and node.get('ip_type') != 'hosting':
            return False
        mode = self.routing.get('mode', 'auto')
        if mode == 'favorites':
            return str(node.get('id')) in self.routing.get('favorite_node_ids', [])
        if mode == 'fixed_region' and self.routing.get('force_country'):
            return str(node.get('country_short') or '').upper() == self.routing['force_country'].upper() or node.get('country') == self.routing['force_country']
        if mode == 'fixed_ip' and self.routing.get('fixed_node_id'):
            return str(node.get('id')) == self.routing['fixed_node_id']
        return True

    def set_routing(self, mode: str, force_country: str = '', ip_type: str = 'all') -> dict[str, Any]:
        if mode not in ('auto','favorites','fixed_ip','fixed_region'):
            raise ValueError('无效的路由模式')
        if mode == 'fixed_region' and not force_country:
            raise ValueError('请选择要锁定的国家')
        if mode == 'fixed_ip' and not (self.exit and self.exit.get('node_id')):
            raise ValueError('启用固定 IP 前，请先连接一个要锁定的节点')
        with self.lock:
            self.routing['mode'] = mode
            self.routing['ip_type'] = ip_type if ip_type in ('all','residential','hosting') else 'all'
            self.routing['force_country'] = force_country if mode == 'fixed_region' else ''
            if mode == 'fixed_ip':
                self.routing['fixed_node_id'] = str(self.exit['node_id'])
            self._save_routing()
            active = dict(self.exit) if self.exit else None
        self._event(f'路由模式已更新：{mode}')
        if active:
            try:
                node = self._find_node(str(active['node_id']))
            except Exception:
                node = active
            if not self._routing_allows(node):
                self.disconnect()
                self._event('当前出口不符合新路由规则，已断开')
        return dict(self.routing)

    def toggle_favorite(self, node_id: str) -> dict[str, Any]:
        with self.lock:
            favs = self.routing.setdefault('favorite_node_ids', [])
            if node_id in favs:
                favs.remove(node_id)
            else:
                favs.append(node_id)
            self._save_routing()
            return {'favorite_node_ids': list(favs)}

    def _restore_exit(self, previous_node: dict[str, Any], failed_node_id: str) -> tuple[bool, str]:
        """Retry the previous exit, then fall back to other nodes.

        A single AUTH_FAILED on restore used to leave the VPS with no exit
        and the protocol gateway stopped, which clients see as 503.
        """
        last_error: Exception | None = None
        for attempt in range(1, self._restore_attempts + 1):
            if self._stop.is_set():
                break
            try:
                self._connect(str(previous_node['id']), node=previous_node)
                note = '；已重新连接原出口'
                if attempt > 1:
                    note += f'（第 {attempt} 次尝试）'
                if self.exit and self.exit.get('protocol_error'):
                    note += '，但协议服务尚未就绪：' + self.exit['protocol_error']
                return True, note
            except Exception as exc:
                last_error = exc
                self._event(f'恢复原出口第 {attempt} 次失败：{exc}')
                if attempt < self._restore_attempts:
                    self._stop.wait(self._restore_delay)
        with self.lock:
            candidates = [dict(n) for n in self.nodes
                          if n.get('id') not in (failed_node_id, previous_node.get('id'))
                          and n.get('config')
                          and self._routing_allows(n)
                          and (not self.residential_only or (n.get('ip_type') == 'residential' and n.get('risk_level') != 'high'))]
        standby = list(self._standby_ids)
        candidates.sort(key=lambda n: (0 if str(n.get('id')) in standby else 1, n.get('ping') if isinstance(n.get('ping'), (int, float)) else 10**9))
        for candidate in candidates[:self._fallback_limit]:
            if self._stop.is_set():
                break
            try:
                self._connect(str(candidate['id']), node=candidate)
                return True, f"；原出口恢复失败，已切换到备用出口 {candidate.get('hostname') or candidate['id']}"
            except Exception as exc:
                last_error = exc
                self._event(f"备用出口 {candidate.get('hostname') or candidate['id']} 连接失败：{exc}")
        return False, f'；恢复原出口也失败：{last_error}'

    def _connect(self, node_id: str, node: dict[str, Any] | None = None) -> dict[str, Any]:
        node = node if node is not None else self.classify_one(node_id)
        if self.residential_only and node.get("ip_type") != "residential":
            raise ValueError("已开启仅家宽筛选，该节点类型不符合条件")
        if self.residential_only and node.get("risk_level") == "high":
            raise ValueError("该家宽节点风险过高，已被仅家宽筛选排除")
        if not self._routing_allows(node):
            raise ValueError("当前路由模式不允许连接该节点")
        # Keep the public protocol credentials while switching the VPN
        # underneath it. Restart sing-box after the new tunnel is ready to
        # recreate outbound sockets against the replacement interface.
        self._disconnect(preserve_credentials=True)
        hostname = str(node.get("hostname") or node_id)
        self._event(f"正在连接 {hostname}")
        try:
            self.tunnel.connect(node)
            port = config.PROXY_BASE_PORT
            retained = self._retained_protocol_credentials or {}
            username = retained.get('socks_username') or (
                "ew" + secrets.token_urlsafe(6).replace("-", "a").replace("_", "b")[:8])
            password = retained.get('socks_password') or secrets.token_urlsafe(18)
            proxy = self.proxy_settings.snapshot()
            if self._retained_protocol_credentials:
                protocol_credentials = {
                    key: self._retained_protocol_credentials[key]
                    for key in ('vless_uuid', 'vmess_uuid', 'trojan_password',
                                'subscription_token')}
            else:
                protocol_credentials = self.protocols.new_credentials()
                self._retained_protocol_credentials = {
                    **protocol_credentials,
                    'socks_username': username, 'socks_password': password}
                self._save_persistent_credentials()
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
            # VPN exit. Keep the previous identity for the next node attempt.
            self.protocols.stop()
            self.tunnel.disconnect()
            self._event(f"连接 {hostname} 失败：{exc}")
            raise
        with self.lock:
            self._retained_protocol_credentials = dict(protocol_credentials)
            self.socks = socks
            self.exit = {
                "id": secrets.token_hex(8), "node_id": node_id, "hostname": node.get("hostname"),
                "port": port, "username": username, "password": password, "status": "up",
                **protocol_credentials,
                'proxy_host': proxy['public_host'] if proxy['remote_enabled'] else '127.0.0.1',
                'remote_enabled': proxy['remote_enabled'],
                "ip": node.get("ip"), "country": node.get("country", ""),
                "country_short": node.get("country_short", ""), "ip_type": node.get("ip_type", "unknown"),
                "ip_type_reason": node.get("ip_type_reason", ""),
                "ip_type_confidence": node.get("ip_type_confidence", "low"),
                "ip_type_sources": node.get("ip_type_sources", []),
                "risk_level": node.get("risk_level", "unknown"),
                "risk_reasons": node.get("risk_reasons", []),
                "num_vpn_sessions": node.get("num_vpn_sessions", 0),
                "total_users": node.get("total_users", 0),
            }
            self._write_access_file(self.exit)
        # The gateway was stopped during handoff, so always start it after the
        # replacement tunnel is ready, while reusing the preserved credentials.
        generation = self.tunnel.status().get('generation', 0)
        protocol_error = self._start_protocol_safely(protocol_credentials)
        if not protocol_error:
            self._protocol_generation = generation
        self._protocol_retry_at = time.monotonic() + 5
        self._egress_failures = 0
        self._egress_probe_at = time.monotonic() + self._egress_probe_interval
        if protocol_error:
            self._event(f'OpenVPN 已连接，但协议服务未就绪：{protocol_error}')
        with self.lock:
            if self.exit:
                self.exit['protocol_error'] = protocol_error
                self._write_access_file(self.exit)
        self._refresh_subscription_safely()
        self._event(f"已连接 {node.get('hostname')}，SOCKS5 监听 {proxy['listen_host']}:{port}")
        return self._public_exit() or {}

    def disconnect(self) -> None:
        with self._connection_lock:
            with self.lock:
                if self._connection_task['running']:
                    self._connection_task.update(state='cancelled', running=False,
                                                 message='连接任务已取消')
            self._disconnect()

    def _disconnect(self, preserve_credentials: bool = False) -> None:
        self._protocol_generation = None
        self._protocol_retry_at = 0.0
        with self.lock:
            keys = ('vless_uuid', 'vmess_uuid', 'trojan_password', 'subscription_token')
            if self.exit and all(key in self.exit for key in keys):
                retained = {key: self.exit[key] for key in keys}
                retained['socks_username'] = self.exit.get('username', '')
                retained['socks_password'] = self.exit.get('password', '')
                self._retained_protocol_credentials = retained
                self._save_persistent_credentials()
            socks, self.socks = self.socks, None
            had_exit = self.exit is not None or self.tunnel.active_node() is not None
            self.exit = None
            self._clear_access_file()
        if socks:
            socks.stop()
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

    @staticmethod
    def _node_label(exit_data: dict[str, Any] | None) -> str:
        if not exit_data:
            return ''
        country = exit_data.get('country') or exit_data.get('country_short') or ''
        ip = exit_data.get('ip') or ''
        return ' '.join(x for x in (str(country), str(ip)) if x)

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
            return self.protocols.subscription(self.protocols.links(str(protocol['domain']), socks, self._node_label(self.exit)))

    def set_residential_only(self, enabled: bool) -> None:
        with self._connection_lock:
            with self.lock:
                self.residential_only = bool(enabled)
                active = dict(self.exit) if self.exit else None
            if enabled and active:
                try:
                    node = self._find_node(str(active["node_id"]))
                except ValueError:
                    node = active
                if node.get("ip_type") != "residential" or node.get("risk_level") == "high":
                    self.disconnect()
                    self._event("仅家宽已开启，已断开不符合条件的出口")

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            current = self.tunnel.status()
            # Reads must not tear down a gateway during OpenVPN's soft
            # reconnect, or race the start of a replacement connection.
            public_exit = self._public_exit()
            if public_exit:
                public_exit['status'] = current['status']
            supported, reason = self.tunnel.supported()
            visible_all = nodes.filter_candidates(self.nodes, self.residential_only)
            visible = visible_all
            country_counts: dict[str, dict[str, Any]] = {}
            for n in visible_all:
                code = str(n.get("country_short") or "")
                if code:
                    entry = country_counts.setdefault(
                        code, {"country": n.get("country") or code, "count": 0})
                    entry["count"] += 1
            return {
                "version": config.VERSION, "demo": False, "platform_supported": supported,
                "platform_reason": reason, "residential_only": self.residential_only,
                "refreshing": self.refreshing, "last_refresh": self.last_refresh,
                "source": self.source, "source_stale": bool(self.last_refresh and time.time() - self.last_refresh > config.FETCH_INTERVAL * 2),
                "error": self.error, "nodes": [self._public_node(n) for n in visible],
                "country_counts": country_counts, "node_pool_size": len(self.nodes),
                "exit": public_exit, "events": list(self.events),
                "tunnel_status": current["status"], "tunnel_log": current.get("log", []),
                "update": self.updater.snapshot(),
                'proxy_settings': self.proxy_settings.snapshot(),
                'protocol_settings': self._safe_protocol_settings(),
                'protocol_status': self.protocols.status(),
                'connection_task': dict(self._connection_task),
                'test_results': dict(self._test_results),
                'testing_node_id': self._testing_node_id, 'standby_node_ids': list(self._standby_ids), 'routing': dict(self.routing),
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
                result.update(links=self.protocols.links(str(protocol['domain']), socks, self._node_label(self.exit)),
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
            "risk_level", "risk_reasons", "risk_score", "is_proxy", "is_vpn", "is_tor",
            "num_vpn_sessions", "total_users", "first_seen", "last_seen",
        )}
