"""持久化远程代理设置。未开启时仅监听回环地址。"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path


class ProxySettings:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._data = self._validate(False, '', '')
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding='utf-8'))
                if not isinstance(data, dict):
                    raise ValueError('配置必须为 JSON 对象')
                self._data = self._validate(data['remote_enabled'], data['public_host'],
                                            data['allowed_sources'])
            except (ValueError, KeyError, TypeError) as exc:
                raise ValueError(f'远程代理配置无效，请检查 {path}：{exc}') from exc

    @staticmethod
    def _validate(enabled: bool, host: str, sources: str | list[str]) -> dict:
        if not isinstance(enabled, bool) or not isinstance(host, str):
            raise ValueError('远程开关必须为布尔值，VPS 地址必须为文本')
        host = host.strip().lower().rstrip('.')
        if not isinstance(sources, (str, list)):
            raise ValueError('允许来源必须为 IPv4 地址或网段')
        parts = re.split(r'[\s,]+', sources.strip()) if isinstance(sources, str) else sources
        networks = []
        for part in parts:
            if not isinstance(part, str):
                raise ValueError('允许来源必须为 IPv4 地址或网段')
            if not part:
                continue
            try:
                network = ipaddress.IPv4Network(part, strict=False)
            except ValueError as exc:
                raise ValueError(f'无效的来源 IPv4 地址或网段：{part}') from exc
            if network.prefixlen == 0:
                raise ValueError('请限制允许来源，不能填写 0.0.0.0/0')
            if str(network) not in networks:
                networks.append(str(network))
        if host:
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                if (len(host) > 253 or host == 'localhost' or host.endswith('.localhost')
                        or re.fullmatch(r'[0-9.]+', host)
                        or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                   for label in host.split('.'))):
                    raise ValueError('请填写 VPS 公网 IPv4 或域名，不要带协议和端口')
            else:
                if (address.version != 4 or address.is_loopback or address.is_unspecified
                        or address.is_multicast or address.is_link_local):
                    raise ValueError('请填写 VPS 公网 IPv4 或域名')
        if enabled and (not host or not networks):
            raise ValueError('开启远程访问时，必须填写 VPS 地址和允许连接的来源 IP')
        return {'remote_enabled': enabled, 'public_host': host, 'allowed_sources': networks,
                'listen_host': '0.0.0.0' if enabled else '127.0.0.1'}

    def snapshot(self) -> dict:
        return {**self._data, 'allowed_sources': list(self._data['allowed_sources'])}

    def save(self, enabled: bool, host: str, sources: str | list[str]) -> None:
        data = self._validate(enabled, host, sources)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(dir=self.path.parent, prefix='.proxy-')
        try:
            with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
                json.dump(data, output, ensure_ascii=False, indent=2)
                output.write('\n')
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        self._data = data
