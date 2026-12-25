"""Optional sing-box gateways and client subscription generation."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import threading
import uuid
from urllib.parse import quote

from . import config


class ProtocolGateway:
    """Own protocol credentials, sing-box configuration and its process.

    `start` returns a human-readable failure instead of raising, so an unavailable
    optional protocol binary or certificate never disables the existing SOCKS5 exit.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._process: subprocess.Popen[str] | None = None
        self._domain = ''
        self._credentials: dict[str, str] = {}
        self._log: list[str] = []
        self._error = '尚未设置域名'

    @property
    def settings_path(self) -> Path:
        return config.DATA_DIR / 'protocol-settings.json'

    def settings(self) -> dict[str, str]:
        try:
            data = json.loads(self.settings_path.read_text(encoding='utf-8'))
            domain = data.get('domain', '') if isinstance(data, dict) else ''
        except FileNotFoundError:
            domain = ''
        except (OSError, ValueError):
            raise ValueError('协议设置文件无法读取')
        return {'domain': domain}

    def set_domain(self, domain: str) -> dict[str, str]:
        if not isinstance(domain, str):
            raise ValueError('域名必须是文本')
        domain = domain.strip().lower().rstrip('.')
        if (len(domain) > 253 or '.' not in domain or domain == 'localhost'
                or not all(__import__('re').fullmatch(
                    r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
                    for part in domain.split('.'))):
            raise ValueError('请填写有效域名，例如 proxy.example.com')
        self.settings_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.settings_path.with_suffix('.tmp')
        temporary.write_text(json.dumps({'domain': domain}, ensure_ascii=False) + '\n', encoding='utf-8')
        os.chmod(temporary, 0o600)
        temporary.replace(self.settings_path)
        with self._lock:
            self._domain = domain
        return {'domain': domain}

    def certificate_paths(self, domain: str | None = None) -> tuple[Path, Path]:
        domain = domain or self.settings()['domain']
        root = config.LETSENCRYPT_LIVE_DIR / domain
        return root / 'fullchain.pem', root / 'privkey.pem'

    def certificate_ready(self, domain: str | None = None) -> bool:
        try:
            cert, key = self.certificate_paths(domain)
            return cert.is_file() and key.is_file()
        except (ValueError, OSError):
            return False

    def request_certificate(self) -> dict[str, str]:
        domain = self.settings()['domain']
        if not domain:
            raise ValueError('先填写域名并保存')
        if not shutil.which(config.CERTBOT_BIN):
            raise RuntimeError('服务器没有 certbot。请在 VPS 重新运行安装脚本后重试')
        # Standalone HTTP-01 validation needs public TCP/80 to reach this VPS.
        command = [config.CERTBOT_BIN, 'certonly', '--standalone', '--non-interactive',
                   '--agree-tos', '--register-unsafely-without-email',
                   '--keep-until-expiring', '-d', domain]
        try:
            result = subprocess.run(command, check=True, capture_output=True, text=True,
                                    encoding='utf-8', errors='replace', timeout=240)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError('证书申请超时。请检查域名解析和 VPS 的 TCP 80 防火墙规则') from exc
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or exc.stdout or '').strip().splitlines()[-1:]
            raise RuntimeError('证书申请失败。请确认域名已指向 VPS，且 TCP 80 可以从公网访问'
                               + (f'（{detail[0][:240]}）' if detail else '')) from exc
        if not self.certificate_ready(domain):
            raise RuntimeError('certbot 已运行，但没有找到证书文件')
        return {'domain': domain, 'message': 'HTTPS 证书已准备好'}

    def new_credentials(self) -> dict[str, str]:
        return {'vless_uuid': str(uuid.uuid4()), 'vmess_uuid': str(uuid.uuid4()),
                'trojan_password': secrets.token_urlsafe(24),
                'subscription_token': secrets.token_urlsafe(32)}

    def config_document(self, domain: str, credentials: dict[str, str],
                        slots: list[dict] | None = None) -> dict:
        """One sing-box, legacy ports, one user per slot routed to its tun.

        slots: [{slot, interface, credentials}]; defaults to slot 1 only.
        """
        cert, key = self.certificate_paths(domain)
        tls = {'enabled': True, 'server_name': domain,
               'certificate_path': str(cert), 'key_path': str(key)}
        if not slots:
            slots = [{'slot': 1, 'interface': config.PROXY_INTERFACE,
                      'credentials': credentials}]
        inbounds = []
        for protocol, port, path, field in (
            ('vless', config.VLESS_PORT, '/exitweave-vless', 'vless_uuid'),
            ('vmess', config.VMESS_PORT, '/exitweave-vmess', 'vmess_uuid'),
            ('trojan', config.TROJAN_PORT, '/exitweave-trojan', 'trojan_password'),
        ):
            users = []
            for item in slots:
                cred = item['credentials']
                user = {'name': f"slot{item['slot']}"}
                user['uuid' if field.endswith('uuid') else 'password'] = cred[field]
                users.append(user)
            inbounds.append({'type': protocol, 'tag': protocol, 'listen': '0.0.0.0',
                             'listen_port': port, 'users': users, 'tls': dict(tls),
                             'transport': {'type': 'ws', 'path': path}})
        outbounds = [{'type': 'direct', 'tag': f"direct-slot{item['slot']}",
                      'bind_interface': item['interface'],
                      'domain_resolver': {'server': 'local', 'strategy': 'ipv4_only'}}
                     for item in slots]
        rules = [{'auth_user': [f"slot{item['slot']}"],
                  'outbound': f"direct-slot{item['slot']}"} for item in slots]
        return {'log': {'level': 'warn'},
                'dns': {'servers': [{'type': 'local', 'tag': 'local'}]},
                'inbounds': inbounds, 'outbounds': outbounds,
                'route': {'rules': rules, 'final': outbounds[0]['tag']}}

    def start(self, domain: str, credentials: dict[str, str],
              slots: list[dict] | None = None) -> str:
        with self._lock:
            self.stop()
            self._domain, self._credentials = domain, dict(credentials)
            if not self.certificate_ready(domain):
                self._error = '先把域名解析到 VPS，再申请 HTTPS 证书'
                return self._error
            if not shutil.which(config.SING_BOX_BIN):
                self._error = '服务器未安装 sing-box。请在 VPS 重新运行安装脚本'
                return self._error
            path = config.DATA_DIR / 'sing-box.json'
            path.write_text(json.dumps(self.config_document(domain, credentials, slots), indent=2) + '\n',
                            encoding='utf-8')
            os.chmod(path, 0o600)
            try:
                check = subprocess.run([config.SING_BOX_BIN, 'check', '-c', str(path)],
                                       check=True, capture_output=True, text=True, timeout=15)
                process = subprocess.Popen([config.SING_BOX_BIN, 'run', '-c', str(path)],
                                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                           text=True, encoding='utf-8', errors='replace', bufsize=1)
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                details = getattr(exc, 'stderr', '') or getattr(exc, 'stdout', '') or str(exc)
                self._error = 'sing-box 启动失败：' + str(details).strip()[-500:]
                return self._error
            self._process = process
            self._error = ''
            threading.Thread(target=self._read_output, args=(process,), daemon=True).start()
            return ''

    def _read_output(self, process: subprocess.Popen[str]) -> None:
        if process.stdout is None:
            return
        for line in process.stdout:
            with self._lock:
                self._log.append(line.rstrip()[:1000])
                self._log = self._log[-30:]

    def stop(self) -> None:
        process, self._process = self._process, None
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)

    def status(self) -> dict[str, object]:
        process = self._process
        running = process is not None and process.poll() is None
        return {'available': bool(running), 'domain': self._domain,
                'error': self._error, 'log': list(self._log[-10:])}

    def links(self, host: str, socks: dict[str, str] | None = None, label: str = '',
              credentials: dict[str, str] | None = None) -> dict[str, str]:
        name = label.strip() or 'ExitWeave'
        safe_name = quote(name, safe='')
        credentials = credentials or self._credentials
        domain = self._domain
        safe_domain = quote(domain, safe='.-')
        vless_id = credentials['vless_uuid']
        vless = (f"vless://{vless_id}@{safe_domain}:{config.VLESS_PORT}"
                 f"?encryption=none&security=tls&sni={safe_domain}"
                 f"&type=ws&host={safe_domain}&path=%2Fexitweave-vless#{safe_name}-VLESS")
        vmess_data = {'v': '2', 'ps': f'{name}-VMess', 'add': domain,
                      'port': str(config.VMESS_PORT), 'id': credentials['vmess_uuid'],
                      'aid': '0', 'scy': 'auto', 'net': 'ws', 'type': 'none',
                      'host': domain, 'path': '/exitweave-vmess', 'tls': 'tls', 'sni': domain}
        vmess = 'vmess://' + base64.b64encode(json.dumps(vmess_data, separators=(',', ':')).encode()).decode()
        trojan_password = quote(credentials['trojan_password'], safe='')
        trojan = (f"trojan://{trojan_password}@{safe_domain}:{config.TROJAN_PORT}"
                  f"?security=tls&sni={safe_domain}&type=ws&host={safe_domain}"
                  f'&path=%2Fexitweave-trojan#{safe_name}-Trojan')
        links = {'vless': vless, 'vmess': vmess, 'trojan': trojan}
        if socks and socks.get('remote_enabled'):
            user, password = quote(socks['username'], safe=''), quote(socks['password'], safe='')
            port = socks['port']
            links['socks5'] = f"socks5://{user}:{password}@{host}:{port}#{safe_name}-SOCKS5"
        return links

    @staticmethod
    def subscription(links: dict[str, str]) -> str:
        payload = '\n'.join(links.values()).encode('utf-8')
        return base64.b64encode(payload).decode('ascii')


def subscription_from_links(link_list: list[str]) -> str:
    return base64.b64encode('\n'.join(link_list).encode('utf-8')).decode('ascii')
