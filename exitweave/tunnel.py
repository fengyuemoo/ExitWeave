"""OpenVPN 隧道生命周期管理（每槽位一个实例、一个 tun 设备）。

隧道使用 route-nopull：不接管主机默认路由，代理流量靠 SO_BINDTODEVICE /
sing-box bind_interface 绑定到本槽位的 tun 设备，多条隧道可并行。
"""

from __future__ import annotations

import os
import platform
import shutil
import re
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import config
from .management_route import configure as configure_management_route


class TunnelError(RuntimeError):
    pass


def _check_egress(interface: str) -> None:
    """Require a TCP connection through the VPN before accepting the tunnel."""
    # Anycast DNS IPs can stay reachable while general traffic times out,
    # so also probe ordinary web endpoints by resolved address.
    targets = ("1.1.1.1", "8.8.8.8", "9.9.9.9", "142.250.72.14", "93.184.215.14")

    def probe(address: str) -> str:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(5)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                interface.encode("ascii") + b"\0")
                sock.connect((address, 443))
            return ""
        except OSError as exc:
            return f"{address}:443 {exc}"

    with ThreadPoolExecutor(max_workers=len(targets)) as pool:
        errors = list(pool.map(probe, targets))
    tcp_ok = sum(1 for e in errors if not e)
    # Real HTTPS through the tunnel, as a browser would see it. ping0.cc
    # returns the exit IP as plain text.
    ping0_ok = False
    try:
        result = subprocess.run(
            ["curl", "-fsS", "--max-time", "10", "--interface", interface,
             "https://ping0.cc/ip/"],
            capture_output=True, text=True, timeout=12)
        ping0_ok = result.returncode == 0 and bool(
            re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", result.stdout))
    except (OSError, subprocess.TimeoutExpired):
        ping0_ok = False
    if not ping0_ok and tcp_ok < 3:
        raise TunnelError("OpenVPN 握手完成，但隧道出站探测失败：ping0.cc 不通 | "
                          + " | ".join(e for e in errors if e))


def _prepare_config(config_text: str) -> str:
    """Strip directives that make VPNGate tunnels drop shortly after connect.

    Some server configs carry ``inactive``/``ping`` settings that trigger an
    inactivity restart seconds after "Initialization Sequence Completed".
    """
    kept = []
    for line in config_text.splitlines():
        stripped = line.strip().lower()
        if stripped.startswith(('inactive', 'keepalive', 'ping ', 'ping-restart', 'ping-exit')):
            continue
        kept.append(line)
    kept.append('')
    kept.append('# ExitWeave: keep the tunnel alive, ignore pushed inactivity exits')
    kept.append('keepalive 10 60')
    kept.append('pull-filter ignore "inactive"')
    kept.append('verb 3')
    return '\n'.join(kept) + '\n'


class TunnelManager:
    def __init__(self, interface: str | None = None) -> None:
        self.interface = interface or config.PROXY_INTERFACE
        self._lock = threading.RLock()
        self._process: subprocess.Popen[str] | None = None
        self._config_path: Path | None = None
        self._node: dict[str, Any] | None = None
        self._log: list[str] = []
        self._connected_at: float | None = None
        # Monotonic across reconnects and manual switches, even if tun0 keeps
        # the same name. Consumers must recreate device-bound sockets.
        self._generation = 0

    @staticmethod
    def supported() -> tuple[bool, str]:
        if platform.system() != "Linux":
            return False, "真实隧道需要 Linux VPS，当前运行环境不受支持"
        if os.geteuid() != 0:
            return False, "OpenVPN 需要 root 权限或具备 TUN/路由权限的 capability"
        if not shutil.which(config.OPENVPN_BIN):
            return False, f"未找到 OpenVPN 可执行文件：{config.OPENVPN_BIN}"
        return True, ""

    def status(self) -> dict[str, Any]:
        with self._lock:
            alive = self._process is not None and self._process.poll() is None
            return {
                "status": "up" if alive and self._connected_at else "connecting" if alive else "down",
                "node_id": self._node.get("id") if self._node else None,
                "hostname": self._node.get("hostname") if self._node else None,
                "connected_at": self._connected_at,
                "generation": self._generation,
                "error": self._log[-1] if self._log and not alive else "",
                "log": self._log[-20:],
            }

    def probe_node(self, node: dict[str, Any], timeout: float = 40) -> dict[str, Any]:
        """Real tunnel test on a throwaway tun device (route-nopull).

        A TLS-only handshake is not enough: nodes can pass VERIFY OK and
        still never complete initialization or forward traffic.
        """
        if not node.get("config"):
            return {"ok": False, "message": "节点缺少 OpenVPN 配置"}
        fd, path = tempfile.mkstemp(prefix="exitweave-probe-", suffix=".ovpn",
                                     dir=config.DATA_DIR)
        process = None
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                config_text = "\n".join(
                    line for line in _prepare_config(str(node["config"])).splitlines()
                    if not line.strip().lower().startswith(("dev ", "dev-node")))
                stream.write(config_text)
                stream.write("\ndev tun99\npull-filter ignore \"redirect-gateway\"\npull-filter ignore \"route \"\n"
                             "connect-timeout 15\nverb 3\n")
            log_path = path + ".log"
            process = subprocess.Popen(
                [config.OPENVPN_BIN, "--config", path, "--auth-nocache",
                 "--connect-retry-max", "1", "--log", log_path],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL, start_new_session=True)
            deadline = time.monotonic() + timeout
            text = ""
            while time.monotonic() < deadline:
                try:
                    text = Path(log_path).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
                if "AUTH_FAILED" in text:
                    return {"ok": False, "message": "认证失败 AUTH_FAILED"}
                if "Initialization Sequence Completed" in text:
                    try:
                        _check_egress("tun99")
                    except TunnelError:
                        return {"ok": False, "message": "隧道已建立但出站不通"}
                    return {"ok": True, "message": "隧道与出站均正常，可连接"}
                if process.poll() is not None:
                    break
                time.sleep(0.5)
            try:
                text = Path(log_path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
            if "AUTH_FAILED" in text:
                return {"ok": False, "message": "认证失败 AUTH_FAILED"}
            tail = [line.strip() for line in text.splitlines() if line.strip()][-3:]
            detail = " | ".join(tail)[-220:] if tail else "无输出"
            return {"ok": False, "message": f"握手超时，节点不可用（{detail}）"}
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
            Path(path).unlink(missing_ok=True)
            Path(path + ".log").unlink(missing_ok=True)

    def connect(self, node: dict[str, Any], timeout: float = 45) -> None:
        supported, reason = self.supported()
        if not supported:
            raise TunnelError(reason)
        if not node.get("config"):
            raise TunnelError("节点缺少 OpenVPN 配置")
        self.disconnect()
        try:
            configure_management_route()
        except (OSError, subprocess.CalledProcessError, RuntimeError, ValueError) as exc:
            raise TunnelError(f"无法保护 VPS 管理流量，已取消连接：{exc}") from exc
        fd, path = tempfile.mkstemp(prefix="exitweave-", suffix=".ovpn", dir=config.DATA_DIR)
        self._config_path = Path(path)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                # Multi-slot: never take over the host default route. Each
                # slot owns one tun device and proxy traffic binds to it.
                text = "\n".join(
                    line for line in _prepare_config(str(node["config"])).splitlines()
                    if not line.strip().lower().startswith(("dev ", "dev-node")))
                stream.write(text)
                stream.write(f"\ndev {self.interface}\nroute-nopull\n")
            command = [config.OPENVPN_BIN, "--config", str(self._config_path), "--auth-nocache"]
            with self._lock:
                self._node = node
                self._log = []
                self._process = subprocess.Popen(
                    command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", bufsize=1,
                    start_new_session=True,
                )
                process = self._process
            deadline = time.monotonic() + timeout
            assert process.stdout is not None
            reader = threading.Thread(target=self._read_output, args=(process,), daemon=True)
            reader.start()
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise TunnelError("OpenVPN 进程退出：" + " | ".join(self._log[-5:]))
                with self._lock:
                    ready = self._process is process and self._connected_at is not None
                if ready:
                    _check_egress(self.interface)
                    with self._lock:
                        if self._process is not process or self._connected_at is None or process.poll() is not None:
                            raise TunnelError("出站探测期间 OpenVPN 已断开")
                    return
                time.sleep(0.1)
            raise TunnelError("等待 OpenVPN 握手超时")
        except Exception:
            self.disconnect()
            raise

    def _read_output(self, process: subprocess.Popen[str]) -> None:
        if process.stdout is None:
            return
        for line in process.stdout:
            with self._lock:
                # A terminated reader can still drain buffered output. It
                # must not change the replacement process's readiness.
                if process is not self._process:
                    return
                self._log.append(line.rstrip())
                self._log = self._log[-100:]
                if "Initialization Sequence Completed" in line:
                    self._connected_at = time.time()
                    self._generation += 1
                elif any(marker in line for marker in (
                    'process restarting', 'Restart pause,',
                    'Closing TUN/TAP interface', 'TUN/TAP device ',
                    'Inactivity timeout', 'SIGUSR1', 'restarting',
                )):
                    self._connected_at = None

    def disconnect(self) -> None:
        with self._lock:
            process, path = self._process, self._config_path
            self._process = None
            self._config_path = None
            self._node = None
            self._connected_at = None
        if process and process.poll() is None:
            try:
                process.terminate()
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        if path:
            path.unlink(missing_ok=True)

    def egress_ok(self) -> bool:
        try:
            _check_egress(self.interface)
            return True
        except Exception:
            return False

    def active_node(self) -> dict[str, Any] | None:
        with self._lock:
            return dict(self._node) if self._node else None
