"""认证 SOCKS5 TCP CONNECT 服务端。UDP ASSOCIATE 当前明确拒绝。"""

from __future__ import annotations

import ipaddress
import socket
import socketserver
import struct
import threading
from typing import Callable


def _connect_upstream(host: str, port: int, interface: str = "") -> socket.socket:
    """Connect to an IPv4 destination through the requested Linux interface."""
    addresses = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    last_error: OSError | None = None
    for family, socktype, proto, _canonname, sockaddr in addresses:
        upstream = socket.socket(family, socktype, proto)
        try:
            if interface:
                bind_to_device = getattr(socket, "SO_BINDTODEVICE", None)
                if bind_to_device is None:
                    raise OSError("当前系统不支持按网卡绑定代理出口")
                upstream.setsockopt(socket.SOL_SOCKET, bind_to_device,
                                    interface.encode("ascii") + b"\0")
            upstream.settimeout(15)
            upstream.connect(sockaddr)
            return upstream
        except OSError as exc:
            last_error = exc
            upstream.close()
    raise last_error or OSError("无法解析代理目标")


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("客户端提前断开")
        data.extend(chunk)
    return bytes(data)


def _reply(client: socket.socket, code: int) -> None:
    client.sendall(b"\x05" + bytes([code]) + b"\x00\x01\x00\x00\x00\x00\x00\x00")


def _relay(left: socket.socket, right: socket.socket) -> None:
    sockets = (left, right)
    try:
        while True:
            readable, _, _ = __import__("select").select(sockets, [], [], 300)
            if not readable:
                return
            for source in readable:
                target = right if source is left else left
                data = source.recv(65536)
                if not data:
                    return
                target.sendall(data)
    except (OSError, ValueError):
        return
    finally:
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


class Socks5Server:
    """单个认证 SOCKS5 监听器，远程访问按来源 IPv4 网段限制。"""
    def __init__(self, port: int, username: str, password: str,
                 tunnel_ready: Callable[[], bool], host: str = "127.0.0.1",
                 allowed_sources: list[str] | None = None,
                 restrict_sources: bool = False, outbound_interface: str = "") -> None:
        self.port = port
        self.username = username.encode("utf-8")
        self.password = password.encode("utf-8")
        self.tunnel_ready = tunnel_ready
        self.host = host
        self.restrict_sources = restrict_sources
        self.outbound_interface = outbound_interface
        self.allowed_sources = tuple(ipaddress.IPv4Network(item) for item in
                                     (allowed_sources if allowed_sources is not None else ['127.0.0.0/8']))
        self._clients: set[socket.socket] = set()
        self._clients_lock = threading.Lock()
        self._stopping = threading.Event()
        self._server: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        owner = self
        self._stopping.clear()

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

            def verify_request(self, request: socket.socket, client_address: tuple) -> bool:
                if owner.host != '127.0.0.1' and not owner.restrict_sources:
                    return True
                address = ipaddress.IPv4Address(client_address[0])
                return any(address in net for net in owner.allowed_sources)

        class Handler(socketserver.BaseRequestHandler):
            def setup(self) -> None:
                with owner._clients_lock:
                    if owner._stopping.is_set():
                        self.request.close()
                    else:
                        owner._clients.add(self.request)

            def finish(self) -> None:
                with owner._clients_lock:
                    owner._clients.discard(self.request)

            def handle(self) -> None:
                client: socket.socket = self.request
                upstream = None
                try:
                    client.settimeout(20)
                    version, count = _read_exact(client, 2)
                    methods = _read_exact(client, count)
                    if version != 5 or 2 not in methods:
                        client.sendall(b"\x05\xff")
                        return
                    client.sendall(b"\x05\x02")
                    version, ulen = _read_exact(client, 2)
                    user = _read_exact(client, ulen)
                    plen = _read_exact(client, 1)[0]
                    password = _read_exact(client, plen)
                    if version != 1 or user != owner.username or password != owner.password:
                        client.sendall(b"\x01\x01")
                        return
                    client.sendall(b"\x01\x00")
                    ver, command, reserved, atyp = _read_exact(client, 4)
                    if ver != 5 or reserved != 0:
                        _reply(client, 1)
                        return
                    if command != 1:
                        _reply(client, 7 if command in (2, 3) else 8)
                        return
                    if atyp == 1:
                        host = socket.inet_ntop(socket.AF_INET, _read_exact(client, 4))
                    elif atyp == 3:
                        length = _read_exact(client, 1)[0]
                        host = _read_exact(client, length).decode("idna")
                    elif atyp == 4:
                        # The OpenVPN route managed by ExitWeave is IPv4-only.
                        # Reject IPv6 destinations so the VPS native IPv6 route
                        # cannot become an unintentional proxy leak.
                        _read_exact(client, 16)
                        _reply(client, 8)
                        return
                    else:
                        _reply(client, 8)
                        return
                    port = struct.unpack("!H", _read_exact(client, 2))[0]
                    if not owner.tunnel_ready():
                        _reply(client, 4)
                        return
                    try:
                        upstream = _connect_upstream(host, port, owner.outbound_interface)
                    except OSError:
                        _reply(client, 5)
                        return
                    client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                    client.settimeout(None)
                    _relay(client, upstream)
                except (OSError, ValueError, UnicodeError, ConnectionError):
                    return
                finally:
                    if upstream is not None:
                        upstream.close()

        self._server = Server((self.host, self.port), Handler, bind_and_activate=True)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stopping.set()
        server, self._server = self._server, None
        if server:
            server.shutdown()
            with self._clients_lock:
                for client in self._clients:
                    try:
                        client.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    client.close()
                self._clients.clear()
            server.server_close()

