import socket
import socketserver
import threading
import unittest

from exitweave.socks import Socks5Server


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(1024)
        self.request.sendall(data)


class SocksProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.echo = socketserver.TCPServer(("127.0.0.1", 0), EchoHandler)
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.echo.shutdown()
        cls.echo.server_close()

    def setUp(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        self.port = probe.getsockname()[1]
        probe.close()
        self.server = Socks5Server(self.port, "user", "password", lambda: True)
        self.server.start()

    def tearDown(self):
        self.server.stop()

    def test_authenticated_tcp_connect_relays_data(self):
        with socket.create_connection(("127.0.0.1", self.port)) as client:
            client.sendall(b"\x05\x01\x02")
            self.assertEqual(client.recv(2), b"\x05\x02")
            client.sendall(b"\x01\x04user\x08password")
            self.assertEqual(client.recv(2), b"\x01\x00")
            port = self.echo.server_address[1]
            client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
            self.assertEqual(client.recv(10)[:2], b"\x05\x00")
            client.sendall(b"hello")
            self.assertEqual(client.recv(5), b"hello")

    def test_wrong_password_is_rejected(self):
        with socket.create_connection(("127.0.0.1", self.port)) as client:
            client.sendall(b"\x05\x01\x02")
            self.assertEqual(client.recv(2), b"\x05\x02")
            client.sendall(b"\x01\x04user\x05wrong")
            self.assertEqual(client.recv(2), b"\x01\x01")

    def test_udp_associate_is_rejected(self):
        with socket.create_connection(("127.0.0.1", self.port)) as client:
            client.sendall(b"\x05\x01\x02")
            client.recv(2)
            client.sendall(b"\x01\x04user\x08password")
            client.recv(2)
            client.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            self.assertEqual(client.recv(10)[1], 7)

    def test_no_authentication_method_is_rejected(self):
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as client:
            client.sendall(b'\x05\x01\x00')
            self.assertEqual(client.recv(2), b'\x05\xff')

    def test_wildcard_listener_requires_source_allowlist(self):
        server = Socks5Server(self.port, 'user', 'password', lambda: True, host='0.0.0.0')
        self.assertFalse(server.restrict_sources)

    def test_unlisted_source_is_closed_before_authentication(self):
        self.server.stop()
        self.server = Socks5Server(self.port, 'user', 'password', lambda: True,
                                   host='0.0.0.0', allowed_sources=['203.0.113.9/32'],
                                   restrict_sources=True)
        self.server.start()
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as client:
            self.assertEqual(client.recv(2), b'')

    def test_allowed_source_can_relay_through_wildcard_listener(self):
        self.server.stop()
        self.server = Socks5Server(self.port, 'user', 'password', lambda: True,
                                   host='0.0.0.0', allowed_sources=['127.0.0.1/32'],
                                   restrict_sources=True)
        self.server.start()
        self.test_authenticated_tcp_connect_relays_data()

    def test_stop_closes_existing_authenticated_session(self):
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as client:
            client.sendall(b'\x05\x01\x02')
            self.assertEqual(client.recv(2), b'\x05\x02')
            client.sendall(b'\x01\x04user\x08password')
            self.assertEqual(client.recv(2), b'\x01\x00')
            self.server.stop()
            self.assertEqual(client.recv(10), b'')

    def test_tunnel_down_rejects_connect(self):
        self.server.tunnel_ready = lambda: False
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as client:
            client.sendall(b'\x05\x01\x02')
            self.assertEqual(client.recv(2), b'\x05\x02')
            client.sendall(b'\x01\x04user\x08password')
            self.assertEqual(client.recv(2), b'\x01\x00')
            client.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01'
                           + self.echo.server_address[1].to_bytes(2, 'big'))
            self.assertEqual(client.recv(10)[1], 4)

    def test_ipv6_destination_is_rejected_to_prevent_native_ipv6_leak(self):
        with socket.create_connection(("127.0.0.1", self.port)) as client:
            client.sendall(b"\x05\x01\x02")
            self.assertEqual(client.recv(2), b"\x05\x02")
            client.sendall(b"\x01\x04user\x08password")
            self.assertEqual(client.recv(2), b"\x01\x00")
            client.sendall(b"\x05\x01\x00\x04" + (b"\x00" * 16) + b"\x01\xbb")
            self.assertEqual(client.recv(10)[1], 8)


if __name__ == "__main__":
    unittest.main()
