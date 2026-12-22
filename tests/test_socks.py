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


if __name__ == "__main__":
    unittest.main()
