from __future__ import annotations

import http.server
import socket
import socketserver
import threading
import unittest

from app.models import Proxy
from app.proxy_gateway import LocalProxyGateway


class _OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = ("origin:" + self.path).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class _RecordingProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(4096)
            if not chunk:
                return
            data += chunk
        self.server.received.append(data.split(b"\r\n", 1)[0])
        body = b"upstream-proxy-ok"
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n" + body
        )


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(4096)
            if not data:
                return
            self.request.sendall(data)


class TestLocalProxyGateway(unittest.TestCase):
    def setUp(self):
        self.gateway = LocalProxyGateway(port=0, socks_port=0)
        self.addCleanup(self.gateway.stop)

    def test_binds_only_to_loopback(self):
        ok, message = self.gateway.start(None)
        self.assertTrue(ok, message)
        self.assertEqual(self.gateway._server.server_address[0], "127.0.0.1")
        self.assertEqual(self.gateway._socks_server.server_address[0], "127.0.0.1")
        self.assertTrue(self.gateway.running)

    def test_http_request_goes_direct_when_proxy_is_off(self):
        origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(origin.server_close)
        self.addCleanup(origin.shutdown)

        ok, message = self.gateway.start(None)
        self.assertTrue(ok, message)
        client = socket.create_connection(("127.0.0.1", self.gateway.port), timeout=3)
        self.addCleanup(client.close)
        client.sendall(
            f"GET http://127.0.0.1:{origin.server_address[1]}/check?q=1 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{origin.server_address[1]}\r\nConnection: close\r\n\r\n".encode()
        )
        response = b""
        while True:
            part = client.recv(4096)
            if not part:
                break
            response += part
        self.assertIn(b"200 OK", response)
        self.assertIn(b"origin:/check?q=1", response)

    def test_connect_tunnel_relays_bytes_when_proxy_is_off(self):
        echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoHandler)
        thread = threading.Thread(target=echo.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(echo.server_close)
        self.addCleanup(echo.shutdown)

        ok, message = self.gateway.start(None)
        self.assertTrue(ok, message)
        client = socket.create_connection(("127.0.0.1", self.gateway.port), timeout=3)
        self.addCleanup(client.close)
        client.settimeout(3)
        client.sendall(
            f"CONNECT 127.0.0.1:{echo.server_address[1]} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{echo.server_address[1]}\r\n\r\n".encode()
        )
        response = b""
        while b"\r\n\r\n" not in response:
            response += client.recv(1024)
        self.assertIn(b"200 Connection Established", response)
        client.sendall(b"gateway-echo-test")
        self.assertEqual(client.recv(64), b"gateway-echo-test")


    def test_socks5_connect_tunnel_relays_bytes_when_proxy_is_off(self):
        echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoHandler)
        thread = threading.Thread(target=echo.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(echo.server_close)
        self.addCleanup(echo.shutdown)

        ok, message = self.gateway.start(None)
        self.assertTrue(ok, message)
        client = socket.create_connection(("127.0.0.1", self.gateway.socks_port), timeout=3)
        self.addCleanup(client.close)
        client.settimeout(3)
        client.sendall(b"\x05\x01\x00")
        self.assertEqual(client.recv(2), b"\x05\x00")
        client.sendall(
            b"\x05\x01\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + echo.server_address[1].to_bytes(2, "big")
        )
        reply = b""
        while len(reply) < 10:
            reply += client.recv(10 - len(reply))
        self.assertEqual(reply[:2], b"\x05\x00")
        client.sendall(b"proxy-switcher-socks5-test")
        self.assertEqual(client.recv(64), b"proxy-switcher-socks5-test")


    def test_http_request_is_forwarded_through_selected_http_proxy(self):
        upstream = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _RecordingProxyHandler)
        upstream.received = []
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)

        proxy = Proxy("127.0.0.1", upstream.server_address[1], "http")
        ok, message = self.gateway.start(proxy)
        self.assertTrue(ok, message)
        client = socket.create_connection(("127.0.0.1", self.gateway.port), timeout=3)
        self.addCleanup(client.close)
        client.sendall(
            b"GET http://example.invalid/through-upstream HTTP/1.1\r\n"
            b"Host: example.invalid\r\nConnection: close\r\n\r\n"
        )
        response = b""
        while True:
            part = client.recv(4096)
            if not part:
                break
            response += part
        self.assertIn(b"upstream-proxy-ok", response)
        self.assertTrue(upstream.received)
        self.assertEqual(
            upstream.received[0],
            b"GET http://example.invalid/through-upstream HTTP/1.1",
        )

    def test_https_connect_is_tunneled_through_selected_http_proxy(self):
        class ConnectEchoHandler(socketserver.BaseRequestHandler):
            def handle(self):
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                self.server.received.append(data.split(b"\r\n", 1)[0])
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                while True:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    self.request.sendall(chunk)

        upstream = socketserver.ThreadingTCPServer(("127.0.0.1", 0), ConnectEchoHandler)
        upstream.received = []
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(upstream.server_close)
        self.addCleanup(upstream.shutdown)

        proxy = Proxy("127.0.0.1", upstream.server_address[1], "http")
        ok, message = self.gateway.start(proxy)
        self.assertTrue(ok, message)
        client = socket.create_connection(("127.0.0.1", self.gateway.port), timeout=3)
        self.addCleanup(client.close)
        client.settimeout(3)
        client.sendall(
            b"CONNECT example.invalid:443 HTTP/1.1\r\n"
            b"Host: example.invalid:443\r\n\r\n"
        )
        response = b""
        while b"\r\n\r\n" not in response:
            response += client.recv(1024)
        self.assertIn(b"200 Connection Established", response)
        client.sendall(b"tls-tunnel-payload")
        self.assertEqual(client.recv(64), b"tls-tunnel-payload")
        self.assertEqual(upstream.received[0], b"CONNECT example.invalid:443 HTTP/1.1")

    def test_selected_proxy_failure_never_falls_back_to_direct_connection(self):
        origin_requests = []

        class RecordingOriginHandler(_OriginHandler):
            def do_GET(self):
                origin_requests.append(self.path)
                super().do_GET()

        origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RecordingOriginHandler)
        origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
        origin_thread.start()
        self.addCleanup(origin.server_close)
        self.addCleanup(origin.shutdown)

        unavailable = socket.socket()
        unavailable.bind(("127.0.0.1", 0))
        dead_port = unavailable.getsockname()[1]
        unavailable.close()
        proxy = Proxy("127.0.0.1", dead_port, "http")
        ok, message = self.gateway.start(proxy)
        self.assertTrue(ok, message)

        client = socket.create_connection(("127.0.0.1", self.gateway.port), timeout=3)
        self.addCleanup(client.close)
        client.sendall(
            f"GET http://127.0.0.1:{origin.server_address[1]}/must-not-leak HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{origin.server_address[1]}\r\nConnection: close\r\n\r\n".encode()
        )
        response = b""
        while True:
            part = client.recv(4096)
            if not part:
                break
            response += part
        self.assertIn(b"502 Bad Gateway", response)
        self.assertEqual(origin_requests, [])

    def test_switch_to_direct_does_not_stop_listener(self):
        ok, message = self.gateway.start(None)
        self.assertTrue(ok, message)
        ok, message = self.gateway.set_direct()
        self.assertTrue(ok, message)
        self.assertTrue(self.gateway.running)
        self.assertIsNone(self.gateway.get_upstream())

    def test_port_conflict_is_reported_without_fallback_or_global_bind(self):
        occupied = socket.socket()
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        self.addCleanup(occupied.close)
        port = occupied.getsockname()[1]
        gateway = LocalProxyGateway(port=port, socks_port=0)
        ok, message = gateway.start(None)
        self.assertFalse(ok)
        self.assertIn(str(port), message)
        self.assertFalse(gateway.running)

    def test_gateway_rejects_invalid_port_binding_without_touching_system(self):
        gateway = LocalProxyGateway(port=65536, socks_port=0)
        ok, message = gateway.start(None)
        self.assertFalse(ok)
        self.assertIn("порт", message.lower())


if __name__ == "__main__":
    unittest.main()
