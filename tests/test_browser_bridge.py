import json
import threading
import unittest
from urllib.request import Request, urlopen

from app.browser_bridge import BrowserBridgeServer


class TestBrowserBridgeServer(unittest.TestCase):
    def test_status_endpoint_is_loopback_and_extension_scoped(self):
        state = {"enabled": True, "gateway_running": True, "proxy_port": 17890}
        bridge = BrowserBridgeServer(lambda: state, port=0)
        ok, message = bridge.start()
        self.assertTrue(ok, message)
        try:
            request = Request(
                f"http://127.0.0.1:{bridge.port}/v1/status",
                headers={"Origin": "chrome-extension://unit-test"},
            )
            with urlopen(request, timeout=2) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.headers.get("Access-Control-Allow-Origin"),
                                 "chrome-extension://unit-test")
                self.assertEqual(json.loads(response.read()), state)
        finally:
            bridge.stop()

    def test_status_allows_extension_host_permission_request_without_origin(self):
        bridge = BrowserBridgeServer(lambda: {"enabled": False}, port=0)
        ok, message = bridge.start()
        self.assertTrue(ok, message)
        try:
            request = Request(f"http://127.0.0.1:{bridge.port}/v1/status")
            with urlopen(request, timeout=2) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(json.loads(response.read()), {"enabled": False})
        finally:
            bridge.stop()

    def test_status_rejects_non_extension_origin(self):
        bridge = BrowserBridgeServer(lambda: {"enabled": False}, port=0)
        ok, message = bridge.start()
        self.assertTrue(ok, message)
        try:
            request = Request(
                f"http://127.0.0.1:{bridge.port}/v1/status",
                headers={"Origin": "https://example.com"},
            )
            with self.assertRaises(Exception):
                urlopen(request, timeout=2)
        finally:
            bridge.stop()


if __name__ == "__main__":
    unittest.main()
