"""Loopback-only read-only control API for the browser companion extension."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class BrowserBridgeServer:
    """Expose app state to the browser extension; never accepts control commands."""

    def __init__(self, state_provider: Callable[[], dict], host: str = "127.0.0.1",
                 port: int = 17892):
        self.state_provider = state_provider
        self.host = host
        self.port = int(port)
        self.server = None
        self.thread = None
        self.last_error = ""

    @staticmethod
    def _allowed_origin(origin: str) -> bool:
        # Chromium extension service-worker fetches can omit Origin when the
        # destination is covered by host_permissions. Web-page Origins are denied.
        return (not origin or origin.startswith("chrome-extension://")
                or origin.startswith("moz-extension://"))

    def start(self) -> tuple[bool, str]:
        if self.server is not None:
            return True, f"Browser bridge API слушает {self.host}:{self.port}"
        provider = self.state_provider
        allowed = self._allowed_origin

        class Handler(BaseHTTPRequestHandler):
            def _cors(self):
                origin = self.headers.get("Origin", "")
                if not allowed(origin):
                    return False
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Allow-Private-Network", "true")
                return True

            def do_OPTIONS(self):
                origin = self.headers.get("Origin", "")
                if not allowed(origin):
                    print("BrowserBridge rejected OPTIONS origin:", repr(origin), flush=True)
                    self.send_error(403)
                    return
                self.send_response(204)
                self._cors()
                self.end_headers()

            def do_GET(self):
                if self.path != "/v1/status":
                    self.send_error(404)
                    return
                host_header = self.headers.get("Host", "")
                if host_header not in (f"127.0.0.1:{self.server.server_port}",
                                       f"localhost:{self.server.server_port}"):
                    print("BrowserBridge rejected Host:", repr(host_header), flush=True)
                    self.send_error(400)
                    return
                origin = self.headers.get("Origin", "")
                if not allowed(origin):
                    print("BrowserBridge rejected GET origin:", repr(origin), flush=True)
                    self.send_error(403)
                    return
                try:
                    payload = json.dumps(provider(), separators=(",", ":")).encode("utf-8")
                except Exception:
                    self.send_error(503)
                    return
                self.send_response(200)
                self._cors()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store, max-age=0")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, _format, *_args):
                return

        try:
            self.server = _Server((self.host, self.port), Handler)
            self.port = self.server.server_port
            self.thread = threading.Thread(target=self.server.serve_forever,
                                           name="browser-bridge-api", daemon=True)
            self.thread.start()
            return True, f"Browser bridge API запущен на {self.host}:{self.port}"
        except OSError as exc:
            self.last_error = str(exc)
            self.server = None
            return False, f"Не удалось запустить API браузерного расширения: {exc}"

    def stop(self) -> None:
        server, self.server = self.server, None
        if server is not None:
            server.shutdown()
            server.server_close()
        thread, self.thread = self.thread, None
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.0)
