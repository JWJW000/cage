#!/usr/bin/env python3
"""Localhost HTTP JSON-RPC MCP + mock quota server for direct-first E2E testing."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading


class FakeMcpHttpServer:
    """In-process localhost HTTP MCP + mock subscription quota server."""

    def __init__(self, tools=None, sse_mode: bool = False, quota_payload=None, delay_secs: float = 0.0):
        self.tools = tools if tools is not None else [
            {
                "name": "http_lookup",
                "description": "Lookup local reference documentation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "required": ["query"],
                },
            }
        ]
        self.sse_mode = sse_mode
        self.delay_secs = delay_secs
        self.quota_payload = quota_payload or {
            "provider": "Claude",
            "plan": "Max",
            "window_label": "5h",
            "used_pct": 42.5,
            "remaining_pct": 57.5,
            "reset_at_iso": "2026-12-01T12:00:00Z",
            "reset_in_secs": 3600,
        }
        self.requests = []
        self._server = None
        self._thread = None

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def mcp_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    @property
    def quota_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/quota"

    def __enter__(self):
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_GET(self):  # noqa: N802
                parent.requests.append(("GET", self.path))
                if self.path == "/health":
                    body = json.dumps({"status": "ok"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/quota"):
                    body = json.dumps(parent.quota_payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):  # noqa: N802
                import time

                if parent.delay_secs > 0:
                    time.sleep(parent.delay_secs)
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                parent.requests.append(("POST", self.path))
                req = json.loads(raw)
                method = req.get("method", "")
                msg_id = req.get("id")
                if msg_id is None:
                    self.send_response(202)
                    self.end_headers()
                    return

                if method == "initialize":
                    resp = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "fake-mcp-http", "version": "1.0.0"},
                        },
                    }
                elif method == "tools/list":
                    resp = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {"tools": parent.tools},
                    }
                else:
                    resp = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32601, "message": f"Method not found: {method}"},
                    }

                if parent.sse_mode or "text/event-stream" in (self.headers.get("Accept") or ""):
                    body = f"event: message\ndata: {json.dumps(resp)}\n\n".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = json.dumps(resp).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=2.0)
