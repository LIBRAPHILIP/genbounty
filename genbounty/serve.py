"""Local scan API. It does not talk to GenLayer and it does not pay anyone."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from genbounty.orchestrator import scan
from genbounty.plugins.registry import metadata
from genbounty.scope.immunefi import load_scope


ROOT = Path(__file__).resolve().parents[1]
MAX_BODY = 1_000_000


def serve(host: str = "127.0.0.1", port: int = 8787) -> None:
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"GenBounty scan API on http://{host}:{port}")
    server.serve_forever()


class Handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        self._send(204, b"")

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            self._send(200, _json({"ok": True, "service": "genbounty-scanner"}))
            return
        if path == "/api/plugins":
            self._send(200, _json({"plugins": metadata()}))
            return
        self._send(404, _json({"error": "not_found"}))

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/api/scan":
            self._send(404, _json({"error": "not_found"}))
            return
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0 or length > MAX_BODY:
            self._send(400, _json({"error": "bad_body"}))
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send(400, _json({"error": "bad_json"}))
            return
        try:
            document = _scan_from_request(payload)
        except Exception as exc:
            self._send(400, _json({"error": type(exc).__name__, "detail": str(exc)[:400]}))
            return
        self._send(200, _json(document))

    def log_message(self, fmt, *args):
        print("scan-api", self.address_string(), fmt % args)

    def _send(self, status: int, body: bytes):
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


def _scan_from_request(payload: dict) -> dict:
    target = str(payload.get("target") or "").strip()
    if not target:
        raise ValueError("target required")
    if not target.startswith("https://"):
        path = Path(target).resolve()
        root = ROOT.resolve()
        if path != root and root not in path.parents:
            raise ValueError("local targets must stay inside the GenBounty project")
        target = str(path)
    plugins = payload.get("plugins") or None
    if isinstance(plugins, str):
        plugins = [item.strip() for item in plugins.split(",") if item.strip()]
    scope = None
    if payload.get("scope"):
        scope_path = Path(str(payload["scope"])).resolve()
        if ROOT.resolve() not in scope_path.parents and scope_path != ROOT.resolve():
            raise ValueError("scope file must stay inside the project")
        scope = load_scope(str(scope_path))
    return scan(
        target,
        plugins=plugins,
        scope=scope,
        detectors=str(payload.get("detectors") or "high"),
        extra_args=list(payload.get("slither_args") or []),
        timeout=int(payload.get("timeout") or 180),
        chain=str(payload.get("chain") or "ethereum"),
    )


def _json(payload: dict) -> bytes:
    return json.dumps(payload).encode("utf-8")
