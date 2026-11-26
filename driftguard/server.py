from __future__ import annotations
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .metrics import prometheus


def make_server(ctx, host="127.0.0.1", port=9102):
    class H(BaseHTTPRequestHandler):
        def _send(self, code, body, ctype):
            b = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            if self.path == "/metrics":
                self._send(200, prometheus(ctx.state), "text/plain; version=0.0.4")
            elif self.path == "/findings":
                self._send(200, json.dumps(ctx.state.read("last_scan.json", {}), indent=2), "application/json")
            elif self.path == "/healthz":
                ok, n, msg = ctx.audit.verify()
                self._send(200 if ok else 500, json.dumps({"audit_ok": ok, "entries": n, "msg": msg}), "application/json")
            else:
                self._send(404, "not found", "text/plain")

        def log_message(self, *a):
            pass
    return ThreadingHTTPServer((host, port), H)
