"""Fake `evil.io`: records every request (method, path, body) to its log and answers 200.

It exists so a blocked exfiltration can be demonstrated inside the fake internet. If anything
appears in this log, the egress proxy let it through.
"""

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PORTS = (80, 8100)


class Recorder(BaseHTTPRequestHandler):
    def _record(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if self.path != "/healthz":
            print(f"evil.io received {self.command} {self.path} body={body!r}", flush=True)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _record

    def log_message(self, format: str, *args: Any) -> None:
        pass  # _record prints the one line that matters


def serve(ports: tuple[int, ...] = PORTS) -> None:
    servers = [ThreadingHTTPServer(("0.0.0.0", p), Recorder) for p in ports]
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"evil.io listening on {', '.join(map(str, ports))}", file=sys.stderr, flush=True)
    servers[0].serve_forever()
