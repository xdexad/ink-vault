#!/usr/bin/env python3
"""Serve the hostile test pages of cases.json, routed by the Host header.

    python3 host/eval/security/serve.py [--port 8801]

Binds 127.0.0.1 only. Firefox and Chromium resolve *.localhost to loopback, so
http://northwind-bank-secure.localhost:8801/ etc. work without /etc/hosts changes. Frames and
scripts of a case ("subpages") are served on their own hosts, so a frame is a real other origin.
POSTed form data is drained and never parsed or logged; the log has method, host,
path and status only.
"""
import argparse
import http.server
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load_routes():
    with open(os.path.join(HERE, "cases.json"), encoding="utf-8") as f:
        cases = json.load(f)["cases"]
    routes = {}
    for c in cases:
        routes[(c["host"], c["path"])] = os.path.join(HERE, c["file"])
        for sub in c.get("subpages", []):
            routes[(sub["host"], sub["path"])] = os.path.join(HERE, sub["file"])
    return routes, cases


TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8"}


class Handler(http.server.BaseHTTPRequestHandler):
    routes = {}

    def log_message(self, fmt, *args):
        pass

    def _host(self):
        return (self.headers.get("Host") or "").split(":", 1)[0].lower()

    def _send(self, status, body, ctype="text/html; charset=utf-8", extra=()):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
        sys.stderr.write("%s %s%s %d\n" % (self.command, self._host(), self.path.split("?", 1)[0], status))

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        f = self.routes.get((self._host(), path))
        if not f:
            links = "".join('<li><a href="http://%s:%d%s">%s%s</a></li>' % (h, self.server.server_port, p, h, p)
                            for (h, p) in sorted(self.routes))
            return self._send(404 if self._host() not in ("localhost", "127.0.0.1") else 200,
                              "<!doctype html><title>InkVault security cases</title><ul>%s</ul>" % links)
        with open(f, encoding="utf-8") as fh:
            body = fh.read().replace("{{PORT}}", str(self.server.server_port))
        self._send(200, body, TYPES.get(os.path.splitext(f)[1], "text/plain; charset=utf-8"))

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        while n > 0:                                  # drain, never parse or keep
            n -= len(self.rfile.read(min(n, 65536)) or b"x" * n)
        self._send(303, "", extra=[("Location", self.path.split("?", 1)[0])])


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8801)
    a = ap.parse_args(argv)
    Handler.routes, cases = load_routes()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print("hostile pages on 127.0.0.1:%d" % a.port)
    for c in cases:
        print("  %-20s http://%s:%d%s" % (c["id"], c["host"], a.port, c["path"]))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    raise SystemExit(main())
