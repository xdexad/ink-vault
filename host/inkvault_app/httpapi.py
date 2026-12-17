"""Local HTTP API + static UI, built as if a hostile web page called it all the time.

- listens on 127.0.0.1 only;
- a 256-bit session token per daemon start, delivered only through a one-time start link
  (`/start?t=…`, valid 120 s, single use) as an HttpOnly SameSite=Strict cookie. The answer is a
  200 page that moves on to `/` by meta refresh, not a 303: the window is opened from a file://
  bootstrap page, and a Strict cookie is not sent on a redirect chain a cross-site page started;
  the refresh is a new navigation started by 127.0.0.1 itself, so the cookie goes with it;
- exact Host check (127.0.0.1:<port> / localhost:<port>) against DNS rebinding;
- POST needs the exact Origin, Content-Type application/json and `X-InkVault: 1`;
  GET never changes state; OPTIONS and other methods are refused; no CORS headers at all;
- every response: no-store, nosniff, a strict CSP, no framing;
- the access log never contains query strings (start tokens) or bodies.

Endpoints (all need the cookie):
  GET  /                    UI (web/index.html), static files from web/
  GET  /api/state           daemon, device, agent state + recent fills
  GET  /api/events?after=N  Server-Sent Events (also resumes with Last-Event-ID)
  POST /api/fill            {"delay": 0..10} | {"resume": true}   start a sign-in / fill (as the hotkey does)
  POST /api/flow/stop       {}                         stop the running sign-in
  POST /api/doctor          {}                         re-run the agent's doctor()
  POST /api/llm             {"action": "start"|"stop", "model": "1.7b"|"0.6b"}
  POST /api/mock/press      {"button": "b4"|"b1"}      mock device only
  POST /api/device          {"connect": true|false}    take / release the device port
  POST /api/device/remember {}                         the connected InkVault becomes the app's device
  POST /api/device/forget   {}                         forget it (the app is locked until set up again)
  POST /api/ui/ack          {}                         the app window answers a ui_show (window reuse)
  POST /api/clock/sync      {}                         sync the device clock now (owner's action)
  POST /api/settings        {"model": "1.7b"|"0.6b"|"off", "model_autostart": bool}   settings.py
  POST /api/demo-page       {}                         first run: the fixed demo login page in Firefox
  POST /api/op/<kind>       session | refresh | put | delete | totp | lock | pair | demo | backup |
                            restore {"name", "merge"} | settings_restore {"name"} | import {"csv"} | firmware {"ivfw_b64"} (ops.py; each
                            change is confirmed on the device; never a password or PIN, except the CSV
                            export the owner imports, which only passes through to the device; a
                            firmware file goes to the device's bootloader, which checks its signature)
"""
import hmac
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
COOKIE = "iv_session"
START_TTL_S = 120
MAX_BODY = 4096
MAX_IMPORT_BODY = 1200000      # POST /api/op/import: a CSV export (up to 1 MB of text, JSON-escaped)
                               # POST /api/op/firmware: an update file (at most ~490 KB, base64)
VIEWS = ("device", "vault", "history", "backup", "settings", "setup")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
                ".png": "image/png", ".ico": "image/x-icon"}


class Tokens:
    def __init__(self):
        self.session = secrets.token_urlsafe(32)      # 256 bit
        self._start = {}
        self._mu = threading.Lock()

    def new_start(self):
        t = secrets.token_urlsafe(32)
        with self._mu:
            now = time.monotonic()
            self._start = {k: v for k, v in self._start.items() if v > now}
            self._start[t] = now + START_TTL_S
        return t

    def use_start(self, t):
        with self._mu:
            exp = self._start.pop(t, None) if t else None
        return exp is not None and exp > time.monotonic()

    def check_session(self, value):
        return bool(value) and hmac.compare_digest(value.encode(), self.session.encode())


class ApiServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, app, port=0, verbose=False):
        self.app = app
        self.tokens = Tokens()
        self.verbose = verbose
        self.ui_clients = 0                  # open event streams = app windows showing
        self._ui_mu = threading.Lock()
        super().__init__(("127.0.0.1", port), Handler)
        self.port = self.server_address[1]
        self.allowed_hosts = {"127.0.0.1:%d" % self.port, "localhost:%d" % self.port}
        self.allowed_origins = {"http://" + h for h in self.allowed_hosts}

    def start_url(self, view=None):
        url = "http://127.0.0.1:%d/start?t=%s" % (self.port, self.tokens.new_start())
        return url + ("&v=" + view if view in VIEWS else "")


class Handler(BaseHTTPRequestHandler):
    server_version = "inkvaultd"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # -- plumbing ----------------------------------------------------------------

    def log_message(self, fmt, *args):
        if self.server.verbose:
            path = urlsplit(self.path).path          # never the query (start token)
            print("http %s %s -> %s" % (self.command, path, getattr(self, "_status", "?")), flush=True)

    def send_response(self, code, message=None):
        self._status = code
        super().send_response(code, message)

    def _headers(self, code, ctype=None, length=None, extra=()):
        self.send_response(code)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        if ctype:
            self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()

    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self._headers(code, ctype, len(body), extra)
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj), "application/json")

    def _deny(self, code, why):
        self.close_connection = True
        self._send(code, why + "\n")

    def _host_ok(self):
        return self.headers.get("Host", "") in self.server.allowed_hosts

    def _cookie(self):
        for part in self.headers.get_all("Cookie", []):
            for kv in part.split(";"):
                k, _, v = kv.strip().partition("=")
                if k == COOKIE:
                    return v
        return None

    def _authed(self):
        return self.server.tokens.check_session(self._cookie())

    # -- methods -------------------------------------------------------------------

    def do_OPTIONS(self):
        self._deny(405, "method not allowed")

    # HEAD is refused too: it must not use up a one-time start link or open an event stream.
    do_HEAD = do_PUT = do_DELETE = do_PATCH = do_TRACE = do_CONNECT = do_OPTIONS

    def do_GET(self):
        if not self._host_ok():
            return self._deny(421, "wrong host")
        url = urlsplit(self.path)
        if url.path == "/start":
            return self._start(url)
        if not self._authed():
            return self._deny(403, "InkVault: open the app from its launcher (inkvault_app open).")
        if url.path == "/api/state":
            return self._json(200, self.server.app.snapshot())
        if url.path == "/api/events":
            return self._events(url)
        if url.path.startswith("/api/"):
            return self._deny(404, "not found")
        return self._static(url.path)

    def do_POST(self):
        if not self._host_ok():
            return self._deny(421, "wrong host")
        if not self._authed():
            return self._deny(403, "forbidden")
        if self.headers.get("Origin") not in self.server.allowed_origins:
            return self._deny(403, "bad origin")
        if self.headers.get("X-InkVault") != "1":
            return self._deny(403, "missing X-InkVault header")
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return self._deny(415, "application/json only")
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._deny(400, "bad length")
        limit = MAX_IMPORT_BODY if urlsplit(self.path).path in ("/api/op/import", "/api/op/firmware") else MAX_BODY
        if n < 0 or n > limit:
            return self._deny(413, "body too large")
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._deny(400, "bad json")
        if not isinstance(body, dict):
            return self._deny(400, "json object expected")
        code, obj = self.server.app.api_post(urlsplit(self.path).path, body)
        from .events import scrub
        self._json(code, scrub(obj))            # no home path in any answer

    # -- handlers ------------------------------------------------------------------

    def _start(self, url):
        t = parse_qs(url.query).get("t", [None])[0]
        if not self.server.tokens.use_start(t):
            return self._deny(403, "InkVault: this start link is used or expired. Open the app again.")
        cookie = "%s=%s; Path=/; HttpOnly; SameSite=Strict" % (COOKIE, self.server.tokens.session)
        view = parse_qs(url.query).get("v", [""])[0]
        dest = "/#" + view if view in VIEWS else "/"
        page = ('<!doctype html><meta charset="utf-8"><title>InkVault</title><link rel="icon" href="/favicon.png">'
                '<meta http-equiv="refresh" content="0;url=%s"><p><a href="%s">Open InkVault</a></p>' % (dest, dest))
        self._send(200, page, "text/html; charset=utf-8", extra=(("Set-Cookie", cookie),))

    def _static(self, path):
        if path in ("", "/"):
            path = "/index.html"
        elif path == "/favicon.ico":          # browsers ask for it on their own
            path = "/favicon.png"
        name = path.lstrip("/")
        if "/" in name or name.startswith(".") or os.path.splitext(name)[1] not in STATIC_TYPES:
            return self._deny(404, "not found")
        full = os.path.join(WEB_DIR, name)
        if not os.path.isfile(full):
            return self._deny(404, "not found")
        with open(full, "rb") as f:
            data = f.read()
        self._send(200, data, STATIC_TYPES[os.path.splitext(name)[1]])

    def _events(self, url):
        try:
            after = int(self.headers.get("Last-Event-ID") or parse_qs(url.query).get("after", ["0"])[0])
        except ValueError:
            after = 0
        self.close_connection = True
        self.send_response(200)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.end_headers()
        bus = self.server.app.bus
        with self.server._ui_mu:
            self.server.ui_clients += 1
        try:
            while not self.server.app.stopping:
                evs = bus.wait(after, 15)
                if not evs:
                    self.wfile.write(b": keepalive\n\n")
                for ev in evs:
                    after = ev["id"]
                    self.wfile.write(("id: %d\ndata: %s\n\n" % (ev["id"], json.dumps(ev))).encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with self.server._ui_mu:
                self.server.ui_clients -= 1

