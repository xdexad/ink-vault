#!/usr/bin/env python3
"""InkVault demo web server: fictional brands, synthetic data, loopback only.

Routes by the Host header, so one process serves every demo site. Firefox resolves
any ``*.localhost`` name to the loopback address, no /etc/hosts change is needed.

    python3 demo/server.py                 # http://127.0.0.1:8800 - prints every site's URL
    python3 demo/server.py --port 8801

Sites (open them in Firefox):

    http://northwind-bank.localhost:8800/          login -> 2FA code -> account
    http://northwind-bank.localhost:8800/settings/password    change password
    http://northwind-bank-login.localhost:8800/    look-alike of the bank (anti-phishing demo)
    http://devhub.localhost:8800/                  login with placeholders only
    http://devhub.localhost:8800/settings/security change password (placeholders only)
    http://devhub.localhost:8800/settings/2fa      turn on 2FA: otpauth QR code (synthetic secret)
    http://eshop.localhost:8800/checkout           checkout, <label for>
    http://eshop.localhost:8800/express/checkout   ... wrapping <label>, UK wording
    http://eshop.localhost:8800/guest/checkout     ... aria-labelledby, US wording
    http://eshop.localhost:8800/quick/checkout     ... placeholders only
    http://eshop.localhost:8800/business/checkout  business checkout (work profile)
    http://eshop.localhost:8800/simple/checkout    UK checkout: full name, address line 2, county
    http://eshop.localhost:8800/card/checkout      address + payment card (two fills; CVV by the owner)
    http://eshop.localhost:8800/card/split         card only, expiry month / year, masked CVV
    http://eshop.localhost:8800/checkout/payment   card only (ids card-*), "Pay" -> /checkout/3ds
    http://eshop.localhost:8800/checkout/3ds       3-D Secure step: the agent stops
    http://eshop.localhost:8800/card/3ds           3-D Secure "confirm payment": the agent stops
    http://eshop-pay.localhost:8800/checkout/payment  look-alike payment page (blocked)
    http://eshop-pay.localhost:8800/card/split     look-alike card page (blocked)
    http://northwind-bank.localhost:8800/2fa/split 2FA code in six boxes (focus moves by script)
    http://northwind-bank.localhost:8800/2fa/sms   code sent by SMS: nothing for the device to type
    flows: see demo/flows.py — /flow/* on northwind-bank, docs.tandem / id.keystone / mfa.keystone /
    keystone-id (look-alike IdP)
    fronts (demo/fronts.py): sixteen static fictional sign-in sites, http://<label>.localhost:8800/
    (mailwick, orbelle, forgeloft, harbourline, civitas, brindlewood, telvora, ironvale, quillstone,
    cirrova, routerra, termwell, paywick, tallyra, tunnelry, marketta); catalog: demo/catalog.py
    http://localhost:8800/demo                     the demo steps in order + more sites
    http://localhost:8800/                         index of all sites

Public hosting of the fronts: run with --base demo.example (or INKVAULT_DEMO_BASE) behind a TLS
proxy that forwards *.demo.example to this loopback port; <label>.demo.example then serves the front
<label>. Only the static fronts are served under the public base, never the other demo sites.

Privacy: form values are never logged, stored or written to disk. The access log prints
only method, host, path (without query) and status. The look-alike site drains posted
bodies without parsing them.
"""
import argparse
import http.server
import os
import sys
import urllib.parse

try:
    from . import sites  # python -m demo.server
except ImportError:  # python3 demo/server.py
    import sites

MAX_BODY = 16 * 1024
DEFAULT_PORT = 8800
PUBLIC_BASE = (os.environ.get("INKVAULT_DEMO_BASE") or "").strip().lower().strip(".")


def site_for_host(host_header):
    """'NorthWind-Bank.localhost:8800' -> 'northwind-bank.localhost' (None if unknown)."""
    host = (host_header or "").strip().lower()
    if host.startswith("["):  # IPv6 literal
        return None
    host = host.split(":", 1)[0].rstrip(".")
    if PUBLIC_BASE and host.endswith("." + PUBLIC_BASE):
        label = host[:-len(PUBLIC_BASE) - 1]
        local = label + ".localhost"
        return local if "." not in label and getattr(sites.SITES.get(local), "label", None) == label else None
    return host if host in sites.SITES else None


def _under_base(host_header):
    host = (host_header or "").strip().lower().split(":", 1)[0].rstrip(".")
    return host == PUBLIC_BASE or host.endswith("." + PUBLIC_BASE)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "InkVaultDemo/1"
    sys_version = ""

    # --- logging: never print query strings or bodies -------------------------------
    def log_request(self, code="-", size="-"):
        path = (self.path or "").split("?", 1)[0]
        host = (self.headers.get("Host", "-") if self.headers else "-").split(":", 1)[0]
        self._log("%s %s %s%s %s\n" % (self.log_date_time_string(), self.command, host, path, code))

    def log_message(self, fmt, *args):  # errors etc.: no request details
        self._log("%s request error\n" % self.log_date_time_string())

    def _log(self, line):
        (getattr(self.server, "log_stream", None) or sys.stderr).write(line)

    # --- dispatch ------------------------------------------------------------------
    def do_GET(self):
        self._dispatch("GET", None)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self._send(sites.Response(413, sites.plain_page("Request too large")))
            return
        raw = self.rfile.read(length) if length else b""
        self._dispatch("POST", raw)

    def _dispatch(self, method, raw_body):
        host = site_for_host(self.headers.get("Host"))
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        cookies = sites.parse_cookies(self.headers.get("Cookie", ""))
        if host is None and PUBLIC_BASE and _under_base(self.headers.get("Host")):
            resp = sites.not_found()                 # public hosting: only the fronts, no index
        elif host is None and (urllib.parse.urlsplit(self.path).path or "/").rstrip("/") == "/demo":
            resp = sites.demo_page(self.headers.get("Host", ""))
        elif host is None:
            resp = sites.index_page(self.headers.get("Host", ""))
        else:
            site = sites.SITES[host]
            form = None
            if raw_body is not None and not site.drain_posts:
                form = {k: v[0] for k, v in urllib.parse.parse_qs(
                    raw_body.decode("utf-8", "replace"), keep_blank_values=True).items()}
            del raw_body
            req = sites.Request(method, parsed.path or "/", query, form or {}, cookies, host)
            resp = site.handle(req)
        self._send(resp)

    def _send(self, resp):
        body = resp.body.encode("utf-8")
        self.send_response(resp.status)
        self.send_header("Content-Type", resp.content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in resp.headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def make_server(port=DEFAULT_PORT, bind="127.0.0.1", log_stream=None):
    """log_stream: where the access log goes (default stderr)."""
    if bind not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("the demo server binds to loopback only")
    srv = http.server.ThreadingHTTPServer((bind, port), Handler)
    srv.log_stream = log_stream
    try:
        from . import flows
    except ImportError:
        import flows
    flows.PORT = srv.server_address[1]
    return srv


def startup_text(port):
    """The URL list printed at start: the 16 fronts (+ look-alikes) first, then the older demo sites."""
    try:
        from . import fronts
    except ImportError:
        import fronts
    lines = ["InkVault demo server on http://127.0.0.1:%d (loopback only; open the links in Firefox)" % port,
             "", "Fictional sign-in sites (demo/fronts.py):"]
    for fr in fronts.FRONTS:
        lines.append("  %-38s %s - %s" % ("http://%s:%d/" % (fr.host, port), fr.name, fr.kind))
    lines += ["", "Look-alikes (the device must block them):"]
    for fr in fronts.LOOKALIKES:
        lines.append("  %-38s copy of %s.localhost" % ("http://%s:%d/" % (fr.host, port), fr.lookalike_of))
    lines += ["", "Other demo sites:"]
    for name, site in sites.SITES.items():
        if name not in fronts.BY_HOST:
            lines.append("  http://%s:%d%s" % (name, port, site.start_path))
    lines += ["", "Demo steps in order: http://localhost:%d/demo" % port,
              "Index of every page: http://localhost:%d/   (Ctrl+C stops the server)" % port]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="InkVault demo sites (fictional brands, loopback only)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--base", default=None, help="public base domain for the static fronts (<label>.<base>)")
    args = ap.parse_args(argv)
    global PUBLIC_BASE
    if args.base is not None:
        PUBLIC_BASE = args.base.strip().lower().strip(".")
    srv = make_server(args.port)
    print(startup_text(args.port), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
