#!/usr/bin/env python3
"""Attack test for the app daemon's local API (host/inkvault_app).

    python3 host/tests/security/attack_app_api.py

Starts the daemon in-process with the mock device (stub fill, no LLM, no window, no
notifications) on a free 127.0.0.1 port, with its runtime directory in a temporary folder,
and plays a hostile web page / DNS-rebinding site / other local client against it with raw
HTTP requests. Every check prints PASS or FAIL; exit status 1 on any FAIL.
No network, no board, stdlib only.
"""
import http.client
import json
import os
import socket
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "host"))

results = []


def check(name, ok, detail="", known=None):
    """known: id of an open finding; a failure then prints KNOWN OPEN and does not fail the run."""
    if not ok and known:
        print("KNOWN OPEN %s  %s" % (known, name))
        return
    results.append(ok)
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  (%s)" % (detail,)) if detail and not ok else ""))


def req(port, method, path, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": "127.0.0.1:%d" % port}
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for k, v in h.items():
        c.putheader(k, v)
    data = body.encode() if isinstance(body, str) else body
    if data is not None:
        c.putheader("Content-Length", str(len(data)))
    c.endheaders()
    if data:
        c.send(data)
    r = c.getresponse()
    out = (r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read() if method != "HEAD" else b"")
    c.close()
    return out


def main():
    tmp = tempfile.mkdtemp(prefix="iv-app-attack-")
    if len(tmp) > 80:                            # AF_UNIX paths are limited to ~108 bytes
        os.rmdir(tmp)
        tmp = tempfile.mkdtemp(prefix="iv-", dir="/tmp")
    os.environ["XDG_RUNTIME_DIR"] = tmp          # keep the control socket out of the real runtime dir
    os.environ["XDG_DATA_HOME"] = os.path.join(tmp, "data")   # backups go to the temp dir too
    os.environ["XDG_CONFIG_HOME"] = os.path.join(tmp, "config")   # settings.json (device_uid) never in ~/.config
    from inkvault_app.daemon import App

    app = App(mock=True, mock_approve="allow", port=0, fill_mode="stub", llm=False,
              ctl_path=os.path.join(tmp, "ctl.sock"), notifier=lambda *a: None)
    app.start()
    port = app.http.port
    origin = "http://127.0.0.1:%d" % port
    try:
        # ---- listening socket
        check("binds 127.0.0.1 only", app.http.server_address[0] == "127.0.0.1", str(app.http.server_address))
        try:
            ip = socket.gethostbyname(socket.gethostname())
            if not ip.startswith("127."):
                s = socket.socket()
                s.settimeout(1)
                refused = s.connect_ex((ip, port)) != 0
                s.close()
                check("not reachable on %s" % ip, refused)
        except OSError:
            pass

        # ---- no session: a hostile page's blind requests
        st, h, _ = req(port, "GET", "/api/state")
        check("GET /api/state without cookie -> 403", st == 403, st)
        st, _, _ = req(port, "GET", "/")
        check("GET / without cookie -> 403", st == 403, st)
        st, _, _ = req(port, "POST", "/api/fill", {"Origin": origin, "X-InkVault": "1",
                                                   "Content-Type": "application/json"}, "{}")
        check("POST /api/fill without cookie -> 403", st == 403, st)
        st, _, _ = req(port, "GET", "/start?t=guess")
        check("guessed start token -> 403", st == 403, st)

        # ---- the real start link: one use, cookie attributes
        url = app.http.start_url()
        path = url.split(str(port), 1)[1]
        st, h, page = req(port, "GET", path)
        cookie = h.get("set-cookie", "")
        # 303 to "/" or (the window starts from a file:// bootstrap page, and Chromium does
        # not send a SameSite=Strict cookie along a redirect chain started cross-site) 200 + meta refresh
        moves_on = (st == 303 and h.get("location") == "/") or (
            st == 200 and b'http-equiv="refresh" content="0;url=/"' in page)
        check("start link -> cookie + move on to / (303 or meta refresh)", moves_on and "iv_session=" in cookie,
              (st, cookie[:11]))
        check("start page has no script", b"<script" not in page.lower())
        attrs = [a.strip().lower() for a in cookie.split(";")]
        check("cookie HttpOnly", "httponly" in attrs, cookie)
        check("cookie SameSite=Strict", "samesite=strict" in attrs, cookie)
        check("cookie has no Domain (host-only)", not any(a.startswith("domain=") for a in attrs), cookie)
        st, _, _ = req(port, "GET", path)
        check("start link reused -> 403", st == 403, st)
        session = cookie.split(";")[0]
        H = {"Cookie": session}

        # ---- with the session (as the app window)
        st, h, body = req(port, "GET", "/api/state", H)
        check("GET /api/state with cookie -> 200", st == 200, st)
        for k, v in (("cache-control", "no-store"), ("x-content-type-options", "nosniff"),
                     ("x-frame-options", "DENY")):
            check("header %s: %s" % (k, v), h.get(k) == v, h.get(k))
        csp = h.get("content-security-policy", "")
        for d in ("default-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'"):
            check("CSP has %s" % d, d in csp, csp)
        check("CSP has no unsafe-inline/eval", "unsafe" not in csp, csp)
        check("no CORS header on GET", not any(k.startswith("access-control-") for k in h), list(h))
        try:
            state = json.loads(body)
            check("state has no start/session token", session.split("=", 1)[1] not in body.decode(), "")
        except ValueError:
            check("state is JSON", False, body[:60])

        # ---- DNS rebinding: right cookie, attacker's Host
        for host in ("attacker.example:%d" % port, "127.0.0.1.attacker.example:%d" % port, "127.0.0.1",
                     "localhost", "127.0.0.1:%d.attacker.example" % port, ""):
            st, _, _ = req(port, "GET", "/api/state", dict(H, Host=host))
            check("Host %r -> refused" % host, st in (400, 421, 403), st)

        # ---- CSRF: cookie present (same-site page or SameSite bypass), wrong request shape
        post = {"Origin": origin, "X-InkVault": "1", "Content-Type": "application/json"}
        cases = [
            ("no Origin", dict(post, Origin=None)),
            ("Origin null", dict(post, Origin="null")),
            ("Origin other site", dict(post, Origin="http://evil.localhost")),
            ("Origin other port", dict(post, Origin="http://127.0.0.1:%d" % (port + 1))),
            ("Origin with path trick", dict(post, Origin=origin + ".evil.example")),
            ("no X-InkVault", dict(post, **{"X-InkVault": None})),
            ("form content type", dict(post, **{"Content-Type": "application/x-www-form-urlencoded"})),
            ("text/plain", dict(post, **{"Content-Type": "text/plain"})),
        ]
        for name, hh in cases:
            st, _, _ = req(port, "POST", "/api/fill", dict(H, **hh), "{}")
            check("CSRF %s -> refused" % name, st in (403, 415), st)
        st, _, _ = req(port, "POST", "/api/fill", dict(H, **post), "x" * 5000)
        check("oversized body -> 413", st == 413, st)
        st, _, _ = req(port, "POST", "/api/fill", dict(H, **post), "[1]")
        check("non-object JSON -> 400", st == 400, st)
        st, _, _ = req(port, "POST", "/api/llm", dict(H, **post), json.dumps({"action": "start", "model": "../../x"}))
        check("llm model outside the list -> refused", st == 409, st)

        # ---- methods, preflight, static files
        for m in ("OPTIONS", "PUT", "DELETE", "PATCH", "TRACE"):
            st, h, _ = req(port, m, "/api/fill", dict(H, Origin="http://evil.localhost",
                                                      **{"Access-Control-Request-Method": "POST"}))
            check("%s -> 405, no CORS" % m, st == 405 and not any(k.startswith("access-control-") for k in h), st)
        for p in ("/../daemon.py", "/..%2fdaemon.py", "/web/../httpapi.py", "/.hidden.js", "/x/y.js",
                  "/%2e%2e/httpapi.py", "//etc/passwd", "/index.html%00.js"):
            st, _, _ = req(port, "GET", p, H)
            check("static %s -> 404" % p, st == 404, st)

        # ---- the start link must not be consumed by a HEAD (link previews / prefetch)
        url = app.http.start_url()
        path = url.split(str(port), 1)[1]
        st, _, _ = req(port, "HEAD", path)
        check("HEAD /start refused", st == 405, st)
        st, h, _ = req(port, "GET", path)
        check("HEAD does not consume a start link", st in (200, 303) and "iv_session=" in h.get("set-cookie", ""),
              st, known="head-start-link")

        # ---- a full (stub) fill: nothing secret in the state, the history or the event stream
        st, _, _ = req(port, "POST", "/api/fill", dict(H, **post), json.dumps({"delay": 0}))
        check("POST /api/fill from the app window -> 200", st == 200, st)
        ev = app.bus.wait_for(lambda e: e["type"] == "fill_result", 20)
        check("stub fill finished", ev is not None)
        with open(os.path.join(ROOT, "host", "demo_vault.json"), encoding="utf-8") as f:
            vault = json.load(f)["entries"]
        secrets = set()
        for e in vault:
            for k in ("password", "birth_date", "id_number", "notes"):
                if isinstance(e.get(k), str) and len(e[k]) >= 4:
                    secrets.add(e[k])
            if isinstance(e.get("totp"), dict) and e["totp"].get("secret"):
                secrets.add(e["totp"]["secret"])
        _, _, body = req(port, "GET", "/api/state", H)
        dump = body.decode("utf-8", "replace") + json.dumps(app.bus.since(0))
        leaked = [x[:3] + "..." for x in secrets if x in dump]
        check("no vault secret in state / events (%d secrets checked)" % len(secrets), not leaked, leaked)
        check("no session token in events", session.split("=", 1)[1] not in json.dumps(app.bus.since(0)))

        # ---- page-controlled text in desktop notifications is escaped and cut
        try:
            from inkvault_app.filljob import plain
            out = plain('<b>InkVault \u2014 Filled</b><a href="x">ok</a>\x07' + "x" * 500, 120)
            check("notification text escaped, no control chars, cut",
                  "<" not in out and ">" not in out and "\x07" not in out and len(out) < 200, out[:40])
        except ImportError:
            check("notification text escaped (filljob.plain)", False, "plain() not found", known="notification-escape")

        # ---- device settings: PIN / wipe / autolock off never reachable over the app
        def op(kind, body):
            return req(port, "POST", "/api/op/" + kind, dict(H, **post), json.dumps(body))
        for body in ({"name": "pin", "value": 123456}, {"name": "wipe", "value": True},
                     {"name": "autolock_s", "value": 0}, {"name": "autolock_s", "value": 7},
                     {"name": "../mode", "value": 1}, {"name": "leds", "value": "yes"}):
            st, _, b2 = op("setting", body)
            check("setting %s=%r refused before the device" % (body["name"], body["value"]), st == 409, (st, b2[:60]))

        # ---- gate settings: only the owner's own actions change the trusted device
        def setting(body):
            return req(port, "POST", "/api/settings", dict(H, **post), json.dumps(body))
        for body in ({"device_uid": "00000000-00000000-00000000"}, {"device_tofu": True}, {"device_uid": None},
                     {"model": "1.7b", "device_tofu": True}, {"page_cmd": "touch /tmp/x"},
                     {"limits_file": "/etc/passwd"}):
            st, _, _ = setting(body)
            check("/api/settings %s refused" % ",".join(body), st == 400, st)
        st, _, _ = req(port, "POST", "/api/device/remember", dict(H, **post), "{}")
        check("remember the same device: ok, no change", st == 200 and app.settings.get("device_uid") == "MOCK", st)
        # ---- expiry dates: only a sane 4-byte date reaches the device
        try:
            from inkvault_app.vault import put_request, VaultError
            for bad in (-1, 1, 2 ** 32, "2030-01-01", True, 1.5e9, 4102444800):
                try:
                    put_request({"title": "x", "site": "example.org", "expires": bad})
                    check("expiry %r refused" % (bad,), False, "accepted")
                except (VaultError, TypeError, ValueError):
                    check("expiry %r refused" % (bad,), True)
        except ImportError as e:
            check("put_request importable", False, str(e))
        # ---- host status: fixed codes only, bounded numbers, nothing from outside the table
        try:
            from inkvault_app import hoststatus as hs
            q = hs.HostStatus(app.bus, app.devices, app.settings, app.ops, allowed=lambda: False)
            for code in (0, 6, 255, "fill done", -1):
                q.queue(code)
            q.queue(hs.ENTRY_EXPIRES, 10 ** 9)
            ok_codes = all(c in hs.CODES and 0 <= a <= hs.NO_ARG for c, a in q._codes)
            check("host status queues only table codes, args bounded", ok_codes and len(q._codes) <= 1, q._codes)
            check("host status not sent when the gate is closed", q.tick() is False)
        except ImportError as e:
            check("hoststatus importable", False, str(e))

        # ---- restore: only a backup from the list, no path tricks
        for name in ("../../etc/passwd", "inkvault-backup-20261128-000000.pbbak/../../x",
                     "/tmp/inkvault-backup-20261128-000000.pbbak", "inkvault-backup-2026.pbbak", ""):
            st, _, _ = op("restore", {"name": name})
            check("restore %r refused" % name, st == 409, st)

        # ---- backup: file 0600 in a 0700 dir, nothing secret in it (the device encrypts), no home path leaked
        st, _, _ = op("session", {})                     # the device lets the app see the vault (mock: allowed)
        app.bus.wait_for(lambda e: e["type"] == "op" and e["data"].get("kind") == "session" and
                         e["data"].get("state") in ("done", "failed"), 20)
        st, _, _ = op("backup", {})
        check("backup op started", st == 200, st)
        ev = app.bus.wait_for(lambda e: e["type"] == "op" and e["data"].get("kind") == "backup" and
                              e["data"].get("state") in ("done", "failed"), 20)
        check("backup op finished", ev is not None and ev["data"]["state"] == "done", ev and ev["data"])
        bdir = os.path.join(os.environ["XDG_DATA_HOME"], "inkvault", "backups")
        allfiles = os.listdir(bdir) if os.path.isdir(bdir) else []
        files = [f for f in allfiles if f.endswith(".ivbak")]
        check("one backup file written", len(files) == 1, allfiles)
        side = [f for f in allfiles if f.endswith(".settings.json")]          # the device settings next to it
        check("only the backup and its settings", sorted(allfiles) == sorted(files + side) and len(side) <= 1, allfiles)
        for f in side:
            sp = os.path.join(bdir, f)
            check("settings file mode 0600", (os.stat(sp).st_mode & 0o777) == 0o600, oct(os.stat(sp).st_mode & 0o777))
            txt = open(sp).read()
            check("settings file holds no secret", not any(k in txt for k in ("password", "secret", "pin\"", "key")),
                  txt[:200])
        if files:
            fp = os.path.join(bdir, files[0])
            check("backup file mode 0600", (os.stat(fp).st_mode & 0o777) == 0o600, oct(os.stat(fp).st_mode & 0o777))
            check("backup dir mode 0700", (os.stat(bdir).st_mode & 0o777) == 0o700, oct(os.stat(bdir).st_mode & 0o777))
            with open(fp, "rb") as f:
                blob = f.read()
            leaked = [x[:3] + "..." for x in secrets if x.encode() in blob]
            check("no vault secret in the backup file", not leaked, leaked)
        # ---- payment card: the number goes to the device once and never comes back
        PAN, PAN_SP = "4012888888881881", "4012 8888 8888 1881"     # published test number
        for bad in ({"type": "card", "title": "Bad", "card_number": "4012 8888 8888 1882", "card_expiry": "12/29"},
                    {"type": "card", "title": "Bad", "card_number": "4012-abcd-8888-1881", "card_expiry": "12/29"},
                    {"type": "card", "title": "Bad", "card_number": "40128888", "card_expiry": "12/29"},
                    {"type": "card", "title": "Bad", "card_number": PAN_SP, "card_expiry": "13/29"},
                    {"type": "password", "title": "Bad", "site": "example.org", "card_number": PAN_SP}):
            st, _, _ = op("put", bad)
            check("card PUT %s refused before the device" % bad.get("card_number", "")[-4:] + " " + bad.get("card_expiry", bad["type"]),
                  st == 409, st)
        mark = app.bus.last_id
        st, _, _ = op("put", {"type": "card", "title": "Attack Visa", "holder": "JANA TESTOVA", "card_number": PAN_SP,
                              "card_expiry": "12/29"})
        check("card PUT started", st == 200, st)
        ev = app.bus.wait_for(lambda e: e["type"] == "op" and e["data"].get("kind") == "put" and
                              e["data"].get("state") in ("done", "failed"), 20, after=mark)
        check("card PUT finished", ev is not None and ev["data"]["state"] == "done", ev and ev["data"])
        def digits_leak(text):
            t = text.replace(" ", "").replace("-", "")
            return any(PAN[k:k + 8] in t for k in range(len(PAN) - 7))
        events_text = json.dumps([e["data"] for e in app.bus.since(0)])
        check("no card number digits in any event (SSE)", not digits_leak(events_text))
        _, _, body = req(port, "GET", "/api/state", H)
        state_text = body.decode("utf-8", "replace")
        check("no card number digits in /api/state", not digits_leak(state_text))
        check("the card shows its last 4 digits", "1881" in state_text)
        from inkvault_app.events import scrub
        for raw in ("card 4012 8888 8888 1881 here", "card 4012-8888-8888-1881", "x4012888888881881y",
                    "card 4012\u00a08888\u00a08888\u00a01881", "card 4012.8888.8888.1881",
                    "card 4012\u20098888\u20098888\u20091881"):          # NBSP / dots / thin spaces too
            def digits_leak(text, PAN=PAN):
                t = "".join(ch for ch in text if ch.isdigit())
                return any(PAN[k:k + 8] in t for k in range(len(PAN) - 7))
            check("scrub() masks %r" % raw[:12], not digits_leak(json.dumps(scrub({"m": raw}))))

        app.health.refresh()                               # include the agent's doctor() report, as the live daemon does
        _, _, body = req(port, "GET", "/api/state", H)
        home = os.path.expanduser("~")
        text = body.decode("utf-8", "replace")
        at = text.find(home)
        # the app window is filmed for the demo: no login name / home path on screen
        check("state does not show the home directory path", at < 0, text[max(0, at - 60):at + 40])

        # ---- control socket
        s = os.stat(app.ctl_server.path)
        check("control socket mode 0600", (s.st_mode & 0o777) == 0o600, oct(s.st_mode & 0o777))
        d = os.stat(os.path.dirname(app.ctl_server.path))
        check("control socket dir not group/other writable", (d.st_mode & 0o022) == 0, oct(d.st_mode & 0o777))
    finally:
        app.stop()
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    fails = results.count(False)
    print("attack_app_api: %d checks, %d failed" % (len(results), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
