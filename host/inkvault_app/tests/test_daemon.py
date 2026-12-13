"""Daemon tests with the mock device: local API protection, control socket,
fills through the stub, re-plug. Run from host/:  python3 -m unittest discover -s inkvault_app/tests -t .
"""
import http.client
import json
import os
import stat
import tempfile
import threading
import time
import unittest

from inkvault_app import ctl
from inkvault_app.daemon import App
from inkvault_app.devicemgr import wait_connected


class DaemonCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["XDG_RUNTIME_DIR"] = cls.tmp.name
        os.environ["XDG_CONFIG_HOME"] = cls.tmp.name
        cls.notes = []
        cls.app = App(mock=True, mock_approve="buttons", port=0, fill_mode="stub", flows=False,
                      notifier=lambda t, b: cls.notes.append((t, b)), poll_s=0.2)
        cls.app.start()
        assert wait_connected(cls.app.devices)
        cls.app.settings.update({"device_uid": "MOCK"})    # app gate: this mock is the owner's device
        cls.port = cls.app.http.port
        cls.host = "127.0.0.1:%d" % cls.port
        cls.cookie = cls._login()

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()
        cls.tmp.cleanup()

    # -- helpers -------------------------------------------------------------------

    @classmethod
    def _req(cls, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=5)
        h = {"Host": host or cls.host}
        h.update(headers or {})
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in h.items():
            c.putheader(k, v)
        data = json.dumps(body).encode() if body is not None else b""
        if body is not None:
            c.putheader("Content-Length", str(len(data)))
        c.endheaders(data if body is not None else None)
        r = c.getresponse()
        r.body = r.read()
        c.close()
        return r

    @classmethod
    def _login(cls):
        url = cls.app.http.start_url()
        r = cls._req("GET", url.split(str(cls.port), 1)[1])
        assert r.status == 200, r.status
        return r.getheader("Set-Cookie").split(";")[0]

    def _post(self, path, body, **over):
        h = {"Cookie": self.cookie, "Origin": "http://" + self.host,
             "Content-Type": "application/json", "X-InkVault": "1"}
        h.update(over)
        return self._req("POST", path, body, {k: v for k, v in h.items() if v is not None})

    def _event(self, kind, after, timeout=10, pred=lambda d: True):
        return self.app.bus.wait_for(lambda e: e["type"] == kind and pred(e["data"]), timeout, after)

    # -- HTTP protection ---------------------------------------------------------------

    def test_listens_on_loopback_only(self):
        self.assertEqual(self.app.http.server_address[0], "127.0.0.1")

    def test_start_link_sets_strict_cookie_once(self):
        url = self.app.http.start_url()
        path = url.split(str(self.port), 1)[1]
        r = self._req("GET", path)
        self.assertEqual(r.status, 200)
        self.assertIn(b'http-equiv="refresh" content="0;url=/"', r.body)
        ck = r.getheader("Set-Cookie")
        for part in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(part, ck)
        self.assertEqual(self._req("GET", path).status, 403, "start link must be single use")
        self.assertEqual(self._req("GET", "/start?t=guess").status, 403)

    def test_head_does_not_use_start_link(self):
        path = self.app.http.start_url().split(str(self.port), 1)[1]
        self.assertEqual(self._req("HEAD", path).status, 405)
        self.assertEqual(self._req("GET", path).status, 200)

    def test_notification_text_is_plain(self):
        from inkvault_app.filljob import _gv, plain
        self.assertEqual(plain("<b>x</b>&\x07", 50), "&lt;b&gt;x&lt;/b&gt;&amp; ")
        self.assertEqual(len(plain("a" * 500, 200)), 200)
        self.assertEqual(_gv("it's \\ ok"), "'it\\'s \\\\ ok'")

    def test_no_cookie_no_api(self):
        self.assertEqual(self._req("GET", "/api/state").status, 403)
        self.assertEqual(self._req("GET", "/").status, 403)
        self.assertEqual(self._req("GET", "/api/state", headers={"Cookie": "iv_session=wrong"}).status, 403)

    def test_host_header_checked(self):
        for host in ("evil.example", "evil.example:%d" % self.port, "127.0.0.1", "127.0.0.2:%d" % self.port):
            r = self._req("GET", "/api/state", headers={"Cookie": self.cookie}, host=host)
            self.assertEqual(r.status, 421, host)
        r = self._req("GET", "/api/state", headers={"Cookie": self.cookie}, host="localhost:%d" % self.port)
        self.assertEqual(r.status, 200)

    def test_state_and_headers(self):
        r = self._req("GET", "/api/state", headers={"Cookie": self.cookie})
        self.assertEqual(r.status, 200)
        s = json.loads(r.body)
        self.assertTrue(s["device"]["connected"])
        self.assertTrue(s["device"]["mock"])
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertIn("frame-ancestors 'none'", r.getheader("Content-Security-Policy"))
        self.assertIn("script-src 'self'", r.getheader("Content-Security-Policy"))
        for k, _ in r.getheaders():
            self.assertFalse(k.lower().startswith("access-control-"), k)

    def test_post_needs_origin_header_and_json(self):
        self.assertEqual(self._post("/api/doctor", {}, Origin=None).status, 403)
        self.assertEqual(self._post("/api/doctor", {}, Origin="http://evil.example").status, 403)
        self.assertEqual(self._post("/api/doctor", {}, Origin="null").status, 403)
        self.assertEqual(self._post("/api/doctor", {}, **{"X-InkVault": None}).status, 403)
        self.assertEqual(self._post("/api/doctor", {}, **{"Content-Type": "text/plain"}).status, 415)
        self.assertEqual(self._post("/api/doctor", {}, **{"Content-Type": "application/x-www-form-urlencoded"}).status, 415)
        self.assertEqual(self._post("/api/doctor", {}, Cookie=None).status, 403)
        self.assertEqual(self._post("/api/doctor", {}).status, 200)

    def test_options_and_other_methods_refused(self):
        for m in ("OPTIONS", "PUT", "DELETE", "PATCH"):
            r = self._req(m, "/api/fill", headers={"Cookie": self.cookie, "Origin": "http://" + self.host,
                                                    "Access-Control-Request-Method": "POST"})
            self.assertEqual(r.status, 405, m)
            self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))

    def test_static_files(self):
        r = self._req("GET", "/", headers={"Cookie": self.cookie})
        self.assertEqual(r.status, 200)
        self.assertIn(b"<title>InkVault</title>", r.body)
        self.assertNotIn(b"<script>", r.body, "no inline script (CSP)")
        self.assertNotIn(b"style=", r.body, "no inline style (CSP)")
        for path in ("/app.js", "/app.css", "/mark.svg", "/favicon.png", "/favicon.ico"):
            self.assertEqual(self._req("GET", path, headers={"Cookie": self.cookie}).status, 200, path)
        for path in ("/../daemon.py", "/%2e%2e/daemon.py", "/web/app.js", "/.hidden.js", "/daemon.py"):
            self.assertEqual(self._req("GET", path, headers={"Cookie": self.cookie}).status, 404, path)

    def test_settings_api(self):
        self.assertEqual(self._post("/api/settings", {"model": "off"}).status, 200)
        self.assertFalse(self.app.fills.llm())
        self.assertEqual(self._post("/api/settings", {"model": "../x"}).status, 409)
        self.assertEqual(self._post("/api/settings", {"model": "1.7b"}).status, 200)

    def test_no_home_path_in_state_or_events(self):
        from inkvault_app.events import scrub
        home = os.path.expanduser("~")
        self.app.bus.publish("log", {"msg": "model missing: %s/inkvault-ai/models/x.gguf" % home})
        self.app.health.doctor = {"checks": [{"id": "models", "ok": True, "text": "Model files in %s/m" % home}]}
        r = self._req("GET", "/api/state", headers={"Cookie": self.cookie})
        self.assertNotIn(home, r.body.decode())
        self.assertNotIn(home, json.dumps(self.app.bus.since(0)))
        self.assertIn("~/m", r.body.decode())
        self.assertEqual(scrub({"a": [home + "/x", 1, None]}), {"a": ["~/x", 1, None]})

    def test_scrub_masks_card_numbers(self):                       # card numbers: defense in depth
        from inkvault_app.events import scrub
        for pan in ("4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111", "5555555555554444",
                    "378282246310005", "3782 822463 10005", "4111\u00a01111\u00a01111\u00a01111",
                    "4111.1111.1111.1111", "4111  1111  1111  1111", "4111\u20091111\u20091111\u20091111"):
            out = scrub({"msg": "typed %s into the page" % pan, "l": [pan]})
            self.assertNotIn(pan, json.dumps(out), pan)
            self.assertIn("•••• " + pan[-4:], out["msg"])
        keep = ("4111111111111112",                      # not Luhn-valid
                "37323433-31355108-005E000D",            # a device id
                "00000000-00000000-00000001",            # a device id that would pass the card check
                "+447700900123", "phone 020 7946 0958",  # phone numbers
                "1764374400", "fill #64 of 100")
        for t in keep:
            self.assertEqual(scrub(t), t, t)
        after = self.app.bus.last_id
        self.app.bus.publish("log", {"msg": "card 4111 1111 1111 1111 seen"})
        self.assertNotIn("4111 1111 1111 1111", json.dumps(self.app.bus.since(after)))
        r = self._req("GET", "/api/state", headers={"Cookie": self.cookie})
        self.assertNotIn("4111 1111 1111 1111", r.body.decode())

    def test_gate_other_device_blocks_vault_and_fills(self):
        self.app.settings.update({"device_uid": "00000000-00000000-00000000"})
        try:
            self.assertEqual(self.app.gate()["state"], "other_device")
            self.assertEqual(self._post("/api/fill", {"delay": 0}).status, 409)
            self.assertEqual(self._post("/api/op/refresh", {}).status, 409)
            self.assertFalse(self.app.ctl({"cmd": "fill"})["ok"])
            self.assertEqual(self._post("/api/settings", {"device_uid": "MOCK"}).status, 400)   # not via settings
            self.assertEqual(self._post("/api/device/remember", {}).status, 409)   # replacing needs a 2nd click
            self.assertEqual(self.app.gate()["state"], "other_device")
            self.assertEqual(self._post("/api/device/remember", {"replace": "yes"}).status, 409)   # only true
            self.assertEqual(self._post("/api/device/remember", {"replace": True}).status, 200)
            self.assertEqual(self.app.gate()["state"], "ok")
            self.assertEqual(self._post("/api/device/remember", {}).status, 200)   # same device: no-op
        finally:
            self.app.settings.update({"device_uid": "MOCK"})

    def test_gate_device_proof_failure_blocks(self):              # device proof (link v7)
        orig = self.app.devices.state
        self.app.devices.state = lambda: dict(orig(), proof="different")
        try:
            g = self.app.gate()
            self.assertEqual(g["state"], "not_genuine")
            self.assertIn("Do not type the PIN", g["text"])
            self.assertEqual(self._post("/api/fill", {"delay": 0}).status, 409)
            self.assertEqual(self._post("/api/op/refresh", {}).status, 409)
            self.assertFalse(self.app.ctl({"cmd": "fill"})["ok"])
            self.app.devices.state = lambda: dict(orig(), proof="verified")
            self.assertIn("device proof", self.app.gate()["verified_by"])
        finally:
            self.app.devices.state = orig

    def test_gate_loss_clears_device_metadata(self):               # security hardening
        app = self.app
        app.ops.entries = [{"id": 1, "title": "Northwind Bank", "type": "password"}]
        app.ops.audit = [{"no": 1, "domain": "northwind-bank.localhost"}]
        app.fills.history.append({"status": "done", "domain": "northwind-bank.localhost"})
        try:
            app.settings.update({"device_uid": "00000000-00000000-00000002"})
            self.assertEqual(app.gate()["state"], "other_device")
            self.assertEqual((app.ops.entries, app.ops.audit, app.fills.history), ([], [], []))
            self.assertEqual(app.devices.known_titles, [])
        finally:
            app.settings.update({"device_uid": "MOCK"})

    def test_gate_event_follows_changes(self):
        after = self.app.bus.last_id
        self.app.settings.update({"device_uid": "00000000-00000000-00000001"})
        try:
            ev = self._event("gate", after, pred=lambda d: d["state"] == "other_device")
            self.assertFalse(ev["data"]["ok"])
            self.assertIn("not the InkVault", ev["data"]["text"])
            self.assertEqual(ev["data"]["connected_uid"], "MOCK")
        finally:
            after = self.app.bus.last_id
            self.app.settings.update({"device_uid": "MOCK"})
        self.assertTrue(self._event("gate", after, pred=lambda d: d["state"] == "ok")["data"]["ok"])

    def test_forget_does_not_trust_the_next_device_on_its_own(self):
        try:
            self.assertEqual(self._post("/api/device/forget", {}).status, 200)
            time.sleep(0.3)
            self.assertIsNone(self.app.settings.get("device_uid"))           # no trust on first use again
            self.assertEqual(self.app.gate()["state"], "not_set_up")
            self.assertFalse(self.app.ctl({"cmd": "resume"})["ok"])         # resume goes through the gate
            self.assertEqual(self._post("/api/device/remember", {}).status, 200)   # set up by hand
            self.assertEqual(self.app.gate()["state"], "ok")
        finally:
            self.app.settings.update({"device_uid": "MOCK", "device_tofu": True})

    def test_auto_open_on_plug(self):
        opened = []
        app = self.app
        saved = (app.auto_open, app._opener, app._was_connected, app._last_auto_open)
        app.auto_open, app._opener = True, lambda view: opened.append(view)
        plug = lambda c: app._auto_open_hook({"type": "device", "data": {"connected": c}})
        try:
            app._was_connected, app._last_auto_open = False, 0.0
            plug(True)
            time.sleep(0.2)
            self.assertEqual(opened, ["device"])
            plug(True)                                        # still connected: not a new plug
            plug(False); plug(True)                           # flapping cable within 20 s: one window
            time.sleep(0.2)
            self.assertEqual(len(opened), 1)
            app._last_auto_open = 0.0
            app.http.ui_clients += 1                          # a window is showing
            plug(False); plug(True)
            app.http.ui_clients -= 1
            app.settings.update({"open_on_connect": False})   # the owner turned it off
            plug(False); plug(True)
            time.sleep(0.2)
            self.assertEqual(len(opened), 1)
            self.assertEqual(self._post("/api/settings", {"open_on_connect": True}).status, 200)
        finally:
            app.auto_open, app._opener, app._was_connected, app._last_auto_open = saved
            app.settings.update({"open_on_connect": True})

    def test_open_reuses_the_app_window(self):                     # no new window per `ctl open <view>`
        app = self.app
        opened = []
        saved = (app._window_opener, app.UI_ACK_WAIT_S)
        app._window_opener = lambda url: opened.append(url) or (True, "app window opened")
        app.UI_ACK_WAIT_S = 0.5
        try:
            after = app.bus.last_id
            app.http.ui_clients += 1                                   # a window is connected ...

            def window_answers():                                      # ... and answers like web/app.js does
                ev = app.bus.wait_for(lambda e: e["type"] == "ui_show", 3, after)
                if ev:
                    self._post("/api/ui/ack", {})
            t = threading.Thread(target=window_answers)
            t.start()
            ok, msg = app.ctl({"cmd": "open", "view": "vault"})["ok"], None
            t.join(3)
            self.assertTrue(ok)
            self.assertEqual(opened, [])
            ev = app.bus.wait_for(lambda e: e["type"] == "ui_show", 1, after)
            self.assertEqual(ev["data"]["view"], "vault")
            self.assertTrue(app.open_ui("nonsense")[0] is not None)    # stale count, nobody answers -> new window
            self.assertEqual(len(opened), 1)
            app.http.ui_clients -= 1
            app.open_ui("history")                                     # no window at all -> new window
            self.assertEqual(len(opened), 2)
        finally:
            app._window_opener, app.UI_ACK_WAIT_S = saved

    def test_pin_off_declared(self):
        self.assertIsNone(self.app.gate()["pin_off"])                    # mock firmware says nothing
        self.app.pin_off_declared = True
        try:
            g = self.app.gate()
            self.assertIs(g["pin_off"], True)
            self.assertEqual(g["pin_off_source"], "declared")
        finally:
            self.app.pin_off_declared = False

    def test_body_limit(self):
        self.assertEqual(self._post("/api/fill", {"x": "a" * 5000}).status, 413)

    # -- fills -------------------------------------------------------------------------

    def _fill_and_press(self, button):
        after = self.app.bus.last_id
        r = self._post("/api/fill", {"delay": 0})
        self.assertEqual(r.status, 200, r.body)
        self.assertIsNotNone(self._event("mock_waiting", after, pred=lambda d: d["lines"]))
        self.assertEqual(self._post("/api/fill", {"delay": 0}).status, 409, "one fill at a time")
        self.assertEqual(self._post("/api/mock/press", {"button": button}).status, 200)
        return self._event("fill_result", after)

    def test_fill_allowed_on_device(self):
        ev = self._fill_and_press("b4")
        d = ev["data"]
        self.assertEqual(d["status"], "done")
        self.assertEqual(d["typed"], 2)
        self.assertEqual(d["domain"], "devhub.localhost")
        self.assertEqual(d["fields"], ["username", "password"])
        self.assertTrue(any(t.endswith("Filled") for t, _ in self.notes))

    def test_device_log_after_a_fill(self):
        from inkvault_agent.link import MockDevice
        self._fill_and_press("b4")
        self.app.board.store.session_open = False
        after = self.app.bus.last_id
        ok, msg = self.app.ops.start("audit", {})
        self.assertTrue(ok, msg)
        if hasattr(MockDevice, "audit"):
            ev = self.app.bus.wait_for(lambda e: e["type"] == "mock_waiting" and e["data"]["lines"], 5, after)
            self.assertIsNotNone(ev, "the device must ask before the log is read")
            self.app.board.press("b4")
        ev = self.app.bus.wait_for(lambda e: e["type"] == "op" and e["data"]["state"] in ("done", "failed"), 8, after)
        self.assertIsNotNone(ev)
        if not hasattr(MockDevice, "audit"):
            self.assertEqual(ev["data"]["state"], "failed")
            self.assertIn("cannot read the device log", ev["data"]["message"])
            self.skipTest("link library without audit()")
        self.assertEqual(ev["data"]["state"], "done", ev["data"])
        recs = self.app.ops.audit
        last = recs[-1]
        self.assertEqual((last["result"], last["domain"]), ("typed", "devhub.localhost"))
        self.assertEqual(last["done"], ["username", "password"])
        n = len(recs)
        ok, _ = self.app.ops.start("audit", {})                 # session open now: no new prompt, nothing new
        self.assertTrue(ok)
        ev = self.app.bus.wait_for(lambda e: e["type"] == "op" and e["data"]["kind"] == "audit"
                                   and e["data"]["state"] == "done", 5, ev["id"])
        self.assertIsNotNone(ev)
        self.assertEqual(len(self.app.ops.audit), n)

    def test_fill_refused_on_device(self):
        d = self._fill_and_press("b1")["data"]
        self.assertEqual(d["status"], "refused")
        self.assertEqual(d["typed"], 0)

    def test_nothing_secret_in_events(self):
        self._fill_and_press("b4")
        with open(self.app.board.vault or _demo_vault()) as f:
            vault = json.load(f)
        entries = vault["entries"] if isinstance(vault, dict) else vault
        secrets = [e[k] for e in entries for k in ("password", "totp") if isinstance(e.get(k), str) and e[k]]
        dump = json.dumps(self.app.bus.since(0)) + json.dumps(self.app.snapshot())
        for s in secrets:
            self.assertNotIn(s, dump)

    def test_bad_delay(self):
        self.assertEqual(self._post("/api/fill", {"delay": 99}).status, 409)
        self.assertEqual(self._post("/api/fill", {"delay": "x"}).status, 409)

    # -- control socket and re-plug -------------------------------------------------------

    def test_ctl_socket_mode_and_status(self):
        path = ctl.socket_path()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)
        s = ctl.call({"cmd": "status"})
        self.assertTrue(s["ok"])
        self.assertTrue(s["device"]["connected"])
        self.assertFalse(ctl.call({"cmd": "nope"})["ok"])

    def test_replug(self):
        after = self.app.bus.last_id
        self.assertTrue(ctl.call({"cmd": "plug", "present": False})["ok"])
        self.assertIsNotNone(self._event("device", after, pred=lambda d: not d["connected"]))
        r = json.loads(self._req("GET", "/api/state", headers={"Cookie": self.cookie}).body)
        self.assertFalse(r["device"]["connected"])
        after = self.app.bus.last_id
        self.assertTrue(ctl.call({"cmd": "plug", "present": True})["ok"])
        self.assertIsNotNone(self._event("device", after, pred=lambda d: d["connected"]))


def _demo_vault():
    from inkvault_agent.link.mock import DEFAULT_VAULT
    return DEFAULT_VAULT


if __name__ == "__main__":
    unittest.main()
