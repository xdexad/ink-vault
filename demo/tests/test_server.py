"""Tests of the demo server: host routing, the login/2FA flow, forms, no value leaks in the log.

    python3 -m unittest discover -s demo/tests -v
"""
import http.client
import io
import pathlib
import sys
import threading
import unittest
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import fronts  # noqa: E402
import server  # noqa: E402
import sites  # noqa: E402


class DemoServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.log = io.StringIO()
        cls.srv = server.make_server(port=0, log_stream=cls.log)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, host, path, form=None, cookie=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": "%s:%d" % (host, self.port)}
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            headers["Cookie"] = cookie
        c.request("POST" if form is not None else "GET", path, body, headers)
        r = c.getresponse()
        data = r.read().decode("utf-8")
        c.close()
        return r, data

    def test_host_parsing(self):
        self.assertEqual(server.site_for_host("NorthWind-Bank.localhost:8800"), "northwind-bank.localhost")
        self.assertEqual(server.site_for_host("devhub.localhost."), "devhub.localhost")
        self.assertIsNone(server.site_for_host("evil.example"))
        self.assertIsNone(server.site_for_host("[::1]:8800"))

    def test_demo_page_lists_the_steps_in_order(self):
        r, body = self.req("localhost", "/demo")
        self.assertEqual(r.status, 200)
        pos = [body.index("http://%s:%d%s" % (h, self.port, p)) for _, h, p, _ in sites.DEMO_STEPS]
        self.assertEqual(pos, sorted(pos))
        self.assertIn("All demo sites", body)
        self.assertIn(sites.DEMO_FOOTER, body)
        for host, _, _ in sites.DEMO_EXTRA:
            self.assertIn(host, sites.SITES)

    def test_index_on_unknown_host(self):
        r, body = self.req("localhost", "/")
        self.assertEqual(r.status, 200)
        self.assertIn("northwind-bank-login.localhost:%d" % self.port, body)

    def test_bank_login_2fa_account(self):
        r, body = self.req("northwind-bank.localhost", "/")
        self.assertIn('type="password"', body)
        self.assertIn("Northwind Bank", body)
        r, _ = self.req("northwind-bank.localhost", "/login",
                        {"customer_id": "demo.user", "password": "s3cret-VALUE-x"})
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/2fa")
        cookie = r.getheader("Set-Cookie").split(";")[0]
        r, body = self.req("northwind-bank.localhost", "/2fa", {"otp": "12345"})
        self.assertEqual(r.status, 400)
        r, body = self.req("northwind-bank.localhost", "/account", cookie=cookie)
        self.assertEqual((r.status, r.getheader("Location")), (303, "/"))    # no session before the 2FA step
        r, _ = self.req("northwind-bank.localhost", "/2fa", {"otp": "123456"})
        self.assertEqual(r.headers["Location"], "/account")
        session = r.getheader("Set-Cookie").split(";")[0]
        r, body = self.req("northwind-bank.localhost", "/account", cookie=cookie + "; " + session)
        self.assertIn("Welcome, demo.user", body)
        self.assertIn("Log out", body)
        self.assertNotIn("s3cret-VALUE-x", body)
        r, _ = self.req("northwind-bank.localhost", "/logout", {})
        self.assertEqual(r.getheader("Location"), "/")
        self.assertTrue(all("Max-Age=0" in c for c in r.headers.get_all("Set-Cookie")))
        self.assertEqual(len(r.headers.get_all("Set-Cookie")), 2)

    def test_signed_in_pages_need_a_session_and_show_the_footer(self):
        r, _ = self.req("devhub.localhost", "/dashboard")
        self.assertEqual((r.status, r.getheader("Location")), (303, "/"))
        r, _ = self.req("devhub.localhost", "/session", {"login": "demo.dev", "password": "x"})
        cookie = r.getheader("Set-Cookie").split(";")[0]
        r, body = self.req("devhub.localhost", "/dashboard", cookie=cookie)
        self.assertIn("Log out", body)
        r, _ = self.req("devhub.localhost", "/logout", {})
        self.assertIn("Max-Age=0", r.getheader("Set-Cookie"))
        r, _ = self.req("northwind-bank.localhost", "/flow/push/approve")
        self.assertIn("nw_session=1", r.getheader("Set-Cookie"))
        for host, path in (("devhub.localhost", "/"), ("northwind-bank.localhost", "/"), ("eshop.localhost", "/checkout")):
            _, body = self.req(host, path)
            self.assertIn(sites.DEMO_FOOTER, body, host)
        self.assertTrue(sites.DEMO_FOOTER.startswith(fronts.FOOTER.split(" Nothing")[0]))

    def test_lookalike_same_look_no_parsing(self):
        _, real = self.req("northwind-bank.localhost", "/")
        _, fake = self.req("northwind-bank-login.localhost", "/")
        self.assertEqual(real, fake)  # identical page, only the domain differs
        r, _ = self.req("northwind-bank-login.localhost", "/login",
                        {"customer_id": "demo.user", "password": "s3cret-VALUE-x"})
        self.assertEqual(r.status, 303)
        self.assertIsNone(r.getheader("Set-Cookie"))
        r, body = self.req("northwind-bank-login.localhost", r.getheader("Location"))
        self.assertIn("Demo look-alike site", body)

    def test_change_password(self):
        r, body = self.req("northwind-bank.localhost", "/settings/password",
                           {"current_password": "a", "new_password": "x" * 14, "confirm_password": "y" * 14})
        self.assertEqual(r.status, 400)
        self.assertIn("do not match", body)
        r, _ = self.req("northwind-bank.localhost", "/settings/password",
                        {"current_password": "a", "new_password": "x" * 14, "confirm_password": "x" * 14})
        self.assertEqual(r.getheader("Location"), "/settings/password?done=1")
        r, _ = self.req("devhub.localhost", "/settings/security", {"old": "a", "new1": "b", "new2": "b"})
        self.assertEqual(r.status, 303)

    def test_devhub_labels_and_no_dead_controls(self):
        _, body = self.req("devhub.localhost", "/")
        self.assertIn('<label for="dh-password">Password</label>', body)     # persistent labels
        self.assertIn('placeholder="Password"', body)
        self.assertNotIn("Continue with SSO", body)

    def test_eshop_variants_and_order(self):
        for path, needle in [("/checkout", '<label for="f-family_name">Last name</label>'),
                             ("/express/checkout", "<label>Surname<input"),
                             ("/guest/checkout", 'aria-labelledby="l-postal_code"'),
                             ("/quick/checkout", 'placeholder="Postcode"'),
                             ("/business/checkout", "VAT number")]:
            r, body = self.req("eshop.localhost", path)
            self.assertEqual(r.status, 200, path)
            self.assertIn(needle, body, path)
        _, body = self.req("eshop.localhost", "/quick/checkout")
        self.assertNotIn("<label", body)
        form = {"given_name": "Jane", "family_name": "Tester", "street": "12 Example Street",
                "city": "Exampleton", "postal_code": "EX1 2AB", "country": "United Kingdom",
                "phone": "+44 7700 900123", "email": "jane.tester@example.com"}
        r, body = self.req("eshop.localhost", "/checkout", form)
        self.assertEqual(r.status, 200)
        self.assertIn("12 Example Street", body)
        r, body = self.req("eshop.localhost", "/business/checkout", form)
        self.assertEqual(r.status, 400)  # company fields missing
        self.assertIn('value="Exampleton"', body)  # form keeps the values

    def test_eshop_card_pages(self):
        r, body = self.req("eshop.localhost", "/card/checkout")
        self.assertEqual(r.status, 200)
        for needle in ('autocomplete="cc-number"', "Name on card", "Expiry (MM/YY)", "Security code (CVV)",
                       "Delivery address", "4111 1111 1111 1111"):
            self.assertIn(needle, body)
        _, body = self.req("eshop.localhost", "/card/split")
        self.assertIn('placeholder="YYYY"', body)
        self.assertIn('name="cc_csc" type="password"', body)
        self.assertNotIn("Delivery address", body)
        form = {"cc_name": "Jane Tester", "cc_number": "4111 1111 1111 1111", "cc_exp_month": "12",
                "cc_exp_year": "2030", "cc_csc": "123"}
        r, body = self.req("eshop.localhost", "/card/split", form)
        self.assertEqual(r.status, 200)
        self.assertIn("ending 1111", body)
        self.assertNotIn("4111 1111", body.split("<p role")[1])      # the order page shows the last 4 only
        self.assertNotIn("123", body.split("<p role")[1])

    def test_eshop_payment_3ds_and_lookalike(self):
        r, body = self.req("eshop.localhost", "/checkout/payment")
        self.assertEqual(r.status, 200)
        for needle in ('id="card-number"', 'autocomplete="cc-csc"', ">Pay</button>"):
            self.assertIn(needle, body)
        r, _ = self.req("eshop.localhost", "/checkout/payment", {"card-number": "4111111111111111"})
        self.assertEqual(r.getheader("Location"), "/checkout/3ds")
        _, body = self.req("eshop.localhost", "/checkout/3ds")
        self.assertIn("3-D Secure: verify your payment", body)
        self.assertIn('name="otp"', body)
        r, body = self.req("eshop-pay.localhost", "/checkout/payment")
        self.assertEqual(r.status, 200)
        self.assertIn("eshop", body)
        r, _ = self.req("eshop-pay.localhost", "/checkout/3ds")
        self.assertEqual(r.status, 404)
        _, body = self.req("eshop.localhost", "/card/3ds")
        self.assertIn("3-D Secure: confirm payment", body)
        self.assertIn('name="otp"', body)
        r, body = self.req("eshop-pay.localhost", "/card/split")
        self.assertEqual(r.status, 200)
        self.assertIn('placeholder="YYYY"', body)
        r, _ = self.req("eshop-pay.localhost", "/card/split", {"cc_number": "4111111111111111"})
        self.assertEqual(r.status, 303)                         # drained, nothing echoed

    def test_new_2fa_and_simple_pages(self):
        _, body = self.req("northwind-bank.localhost", "/2fa/split")
        self.assertEqual(body.count('class="digit"'), 6)
        r, _ = self.req("northwind-bank.localhost", "/2fa/split", {"d%d" % i: str(i) for i in range(1, 7)})
        self.assertEqual(r.getheader("Location"), "/account")
        r, _ = self.req("northwind-bank.localhost", "/2fa/split", {"d1": "1"})
        self.assertEqual(r.status, 400)
        _, body = self.req("northwind-bank.localhost", "/2fa/sms")
        self.assertIn("text message", body)
        _, body = self.req("eshop.localhost", "/simple/checkout")
        self.assertIn("Address line 2 (optional)", body)
        form = {"full_name": "Jane Tester", "street": "12 Example Street", "city": "Exampleton",
                "postal_code": "EX1 2AB", "country": "United Kingdom", "email": "jane.tester@example.com",
                "email2": "jane.tester@example.com"}
        r, body = self.req("eshop.localhost", "/simple/checkout", form)
        self.assertEqual(r.status, 200)
        self.assertIn("Jane Tester", body)

    def test_2fa_setup_page(self):
        r, body = self.req("devhub.localhost", "/settings/2fa")
        self.assertEqual(r.status, 200)
        self.assertIn("Turn on two-factor authentication", body)
        import qr
        if qr.available():
            self.assertIn("<svg", body)
            m = qr.matrix("otpauth://totp/x?secret=ABC")
            self.assertEqual(len(m), len(m[0]))
        else:
            self.assertIn("QR code unavailable", body)

    def test_northwind_flow_chain(self):
        r, body = self.req("northwind-bank.localhost", "/flow/signin")
        self.assertIn("Customer ID", body)
        self.assertNotIn('type="password"', body)
        r, _ = self.req("northwind-bank.localhost", "/flow/signin", {"customer_id": "demo.user"})
        self.assertEqual(r.getheader("Location"), "/flow/password")
        cookie = r.getheader("Set-Cookie").split(";")[0]
        r, body = self.req("northwind-bank.localhost", "/flow/password", cookie=cookie)
        self.assertIn("Signing in as demo.user", body)
        r, _ = self.req("northwind-bank.localhost", "/flow/password", {"password": "x"})
        self.assertEqual(r.getheader("Location"), "/flow/2fa")
        r, _ = self.req("northwind-bank.localhost", "/flow/2fa", {"otp": "123456"})
        self.assertEqual(r.getheader("Location"), "/flow/trust")
        r, body = self.req("northwind-bank.localhost", "/flow/trust")
        self.assertIn("Not now", body)
        r, _ = self.req("northwind-bank.localhost", "/flow/trust", {"trust": "no"})
        self.assertEqual(r.getheader("Location"), "/account")

    def test_flow_variants(self):
        r, body = self.req("northwind-bank.localhost", "/flow/wrong", {"customer_id": "a", "password": "b"})
        self.assertEqual(r.status, 200)
        self.assertIn('role="alert">Incorrect customer ID or password.', body)
        for path, needle in [("/flow/spa", 'id="s2" hidden'), ("/flow/push", "Approve the sign-in on your phone"),
                             ("/flow/method", "Choose how to verify"), ("/flow/question", "first pet"),
                             ("/flow/captcha", "not a robot"), ("/flow/expired", "has expired"),
                             ("/flow/reask", "Customer ID"), ("/flow/qr", "Scan this QR code with your phone")]:
            r, body = self.req("northwind-bank.localhost", path)
            self.assertEqual(r.status, 200, path)
            self.assertIn(needle, body, path)
        r, _ = self.req("northwind-bank.localhost", "/flow/reask/password", {"password": "x"})
        self.assertEqual(r.getheader("Location"), "/flow/reask/again")
        _, body = self.req("northwind-bank.localhost", "/flow/reask/again")
        self.assertIn("enter your password again", body)

    def test_sso_pair(self):
        _, body = self.req("docs.tandem.localhost", "/")
        self.assertIn("http://id.keystone.localhost:%d/authorize?client=tandem" % self.port, body)
        _, body = self.req("docs.tandem.localhost", "/?idp=lookalike")
        self.assertIn("keystone-id.localhost", body)
        r, body = self.req("id.keystone.localhost", "/authorize?client=tandem")
        self.assertIn("Choose an account", body)
        r, _ = self.req("id.keystone.localhost", "/login", {"username": "demo.user", "password": "x"})
        self.assertEqual(r.getheader("Location"), "/mfa")
        r, _ = self.req("id.keystone.localhost", "/login", {"username": "demo.user", "password": "x"},
                        cookie="ks_mfa=other")
        self.assertEqual(r.getheader("Location"), "http://mfa.keystone.localhost:%d/mfa" % self.port)
        r, body = self.req("id.keystone.localhost", "/consent")
        self.assertIn("Tandem Docs wants to read your profile", body)
        r, _ = self.req("id.keystone.localhost", "/consent", {"allow": "1"}, cookie="ks_user=demo.user")
        self.assertTrue(r.getheader("Location").startswith("http://docs.tandem.localhost:%d/callback" % self.port))
        _, body = self.req("docs.tandem.localhost", "/callback?u=demo.user")
        self.assertIn("You are signed in as demo.user", body)
        r, body = self.req("keystone-id.localhost", "/login", {"username": "demo.user", "password": "LEAK-X"})
        self.assertNotIn("LEAK-X", body)
        self.assertNotIn("ks_user", r.getheader("Set-Cookie") or "")

    def test_english_only(self):
        extra = [("id.keystone.localhost", "/authorize"), ("id.keystone.localhost", "/login"),
                 ("id.keystone.localhost", "/mfa"), ("id.keystone.localhost", "/consent"),
                 ("mfa.keystone.localhost", "/mfa"), ("docs.tandem.localhost", "/callback")]
        for host, path in [(h, p) for h, p, _ in sites.INDEX_LINKS] + extra:
            _, body = self.req(host, path)
            self.assertTrue(all(ord(c) < 0x250 or c in "·—“”€£→…•◆" for c in body), path)

    def test_escaping(self):
        r, body = self.req("devhub.localhost", "/dashboard", cookie="dh_user=%3Cscript%3E")
        self.assertIn("&lt;script&gt;", body)
        self.assertNotIn("<script>", body)

    def test_log_has_no_values(self):
        self.req("northwind-bank.localhost", "/login?token=q-SECRET",
                 {"customer_id": "demo.user", "password": "LOG-LEAK-CHECK"})
        log = self.log.getvalue()
        self.assertIn("northwind-bank.localhost/login", log)
        self.assertNotIn("LOG-LEAK-CHECK", log)
        self.assertNotIn("q-SECRET", log)
        self.assertNotIn("demo.user", log)

    def test_body_limit(self):
        r, _ = self.req("eshop.localhost", "/checkout", {"given_name": "x" * (server.MAX_BODY + 10)})
        self.assertEqual(r.status, 413)

    def test_loopback_only(self):
        with self.assertRaises(ValueError):
            server.make_server(port=0, bind="0.0.0.0")


if __name__ == "__main__":
    unittest.main()


class FrontsTest(unittest.TestCase):
    """The sixteen static fictional sign-in fronts (demo/fronts.py) and their catalog."""

    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server(port=0, log_stream=io.StringIO())
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def get(self, host, path="/", method="GET", body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(method, path, body, {"Host": "%s:%d" % (host, self.port),
                                       "Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        data = r.read().decode("utf-8")
        c.close()
        return r, data

    def test_sixteen_distinct_hosts(self):
        self.assertEqual(len(fronts.FRONTS), 16)
        labels = [f.label for f in fronts.FRONTS]
        self.assertEqual(len(set(labels)), 16)
        for label in labels:   # one DNS label each, so a single wildcard certificate covers them
            self.assertRegex(label, r"^[a-z0-9]+(-[a-z0-9]+)*$")
            self.assertIn(label + ".localhost", sites.SITES)
        for twin in fronts.LOOKALIKES:       # look-alikes: same pages, other host, no vault entry
            self.assertIn(twin.host, sites.SITES)
            self.assertEqual(twin.html("/"), twin.html("/"))
            self.assertEqual(twin.pages, {f.label: f for f in fronts.FRONTS}[twin.lookalike_of].pages)

    def test_pages_never_send_anything(self):
        for f in fronts.FRONTS + fronts.LOOKALIKES:
            for path in f.pages:
                r, body = self.get(f.host, path)
                where = f.label + path
                self.assertEqual(r.status, 200, where)
                self.assertIn("form-action 'none'", r.getheader("Content-Security-Policy") or "")
                self.assertIn('<meta name="robots" content="noindex, nofollow">', body)
                self.assertIn("connect-src 'none'", body)
                self.assertNotIn("<script>", body)          # no inline code: CSP script-src 'self'
                self.assertNotIn("<style", body)
                self.assertNotIn(' style="', body)
                self.assertNotIn("unsafe-inline", body)
                self.assertIn(fronts.FOOTER, body)
                self.assertNotRegex(body, r"<form[^>]*(action|method)=", where)
                for bad in ("fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "document.cookie",
                            "sendBeacon", "WebSocket", "http://", "https://"):
                    self.assertNotIn(bad, body, (where, bad))
                self.assertTrue(all(ord(c) < 0x250 or c in "\u00b7\u2014\u201c\u201d\u20ac\u00a3\u2192\u2026\u2022\u25c6"
                                    for c in body), where)

    def test_catalog_matches_pages(self):
        from catalog import CATALOG
        self.assertEqual(len(CATALOG), 18)
        self.assertEqual(sum(1 for c in CATALOG if c.get("lookalike_of")), 2)
        for c in CATALOG:
            self.assertEqual("entry" in c, not c.get("lookalike_of"), c["id"])
        for site in CATALOG:
            front = sites.SITES[site["host"]]
            paths = [p["path"] for p in site["pages"]]
            for page in site["pages"]:
                html_ = front.html(page["path"])
                for name in page["fields"]:
                    self.assertIn('name="%s"' % name, html_, (site["id"], page["path"], name))
                self.assertIn('data-next="%s"' % page["next"], html_, site["id"])
                self.assertIn(page["next"], list(front.pages), site["id"])
            done = front.html(site["done_path"])
            self.assertIn("data-logout", done, site["id"])
            self.assertNotIn("<form", done, site["id"])
            if site.get("done_text"):
                self.assertIn(site["done_text"], done)
            self.assertEqual(paths[0], "/")

    def test_assets_same_origin(self):
        for name, ctype in (("/iv-front.js", "javascript"), ("/site.css", "text/css"), ("/favicon.svg", "svg"),
                            ("/robots.txt", "text/plain")):
            r, body = self.get("termwell.localhost", name)
            self.assertEqual(r.status, 200, name)
            self.assertIn(ctype, r.getheader("Content-Type"))
        self.assertIn("Disallow: /", self.get("tallyra.localhost", "/robots.txt")[1])
        js = self.get("tallyra.localhost", "/iv-front.js")[1]
        self.assertIn("preventDefault", js)
        self.assertNotIn(".focus(", js)          # no late focus steal while the agent types
        page = self.get("tallyra.localhost", "/")[1]
        self.assertEqual(page.count(" autofocus"), 1)
        self.assertIn('<input autofocus id="card-number"', page)

    def test_post_is_refused_and_not_parsed(self):
        r, body = self.get("orbelle.localhost", "/password", "POST", "passwd=LEAK-X")
        self.assertEqual(r.status, 405)
        self.assertNotIn("LEAK-X", body)
        self.assertEqual(self.get("orbelle.localhost", "/other")[0].status, 404)
        self.assertEqual(self.get("orbelle.localhost", "/verify/")[0].status, 200)
        self.assertEqual(self.get("orbelle.localhost", "/verify/index.html")[0].status, 200)

    def test_public_base(self):
        old = server.PUBLIC_BASE
        try:
            server.PUBLIC_BASE = "demo.example"
            self.assertEqual(server.site_for_host("Orbelle.demo.example:443"), "orbelle.localhost")
            self.assertIsNone(server.site_for_host("devhub.demo.example"))      # not a front: not public
            self.assertIsNone(server.site_for_host("x.orbelle.demo.example"))
            self.assertEqual(self.get("devhub.demo.example")[0].status, 404)
            self.assertEqual(self.get("tallyra.demo.example")[0].status, 200)
        finally:
            server.PUBLIC_BASE = old

    def test_startup_text_lists_every_front(self):
        text = server.startup_text(8800)
        for f in fronts.FRONTS + fronts.LOOKALIKES:
            self.assertIn("http://%s:8800/" % f.host, text)
        self.assertIn("http://devhub.localhost:8800/", text)

    def test_export(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            labels = fronts.export(d)
            self.assertEqual(len(labels), 18)
            self.assertTrue((pathlib.Path(d) / "termwell" / "verify" / "index.html").is_file())
            self.assertTrue((pathlib.Path(d) / "termwell" / "iv-front.js").is_file())
            self.assertTrue((pathlib.Path(d) / "harbourline-secure" / "robots.txt").is_file())
            self.assertTrue((pathlib.Path(d) / "marketta" / "address" / "saved" / "index.html").is_file())
