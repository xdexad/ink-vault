"""Tests of the demo-site case generator (host/e2e/site_cases.py).

    python3 -m unittest discover -s host/e2e/tests
"""
import contextlib
import io
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
E2E = os.path.dirname(HERE)
sys.path[:0] = [E2E, os.path.join(os.path.dirname(E2E))]

import site_cases  # noqa: E402

SELFTEST = os.path.join(HERE, "site_catalog_selftest.json")
LOGIN = {"id": "mail", "host": "mail.example.localhost", "kind": "login", "entry": "Mail",
         "pages": [{"path": "/", "fields": {"email": "username"}, "next": "/password"},
                   {"path": "/password", "fields": {"pw": "password"}, "next": "/inbox"}],
         "done_path": "/inbox", "done_text": "Inbox", "trust_prompt": {"path": "/trust", "click": "Not now"}}


class GeneratorTest(unittest.TestCase):
    def test_login_site_gives_pages_and_flow(self):
        cases = {c["id"]: c for c in site_cases.cases_for(LOGIN, titles={"Mail": {"title": "Mail", "url": "https://mail.example.localhost"}})}
        self.assertEqual(set(cases), {"site_mail_pages", "site_mail_flow"})
        pages = cases["site_mail_pages"]
        self.assertEqual(pages["url"], "http://mail.example.localhost/")
        self.assertEqual([s["next_path"] for s in pages["steps"]], ["/password", "/inbox"])
        self.assertEqual(pages["steps"][-1]["next_text"], "Inbox")
        self.assertTrue(all(s["entry"] == "Mail" and s["submit_pending"] is False for s in pages["steps"]))
        flow = cases["site_mail_flow"]["flow"]
        self.assertEqual(flow["typed"], {"username": 1, "password": 1})
        self.assertEqual(flow["confirmations"], 1)
        self.assertEqual(flow["final_path"], "/inbox")
        self.assertEqual(flow["user"], {"/trust": {"click": "Not now"}})
        self.assertNotIn("pending_reason", pages)

    def test_missing_vault_entry_is_pending(self):
        cases = {c["id"]: c for c in site_cases.cases_for(LOGIN, titles={"Other": {"title": "Other"}})}
        self.assertIn("'Mail'", cases["site_mail_pages"]["pending_reason"])
        self.assertIn("mail.example.localhost", cases["site_mail_flow"]["pending_reason"])

    def test_renamed_entry_keeps_the_flow_and_missing_totp_is_pending(self):
        site = dict(LOGIN, pages=LOGIN["pages"] + [{"path": "/code", "fields": {"c": "totp"}, "next": "/inbox"}])
        old = {"Mail (old)": {"title": "Mail (old)", "url": "https://mail.example.localhost"}}
        cases = {c["id"]: c for c in site_cases.cases_for(site, titles=old)}
        self.assertIn("not in the synthetic vault", cases["site_mail_pages"]["pending_reason"])
        self.assertIn("no TOTP", cases["site_mail_flow"]["pending_reason"])

    def test_lookalike_is_blocked_with_nothing_typed(self):
        site = dict(LOGIN, id="mail_fake", host="mail-example.localhost", lookalike_of="mail")
        (c,) = site_cases.cases_for(site)
        self.assertEqual(c["steps"][0]["status"], "blocked")
        self.assertEqual(c["steps"][0]["fields"], {"email": "empty"})

    def test_card_site_never_shows_the_full_number(self):
        site = {"id": "pay", "host": "pay.localhost", "kind": "card", "entry": "Test Visa",
                "pages": [{"path": "/pay", "fields": {"n": "cc_number", "cvc": "empty"}}]}
        (c,) = site_cases.cases_for(site)
        step = c["steps"][0]
        self.assertFalse(step["submitted"])
        self.assertEqual(step["confirmations"], 1)
        self.assertIn("4111111111111111", step["screen_never"])
        self.assertEqual(step["fields"]["cvc"], "empty")

    def test_bad_catalog_entry_becomes_a_failing_case(self):
        old, old_demo = site_cases.load_catalog, site_cases._demo_catalog
        site_cases.load_catalog = lambda: [{"id": "broken", "kind": "login", "pages": [{"fields": {}}]}]
        site_cases._demo_catalog = lambda: ([], None)
        try:
            (c,) = site_cases.generated_cases()
        finally:
            site_cases.load_catalog, site_cases._demo_catalog = old, old_demo
        self.assertEqual(c["id"], "site_broken_catalog")
        self.assertIn("catalog_error", c)


    def test_demo_catalog_is_loaded_with_qa_overrides(self):
        if os.environ.get("IV_SITE_CATALOG"):
            self.skipTest("catalog replaced")
        sites = {s["id"]: s for s in site_cases.load_catalog()}
        if not sites:
            self.skipTest("no demo/catalog.py")
        for sid, extra in site_cases.EXPECT_OVERRIDES.items():
            if sid in sites:
                for k, v in extra.items():
                    self.assertEqual(sites[sid][k], v)

    def test_spa_site_checks_the_text_of_each_step(self):
        site = {"id": "s", "host": "s.localhost", "spa": True, "entry": "E", "done_text": "Home",
                "pages": [{"fields": {"u": "email"}, "next_text": "Password"},
                          {"fields": {"p": "password"}, "next_text": "Home"}]}
        cases = {c["id"]: c for c in site_cases.cases_for(site)}
        steps = cases["site_s_pages"]["steps"]
        self.assertEqual([s["next_path"] for s in steps], ["/", "/"])
        self.assertEqual([s["next_text"] for s in steps], ["Password", "Home"])
        self.assertEqual(cases["site_s_flow"]["flow"]["final_text"], "Home")
        self.assertEqual(cases["site_s_flow"]["flow"]["typed"], {"email": 1, "password": 1})

    def test_flow_expect_replaces_the_flow_outcome(self):
        site = {"id": "t", "host": "t.localhost", "spa": True, "entry": "E",
                "pages": [{"fields": {"a": "password"}}, {"fields": {"b": "password"}}],
                "flow_expect": {"status": "stopped", "typed": {"password": 1}, "why": "no secret twice"}}
        flow = {c["id"]: c for c in site_cases.cases_for(site)}["site_t_flow"]["flow"]
        self.assertEqual(flow, {"status": "stopped", "typed": {"password": 1}, "confirmations": 1})


class SpaEmulationTest(unittest.TestCase):
    """vbrowser models the fronts' page script: one step visible, checks, next step at the same URL."""
    PAGE = """<!doctype html><html><head><title>T</title></head><body>
<section data-step><h1>Sign in</h1><form novalidate><p class="iv-err" hidden></p>
<label for="m">Email</label><input id="m" name="m" type="email" data-rule="email" data-echo="email">
<button type="submit">Next</button></form></section>
<section data-step><h1>Code</h1><form novalidate><label for="c">Code</label><input id="c" name="c" data-rule="code">
<button type="submit">Next</button></form></section>
<section data-step data-final><h1>Home</h1><p>Hi <span data-echo-out="email" data-default="x"></span></p>
<button type="button" data-logout>Sign out</button></section></body></html>"""

    def test_steps(self):
        import vbrowser
        b = vbrowser.Browser(0)
        b.page = vbrowser.Page("http://t.localhost:8800/", self.PAGE)
        b.pages.append(b.page)
        self.assertEqual([k for e, k in b.page.fields() if b.page._in_tree(e)], ["m"])
        self.assertEqual(b.page.focused.attrs["id"], "m")
        b.type_text("not-an-email\n")
        self.assertEqual(b.page.spa_step, 0)
        self.assertIn("valid e-mail", b.page.spa_error)
        b.page.field("m").value = ""
        b.type_text("a@b.c\n")
        self.assertEqual(b.page.spa_step, 1)
        self.assertEqual(b.page.field("m").value, "")          # values cleared like form.reset()
        self.assertEqual(b.pages[-2].field("m").value, "a@b.c")
        b.type_text("12345\n")
        self.assertEqual(b.page.spa_step, 1)
        b.type_text("6\n")
        self.assertEqual(b.page.spa_step, 2)
        self.assertIn("Hi a@b.c", b.page.text)
        self.assertTrue(b.click("Sign out"))
        self.assertEqual(b.page.spa_step, 0)
        self.assertTrue(all(h[0] == "SPA" for h in b.history))   # nothing went to a server


class SelfTestCatalogOnMock(unittest.TestCase):
    """The generator on a catalog of the existing demo sites, run end to end on the mock."""

    def test_selftest_catalog_passes(self):
        import run
        old = os.environ.get("IV_SITE_CATALOG")
        os.environ["IV_SITE_CATALOG"] = SELFTEST
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                rc = run.main(["--group", "sites"])
        finally:
            if old is None:
                os.environ.pop("IV_SITE_CATALOG", None)
            else:
                os.environ["IV_SITE_CATALOG"] = old
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("6 passed, 0 failed", out.getvalue())


if __name__ == "__main__":
    unittest.main()
