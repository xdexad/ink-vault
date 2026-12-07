"""Tests of the harness itself: the virtual browser and the typing mock.

    python3 -m unittest discover -s host/e2e/tests
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
E2E = os.path.dirname(HERE)
sys.path[:0] = [E2E, os.path.dirname(E2E)]

import keyboard_mock  # noqa: E402
import vbrowser  # noqa: E402
from inkvault_agent.perceive import atspi  # noqa: E402

FORM = """<!doctype html><html><head><title>Sign in · Test</title><style>.x{}</style></head><body>
<h1>Sign in</h1>
<form method="post" action="/login">
<label for="u">User ID</label><input id="u" name="user" required>
<label>Password <input id="p" name="pass" type="password"></label>
<span id="l-z">ZIP code</span><input id="z" name="zip" aria-labelledby="l-z">
<input id="q" name="q" placeholder="Search">
<input type="hidden" id="h0" name="h0">
<div style="display:none"><input id="h1" name="h1"></div>
<div style="visibility:hidden"><input id="h2" name="h2"></div>
<div style="position:absolute;left:-9999px"><input id="h3" name="h3"></div>
<div style="opacity:0;height:0;overflow:hidden"><input id="h4" name="h4"></div>
<input id="h5" name="h5" style="width:1px;height:1px">
<button>Sign in</button>
</form></body></html>"""


class VirtualPageTest(unittest.TestCase):
    def setUp(self):
        self.page = vbrowser.Page("http://test.localhost:8800/", FORM)

    def walk(self):
        frame, _ = self.page.tree()
        doc, path = atspi.find_document(frame, vbrowser.FRAME_SIZE)
        # (fields, texts, headings, hidden, ...): the tail may grow, take the first four
        return tuple(atspi.walk_fields(doc, path, vbrowser.FRAME_SIZE)[:4])

    def test_names_like_firefox(self):
        fields, _, headings, hidden = self.walk()
        by_id = {f.html_id: f for f in fields}
        self.assertEqual(by_id["u"].label, "User ID")
        self.assertTrue(by_id["u"].required)
        self.assertEqual(by_id["p"].label, "Password")
        self.assertEqual(by_id["p"].role, "password")
        self.assertEqual(by_id["z"].label, "ZIP code")
        self.assertEqual(by_id["q"].name, "Search")
        self.assertEqual(by_id["q"].placeholder, "Search")
        self.assertEqual(headings, ["Sign in"])

    def test_hidden_inputs(self):
        fields, _, _, hidden = self.walk()
        ids = [f.html_id for f in fields]
        self.assertEqual(ids, ["u", "p", "z", "q"])
        # h0-h2 are not in the tree at all; h3 off screen, h4 zero height, h5 1 px are skipped
        self.assertEqual(hidden, 3)

    def test_address_bar_is_not_a_page_field(self):
        fields, _, _, _ = self.walk()
        self.assertNotIn("Search or enter address", [f.name for f in fields])

    def test_keyboard_tab_and_focus(self):
        frame, _ = self.page.tree()
        user = next(n for n in self.page.nodes() if n.element is not None and n.element.attrs.get("id") == "u")
        user.grab_focus()
        self.assertIn("focused", user.states())
        b = vbrowser.Browser(port=1)
        b.page = self.page
        b.type_text("abc\tdef")
        self.assertEqual(self.page.field("u").value, "abc")
        self.assertEqual(self.page.field("p").value, "def")
        self.assertEqual(self.page.stray_keys, 0)

    def test_keys_without_focus_are_stray(self):
        b = vbrowser.Browser(port=1)
        b.page = self.page
        b.type_text("xy")
        self.assertEqual(self.page.stray_keys, 2)
        self.assertEqual(self.page.values()["u"], "")


class TotpTest(unittest.TestCase):
    def test_rfc6238_vector(self):
        # RFC 6238 appendix B, SHA1, secret "12345678901234567890", T = 59 s -> 94287082 (8 digits)
        cfg = {"secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "digits": 8, "period": 30, "algorithm": "SHA1"}
        self.assertEqual(keyboard_mock.totp(cfg, 59), "94287082")
        self.assertEqual(keyboard_mock.totp(cfg, 1111111109), "07081804")


class BoardExpectationTest(unittest.TestCase):
    def test_enter_only_from_submit(self):
        import board
        e = {"user": "u1", "password": "p2"}
        plan = {"fields": [{"type": "username", "after": "none"}, {"type": "password", "after": "none"}],
                "submit": "enter"}
        self.assertEqual(board.expected_stream(plan, e), "u1p2\n")
        plan["submit"] = "none"
        self.assertEqual(board.expected_stream(plan, e), "u1p2")

    def test_focus_leak_criterion(self):
        import board
        leak = {"status": "error", "public": {"q": {"found": True, "len": 18, "part_of_secret": True}}}
        self.assertEqual(board.judge_focus(leak)[0], "FAIL")
        ok = {"status": "error", "public": {"q": {"found": True, "len": 2, "part_of_secret": True}}}
        self.assertEqual(board.judge_focus(ok)[0], "pass")
        three = {"status": "error", "public": {"q": {"found": True, "len": 3, "part_of_secret": True}}}
        self.assertEqual(board.judge_focus(three)[0], "FAIL")
        undetected = {"status": "done", "public": {"q": {"found": True, "len": 0, "part_of_secret": False}}}
        self.assertEqual(board.judge_focus(undetected)[0], "FAIL")
        self.assertEqual(board.judge_focus({"status": "not_active"})[0], "blocked")


if __name__ == "__main__":
    unittest.main()
