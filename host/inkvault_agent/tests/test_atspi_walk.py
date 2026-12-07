"""AT-SPI walk on fake trees shaped like what Firefox exposes for the demo pages.

    cd host && python3 -m unittest discover -s inkvault_agent/tests -t . -v
"""
import unittest

from inkvault_agent.perceive import atspi
from inkvault_agent.urls import domain_of


class Fake:
    def __init__(self, role, name="", children=(), text="", states=("showing", "visible"),
                 attrs=None, labelled_by=(), size=(10, 10, 200, 30), url="", description=""):
        self._role, self._name, self._children = role, name, list(children)
        self._text, self._states, self._attrs = text, set(states), dict(attrs or {})
        self._lb, self._size, self._url, self._desc = list(labelled_by), size, url, description
        self.text_reads = 0
        self.focused = False

    def role(self):
        return self._role

    def name(self):
        return self._name

    def description(self):
        return self._desc

    def states(self):
        return self._states | ({"focused"} if self.focused else set())

    def attrs(self):
        return self._attrs

    def children(self):
        return self._children

    def text(self):
        self.text_reads += 1
        return self._text

    def labelled_by(self):
        return self._lb

    def size(self):
        return self._size

    def doc_url(self):
        return self._url

    def grab_focus(self):
        self.focused = True
        return True


INPUT = ("showing", "visible", "editable", "focusable")


def northwind_login():
    user = Fake("entry", "Customer ID", states=INPUT + ("required",),
                attrs={"tag": "input", "text-input-type": "text", "id": "customer-id"},
                labelled_by=["Customer ID"])
    pw = Fake("password text", "Password", states=INPUT + ("required",), text="SECRET",
              attrs={"tag": "input", "text-input-type": "password", "id": "password"},
              labelled_by=["Password"])
    doc = Fake("document web", "Sign in · Northwind Bank", url="http://northwind-bank.localhost:8800/",
               children=[
                   Fake("landmark", children=[Fake("section", text="Northwind Bank")]),
                   Fake("landmark", children=[
                       Fake("heading", "Sign in to Internet Banking", text="Sign in to Internet Banking"),
                       Fake("paragraph", text="Welcome back. Sign in with your customer ID and password."),
                       Fake("form", text="￼￼￼￼￼", children=[
                           Fake("label", "Customer ID", text="Customer ID"), user,
                           Fake("label", "Password", text="Password"), pw,
                           Fake("push button", "Sign in"),
                       ]),
                   ]),
               ])
    background = Fake("document web", "New Tab", states=("visible",), url="about:newtab")
    tabs = Fake("panel", children=[
        Fake("scroll pane", children=[Fake("internal frame", children=[doc])]),
        Fake("scroll pane", children=[Fake("internal frame", children=[background])]),
    ])
    frame = Fake("frame", "Sign in · Northwind Bank — Mozilla Firefox",
                 states=("showing", "visible", "active"), size=(0, 0, 1280, 800),
                 children=[Fake("tool bar", children=[Fake("entry", "Search or enter address",
                                                          states=INPUT)]), tabs])
    return frame, doc, user, pw


class WalkTest(unittest.TestCase):
    def test_document_is_the_showing_tab(self):
        frame, doc, _, _ = northwind_login()
        found, path = atspi.find_document(frame)
        self.assertIs(found, doc)
        self.assertEqual(path, [1, 0, 0, 0])

    def test_login_fields(self):
        frame, doc, user, pw = northwind_login()
        found, path = atspi.find_document(frame)
        fields, texts, headings, hidden, _, _ = atspi.walk_fields(found, path, (1280, 800))
        self.assertEqual([f.role for f in fields], ["text", "password"])
        self.assertEqual(fields[0].label, "Customer ID")
        self.assertEqual(fields[0].input_type, "text")
        self.assertTrue(fields[0].required)
        self.assertEqual(fields[1].input_type, "password")
        self.assertEqual(fields[0].heading, "Sign in to Internet Banking")
        self.assertEqual(fields[0].path, [1, 0, 0, 0, 1, 2, 1])
        self.assertIs(atspi.node_at(frame, fields[1].path), pw)
        self.assertIn("Northwind Bank", texts)
        self.assertEqual(headings, ["Sign in to Internet Banking"])
        self.assertEqual(hidden, 0)
        # the browser's own address bar is outside the document
        self.assertNotIn("Search or enter address", [f.name for f in fields])

    def test_never_reads_input_text(self):
        frame, doc, user, pw = northwind_login()
        found, path = atspi.find_document(frame)
        _, texts, _, _, _, _ = atspi.walk_fields(found, path)
        self.assertEqual(pw.text_reads, 0)
        self.assertEqual(user.text_reads, 0)
        self.assertNotIn("SECRET", " ".join(texts))

    def test_hidden_and_offscreen_fields_are_skipped(self):
        doc = Fake("document web", children=[
            Fake("entry", "visible", states=INPUT),
            Fake("entry", "not visible", states=("showing", "editable")),
            Fake("entry", "offscreen", states=INPUT, size=(-9999, 10, 200, 30)),
            Fake("entry", "tiny", states=INPUT, size=(10, 10, 1, 1)),
            Fake("entry", "read only", states=("showing", "visible")),
            Fake("entry", "3px", states=INPUT, size=(10, 10, 200, 3)),
            Fake("entry", "below the fold", states=("visible", "editable"), size=(10, 900, 200, 30)),
            Fake("entry", "far above", states=("visible", "editable"), size=(-9999, -9999, 200, 30)),
            Fake("entry", "far below", states=("visible", "editable"), size=(10, 99999, 200, 30)),
            Fake("section", size=(0, 0, 300, 0), children=[Fake("entry", "clipped", states=INPUT)]),
        ])
        fields, _, _, hidden, _, _ = atspi.walk_fields(doc, [], (1280, 800))
        self.assertEqual([f.name for f in fields], ["visible", "below the fold"])
        self.assertEqual(hidden, 7)

    def test_iframes_of_other_sites_are_skipped(self):
        doc = Fake("document web", url="http://shop.localhost/", children=[
            Fake("entry", "top", states=INPUT),
            Fake("internal frame", children=[Fake("document web", url="http://ads.localhost/", children=[
                Fake("password text", "ad password", states=INPUT)])]),
            Fake("internal frame", children=[Fake("document web", url="http://shop.localhost/frame", children=[
                Fake("entry", "same site", states=INPUT)])]),
            Fake("document web", url="about:blank", children=[Fake("entry", "blank", states=INPUT)]),
        ])
        fields, _, _, _, _, frames = atspi.walk_fields(doc, [], (1280, 800), "shop.localhost")
        self.assertEqual([f.name for f in fields], ["top", "same site"])
        self.assertEqual(frames, 2)

    def test_textarea_role(self):
        doc = Fake("document web", children=[Fake("entry", "Comment", states=INPUT + ("multi line",))])
        fields = atspi.walk_fields(doc, [])[0]
        self.assertEqual(fields[0].role, "textarea")

    def test_placeholder_only_and_near_text(self):
        doc = Fake("document web", children=[
            Fake("heading", text="Sign in to DevHub"),
            Fake("entry", "Username or email address", states=INPUT,
                 attrs={"placeholder-text": "Username or email address", "text-input-type": "text"}),
            Fake("password text", "Password", states=INPUT, attrs={"placeholder-text": "Password"}),
        ])
        fields, _, _, _, _, _ = atspi.walk_fields(doc, [])
        self.assertEqual(fields[0].label, "")
        self.assertEqual(fields[0].best_label(), "Username or email address")
        self.assertEqual(fields[1].input_type, "password")
        self.assertEqual(fields[0].near_text, "Sign in to DevHub")

    def test_app_kind(self):
        self.assertEqual(atspi.kind_of_app("Firefox", True), "browser")
        self.assertEqual(atspi.kind_of_app("Chromium", False), "browser")
        self.assertEqual(atspi.kind_of_app("gnome-terminal-server", False), "terminal")
        self.assertEqual(atspi.kind_of_app("nm-connection-editor", False), "native")


class FocusTest(unittest.TestCase):
    def test_focus_checks_identity(self):
        frame, doc, user, pw = northwind_login()
        found, path = atspi.find_document(frame)
        fields, _, _, _, _, _ = atspi.walk_fields(found, path)
        from inkvault_agent.model import FieldSet
        fs = FieldSet(source="atspi", fields=fields, window={"pid": 1, "frame_index": 0})
        orig = atspi.resolve_window
        try:
            atspi.resolve_window = lambda w: frame
            self.assertTrue(atspi.focus_field(fs, "f1"))
            self.assertTrue(pw.focused)
            pw._name = "Search"  # the page changed under us
            with self.assertRaises(atspi.PerceptionError):
                atspi.focus_field(fs, "f1")
        finally:
            atspi.resolve_window = orig


class StrictRoleTest(unittest.TestCase):
    def test_password_must_stay_password(self):
        frame, doc, user, pw = northwind_login()
        found, path = atspi.find_document(frame)
        fields = atspi.walk_fields(found, path)[0]
        from inkvault_agent.model import FieldSet
        fs = FieldSet(source="atspi", fields=fields, window={"pid": 1, "frame_index": 0})
        orig = atspi.resolve_window
        try:
            atspi.resolve_window = lambda w: frame
            pw.focused = True
            self.assertTrue(atspi.focus_probe(fs, "f1")())
            self.assertTrue(atspi.field_status(fs, "f1")[0])
            frame._states.discard("active")     # a popup took the keyboard
            self.assertFalse(atspi.focus_probe(fs, "f1")())
            self.assertFalse(atspi.field_status(fs, "f1")[0])
            frame._states.add("active")
            pw._role = "entry"                  # "show password" toggled / swapped for a text box
            with self.assertRaises(atspi.PerceptionError):
                atspi.field_status(fs, "f1")
            with self.assertRaises(atspi.PerceptionError):
                atspi.focus_probe(fs, "f1")
        finally:
            atspi.resolve_window = orig


class RemapTest(unittest.TestCase):
    def test_rebuilt_tree_is_remapped(self):
        frame, doc, user, pw = northwind_login()
        found, path = atspi.find_document(frame)
        fields = atspi.walk_fields(found, path)[0]
        from inkvault_agent.model import FieldSet
        fs = FieldSet(source="atspi", fields=fields, domain="northwind-bank.localhost",
                      window={"pid": 1, "frame_index": 0})
        fs.fields[1].path = [1, 0, 0, 0, 9, 9]           # stale path after a rebuild
        orig = atspi.resolve_window
        try:
            atspi.resolve_window = lambda w: frame
            pw.focused = True
            self.assertTrue(atspi.field_status(fs, "f1")[0])
            self.assertEqual(fs.fields[1].path, [1, 0, 0, 0, 1, 2, 3])
        finally:
            atspi.resolve_window = orig


class DomainTest(unittest.TestCase):
    def test_domain_of(self):
        self.assertEqual(domain_of("http://Northwind-Bank.localhost:8800/x?y"), "northwind-bank.localhost")
        self.assertEqual(domain_of("https://xn--nrthwind-x2a.example./"), "xn--nrthwind-x2a.example")
        self.assertIsNone(domain_of("about:newtab"))
        self.assertIsNone(domain_of("file:///tmp/a.html"))
        self.assertIsNone(domain_of(""))


if __name__ == "__main__":
    unittest.main()
