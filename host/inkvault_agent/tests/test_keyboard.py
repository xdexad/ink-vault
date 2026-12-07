"""Pre-fill keyboard layout check (keyboard.py): the device types as a US keyboard, so a fill stops before
the device is asked when another layout is active. Fakes only - no desktop, no gsettings call.

    cd host && python3 -m unittest inkvault_agent.tests.test_keyboard -v
"""
import unittest
from unittest import mock

from inkvault_agent import fill, keyboard
from inkvault_agent.keyboard import Layout
from inkvault_agent.tests.test_flow import DONE, IDENT, PASSWORD, TOTP
from inkvault_agent.tests.test_flow_grant import KwWrapper, run
from inkvault_agent.tests.test_planner import NORTHWIND

GS = "org.gnome.desktop.input-sources"


def gsettings(values):
    """Fake `gsettings get <schema> <key>`; a key missing from values = command failed."""
    calls = []

    def run_(cmd, timeout=2.0):
        calls.append(cmd[-1])
        return values.get(cmd[-1])
    run_.calls = calls
    return run_


GNOME = {"XDG_CURRENT_DESKTOP": "ubuntu:GNOME"}
LABWC = {"XDG_CURRENT_DESKTOP": "labwc:wlroots"}


class GnomeTest(unittest.TestCase):
    def test_first_mru_source_is_the_active_layout(self):
        run_ = gsettings({"mru-sources": "[('xkb', 'ru'), ('xkb', 'us')]\n"})
        self.assertEqual(keyboard.active_layout(GNOME, run=run_).name, "ru")
        self.assertEqual(keyboard.active_layout(GNOME, run=gsettings(
            {"mru-sources": "[('xkb', 'us'), ('xkb', 'ru')]"})).name, "us")

    def test_empty_mru_uses_sources_and_current(self):
        run_ = gsettings({"mru-sources": "@a(ss) []", "sources": "[('xkb', 'us'), ('xkb', 'de')]",
                          "current": "uint32 1"})
        self.assertEqual(keyboard.active_layout(GNOME, run=run_).name, "de")

    def test_variants_and_input_methods_are_not_us(self):
        for mru, name in (("[('xkb', 'us+intl')]", "us+intl"), ("[('xkb', 'us+dvorak')]", "us+dvorak"),
                          ("[('ibus', 'mozc-jp')]", "ibus:mozc-jp")):
            self.assertEqual(keyboard.active_layout(GNOME, run=gsettings({"mru-sources": mru})).name, name)

    def test_unreadable_or_unset_is_unknown(self):
        self.assertIsNone(keyboard.active_layout(GNOME, run=gsettings({})).name)
        self.assertIsNone(keyboard.active_layout(GNOME, run=gsettings(
            {"mru-sources": "@a(ss) []", "sources": "@a(ss) []"})).name)


class WlrootsTest(unittest.TestCase):
    def no_file(self, path):
        return None

    def test_layout_from_the_environment(self):
        lay = keyboard.active_layout(dict(LABWC, XKB_DEFAULT_LAYOUT="de"), run=gsettings({}), read=self.no_file)
        self.assertEqual(lay.name, "de")
        lay = keyboard.active_layout(dict(LABWC, XKB_DEFAULT_LAYOUT="us", XKB_DEFAULT_VARIANT="intl"),
                                     read=self.no_file)
        self.assertEqual(lay.name, "us+intl")

    def test_several_layouts_are_unknown(self):
        lay = keyboard.active_layout(dict(LABWC, XKB_DEFAULT_LAYOUT="us,ru"), read=self.no_file)
        self.assertIsNone(lay.name)
        self.assertIn("several layouts", lay.note)

    def test_layout_from_the_labwc_environment_file(self):
        files = {"~/.config/labwc/environment": "# keyboard\nexport XKB_DEFAULT_LAYOUT='ru'\nXCURSOR_SIZE=24\n"}
        lay = keyboard.active_layout(dict(LABWC), read=files.get)
        self.assertEqual((lay.name, lay.source), ("ru", "~/.config/labwc/environment"))
        files = {"/etc/xdg/labwc/environment": "XKB_DEFAULT_LAYOUT=us\n"}
        self.assertEqual(keyboard.active_layout({"WAYLAND_DISPLAY": "wayland-0"}, read=files.get).name, "us")

    def test_nothing_set_is_unknown(self):
        self.assertIsNone(keyboard.active_layout(dict(LABWC), read=self.no_file).name)
        self.assertIsNone(keyboard.active_layout({}, read=self.no_file).name)    # no desktop at all

    def test_override(self):
        env = dict(GNOME, INKVAULT_KEYBOARD_LAYOUT="us")
        run_ = gsettings({"mru-sources": "[('xkb', 'ru')]"})
        self.assertEqual(keyboard.active_layout(env, run=run_).name, "us")
        self.assertEqual(run_.calls, [])
        env["INKVAULT_KEYBOARD_LAYOUT"] = "off"
        self.assertIsNone(keyboard.active_layout(env, run=run_).name)


class Board(KwWrapper):
    """A real-board-like device: types through the host keyboard (unlike the plain MockDevice)."""
    types_as_keyboard = True

    def __init__(self, dev):
        super().__init__(dev)
        self.begins = 0

    def fill_begin(self, plan, on_pending=None, **kw):
        self.begins += 1
        return super().fill_begin(plan, on_pending=on_pending, **kw)


def layouts(*names):
    """active_layout replacement: one name per call, the last one repeats."""
    seq = list(names)

    def fn():
        return Layout(seq.pop(0) if len(seq) > 1 else seq[0], "test", "")
    return fn


class ProblemTest(unittest.TestCase):
    def test_us_and_unknown_go_on(self):
        self.assertIsNone(keyboard.problem(object(), layout_fn=layouts("us")))
        self.assertIsNone(keyboard.problem(object(), layout_fn=layouts(None)))

    def test_other_layout_message(self):
        msg = keyboard.problem(object(), layout_fn=layouts("ru"))
        self.assertTrue(msg.startswith("Switch the keyboard layout to English (US) — InkVault types as a US keyboard"))
        self.assertIn("ru", msg)
        self.assertIn("Nothing was typed", msg)

    def test_mock_devices_and_their_wrappers_are_not_checked(self):
        from inkvault_agent.link import MockDevice
        dev = MockDevice(approve=True, out=lambda s: None)
        self.assertIsNone(keyboard.problem(dev, layout_fn=layouts("ru")))
        self.assertIsNone(keyboard.problem(KwWrapper(dev), layout_fn=layouts("ru")))   # test / harness wrapper

        class AppBoard:                                   # like the app's mock board: the device in _dev
            def __init__(self, d):
                self._dev = d
        self.assertIsNone(keyboard.problem(AppBoard(dev), layout_fn=layouts("ru")))
        self.assertIsNotNone(keyboard.problem(Board(dev), layout_fn=layouts("ru")))   # says it types: checked


class FillGateTest(unittest.TestCase):
    def test_single_fill_stops_before_the_device_is_asked(self):
        from inkvault_agent.link import MockDevice
        board = Board(MockDevice(approve=True, out=lambda s: None))
        with mock.patch.object(keyboard, "active_layout", layouts("ru")), \
                mock.patch.object(fill, "_llm_from_options", lambda o: None):
            res = fill.run_fill(board, options={"fieldset": NORTHWIND, "llm": False})
        self.assertEqual(res.status, "wrong_layout", res.message)
        self.assertFalse(res.ok)
        self.assertEqual(board.begins, 0)
        self.assertEqual(res.typed, [])
        self.assertFalse(res.hold)

    def test_dry_run_is_not_checked(self):
        with mock.patch.object(keyboard, "active_layout", layouts("ru")), \
                mock.patch.object(fill, "_llm_from_options", lambda o: None):
            res = fill.run_fill(object(), options={"fieldset": NORTHWIND, "llm": False, "dry_run": True})
        self.assertEqual(res.status, "dry_run")

    def test_flow_checks_before_every_page(self):
        # identifier page under US, then the owner switches to Russian: the password page is not typed,
        # no step is announced on the open grant, and the grant is closed.
        boards = []

        def wrap(dev):
            boards.append(Board(dev))
            return boards[0]
        with mock.patch.object(keyboard, "active_layout", layouts("us", "ru")):
            res, screens, _, r = run([IDENT, PASSWORD, TOTP, DONE], wrap=wrap)
        self.assertEqual(res.status, "wrong_layout", res.message)
        self.assertIn("English (US)", res.message)
        self.assertEqual([(s.kind, s.action) for s in res.steps], [("identifier", "filled"), ("password", "stopped")])
        self.assertEqual(boards[0].begins, 1)                 # only the first page asked the device
        self.assertEqual(res.confirmations, 1)
        self.assertIsNone(r.grant.session)                   # FILL_END sent for the open grant

    def test_flow_under_another_layout_asks_nothing(self):
        boards = []

        def wrap(dev):
            boards.append(Board(dev))
            return boards[0]
        with mock.patch.object(keyboard, "active_layout", layouts("de")):
            res, screens, _, r = run([IDENT, PASSWORD, TOTP, DONE], wrap=wrap)
        self.assertEqual(res.status, "wrong_layout")
        self.assertEqual((boards[0].begins, screens, res.confirmations), (0, [], 0))


if __name__ == "__main__":
    unittest.main()
