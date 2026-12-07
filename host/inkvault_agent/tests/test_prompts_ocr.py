"""Terminal / native prompts and the OCR fallback, without a screen.

    cd host && python3 -m unittest discover -s inkvault_agent/tests -t . -v
"""
import unittest
from unittest import mock

from inkvault_agent import fill, planner, prompts
from inkvault_agent.model import Field, FieldSet
from inkvault_agent.perceive import ocr


class PromptTest(unittest.TestCase):
    def test_known_prompts(self):
        p = prompts.classify_prompt("Enter passphrase for key '/home/jane/.ssh/id_ed25519':")
        self.assertEqual((p.field_type, p.app_id), ("password", "app:ssh-key:id_ed25519"))
        p = prompts.classify_prompt("jane@build-01.example.org's password:")
        self.assertEqual((p.field_type, p.app_id), ("password", "app:ssh:build-01.example.org"))
        p = prompts.classify_prompt("Enter Auth Username:")
        self.assertEqual((p.field_type, p.app_id), ("username", "app:openvpn"))
        p = prompts.classify_prompt("Enter Private Key Password:")
        self.assertEqual((p.field_type, p.app_id), ("password", "app:openvpn"))
        self.assertIsNone(prompts.classify_prompt("$ ls -la"))
        p = prompts.classify_prompt("Verification code:")          # which app is unknown here:
        self.assertIsNone(p.app_id)                                 # callers drop prompts without an app
        self.assertIsNone(prompts.last_prompt(["Verification code:"]).app_id)

    def test_system_prompts_refused(self):
        for line in ("[sudo] password for jane:", "Password for su:", "doas (jane@box) password:", "Authentication is required to run",
                     "Current password:", "pkexec must be setuid root", "raspberrypi login:"):
            with self.assertRaises(prompts.SystemPrompt, msg=line):
                prompts.classify_prompt(line)

    def test_only_the_last_lines(self):
        old = ["Enter passphrase for key '/home/jane/.ssh/id_old':", "Identity added", "$ echo done", "done", "$"]
        self.assertIsNone(prompts.last_prompt(old))
        self.assertEqual(prompts.last_prompt(["$ ssh build", "jane@build's password: "]).app_id, "app:ssh:build")

    def test_app_ids(self):
        self.assertEqual(prompts.app_id_for("nm-applet"), "app:networkmanager")
        self.assertEqual(prompts.app_id_for("pinentry-gnome3"), "app:gpg")
        self.assertEqual(prompts.app_id_for("Some App 2"), "app:some-app-2")
        self.assertTrue(prompts.is_system_app("lxpolkit"))
        self.assertTrue(prompts.is_system_app("gnome-shell", ["Authentication is required to install"]))


def tsv(rows):
    head = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext"
    out = [head]
    for block, line, words, y in rows:
        x = 10
        for i, w in enumerate(words.split()):
            out.append("5\t1\t%d\t1\t%d\t%d\t%d\t%d\t%d\t20\t90\t%s" % (block, line, i + 1, x, y, 10 * len(w), w))
            x += 10 * len(w) + 8
    return "\n".join(out) + "\n"


class OcrTest(unittest.TestCase):
    def test_parse_and_prompt_at_block_bottom(self):
        lines = ocr.parse_tsv(tsv([(1, 1, "Files Edit View", 0), (2, 1, "$ ssh-add", 100),
                                   (2, 2, "Enter passphrase for key '/home/jane/.ssh/id_demo':", 130)]))
        self.assertEqual(len(lines), 3)
        p, ln = ocr.find_prompt(lines)
        self.assertEqual(p.app_id, "app:ssh-key:id_demo")
        self.assertEqual(ln["bbox"][1], 130)

    def test_old_prompt_in_scrollback_ignored(self):
        lines = ocr.parse_tsv(tsv([(2, 1, "Enter passphrase for key '/home/jane/.ssh/id_demo':", 100),
                                   (2, 2, "Identity added: id_demo", 130), (2, 3, "$", 160)]))
        self.assertEqual(ocr.find_prompt(lines), (None, None))

    def test_two_prompts_or_sudo_refused(self):
        lines = ocr.parse_tsv(tsv([(1, 1, "Enter Auth Username:", 0), (2, 1, "jane@build's password:", 100)]))
        with self.assertRaises(ocr.PerceptionError):
            ocr.find_prompt(lines)
        lines = ocr.parse_tsv(tsv([(1, 1, "[sudo] password for jane:", 0)]))
        with self.assertRaises(prompts.SystemPrompt):
            ocr.find_prompt(lines)

    def test_perceive_and_plan(self):
        lines = ocr.parse_tsv(tsv([(2, 1, "jane@build-01's password:", 100)]))
        with mock.patch.object(ocr, "ocr_lines", lambda: (lines, {"screenshot": 1, "ocr": 2})):
            fs = ocr.perceive()
        self.assertEqual(fs.source, "ocr")
        self.assertEqual(fs.domain, "app:ssh:build-01")
        p = planner.public(planner.build_plan(fs))
        planner.validate(p)
        self.assertEqual([f["type"] for f in p["fields"]], ["password"])
        self.assertEqual(p["app"]["domain"], "app:ssh:build-01")
        self.assertEqual(p["fields"][0]["locator"]["source"], "ocr")

    def test_sudo_on_screen_not_filled(self):
        lines = ocr.parse_tsv(tsv([(1, 1, "[sudo] password for jane:", 0)]))
        with mock.patch.object(ocr, "ocr_lines", lambda: (lines, {})):
            fs = ocr.perceive()
        self.assertTrue(fs.refusal)
        from inkvault_agent.link import MockDevice
        out = []
        with mock.patch.object(fill, "perceive", lambda **kw: fs):
            res = fill.run_fill(MockDevice(approve=True, out=out.append), options={"llm": False})
        self.assertEqual(res.status, "not_allowed")
        self.assertEqual(out, [])                            # the device was never asked

    def test_ocr_fill_rechecks_prompt_and_never_submits(self):
        from inkvault_agent.link import MockDevice
        fs = FieldSet(source="ocr", app_kind="terminal", app_name="screen", domain="app:ssh:build-01",
                      terminal_prompt=True, window={"active": None},
                      fields=[Field(id="f0", role="password", name="jane@build-01's password:",
                                    label="jane@build-01's password:", input_type="password")])
        out = []
        dev = MockDevice(approve=True, out=out.append)
        with mock.patch.object(fill, "perceive", lambda **kw: fs), \
                mock.patch.object(fill, "focus", lambda f, fid: True):
            res = fill.run_fill(dev, options={"llm": False})
        # no entry bound to app:ssh:build-01 in the demo vault: the device refuses, nothing typed
        self.assertIn(res.status, ("no_entry", "done"))
        self.assertFalse(any("Enter" in l for l in out))

    def test_auto_falls_back_to_ocr(self):
        from inkvault_agent import perceive as P
        from inkvault_agent.perceive import atspi
        empty_native = FieldSet(source="atspi", app_kind="native", app_name="Alacritty")
        sentinel = FieldSet(source="ocr")
        with mock.patch.object(atspi, "perceive", lambda **kw: empty_native), \
                mock.patch.object(ocr, "available", lambda: True), \
                mock.patch.object(ocr, "perceive", lambda app_hint=None: sentinel):
            self.assertIs(P.perceive(), sentinel)

        def no_window(**kw):
            raise atspi.PerceptionError("no active window found through AT-SPI")
        with mock.patch.object(atspi, "perceive", no_window), \
                mock.patch.object(ocr, "available", lambda: True), \
                mock.patch.object(ocr, "perceive", lambda app_hint=None: sentinel):
            self.assertIs(P.perceive(), sentinel)
        browser = FieldSet(source="atspi", app_kind="browser", app_name="Firefox")
        with mock.patch.object(atspi, "perceive", lambda **kw: browser):
            self.assertIs(P.perceive(), browser)              # a browser page is never OCR'd


if __name__ == "__main__":
    unittest.main()
