"""Hotkeys while inkvaultd is down: open starts it and opens the window, fill explains."""
import unittest
from unittest import mock

from inkvault_app import launcher


class LauncherTests(unittest.TestCase):
    def test_fill_explains_and_starts_nothing(self):
        notes, started = [], []
        rc = launcher.daemon_down("fill", {"cmd": "fill"}, notifier=lambda t, b: notes.append((t, b)),
                                  starter=lambda: started.append(1) or (True, ""))
        self.assertEqual(rc, 2)
        self.assertEqual(started, [])
        self.assertIn("Ctrl+Shift+P", notes[0][1])

    def test_open_starts_then_opens(self):
        notes = []
        with mock.patch.object(launcher.ctl, "call", return_value={"ok": True, "message": "app window opened"}) as call:
            rc = launcher.daemon_down("open", {"cmd": "open"}, notifier=lambda t, b: notes.append(t),
                                      starter=lambda: (True, "started"), ready=lambda: True)
        self.assertEqual(rc, 0)
        call.assert_called_with({"cmd": "open"}, timeout=30)
        self.assertEqual(notes, ["InkVault is starting"])

    def test_open_reports_failures(self):
        notes = []
        rc = launcher.daemon_down("open", {"cmd": "open"}, notifier=lambda t, b: notes.append((t, b)),
                                  starter=lambda: (False, "Unit inkvaultd.service not found"))
        self.assertEqual(rc, 2)
        self.assertIn("not found", notes[0][1])
        notes.clear()
        rc = launcher.daemon_down("open", {"cmd": "open"}, notifier=lambda t, b: notes.append(t),
                                  starter=lambda: (True, "x"), ready=lambda: False)
        self.assertEqual((rc, notes[-1]), (2, "InkVault did not start"))


class SelftestTests(unittest.TestCase):
    def test_selftest_passes_and_restores_env(self):
        import os
        from inkvault_app import selftest
        before = {k: os.environ.get(k) for k in ("XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME")}
        self.assertEqual(selftest.run(), 0)
        self.assertEqual(before, {k: os.environ.get(k) for k in before})


if __name__ == "__main__":
    unittest.main()
