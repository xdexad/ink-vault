"""OCR mode: the focus probe stops a secret when another accessible window becomes active
(a window invisible to AT-SPI is a documented limit).

    cd host && python3 -m unittest inkvault_agent.tests.test_ocr_probe -v
"""
import sys
import types
import unittest
from unittest import mock

from inkvault_agent import perceive


class OcrProbeTest(unittest.TestCase):
    def fake_atspi(self, seq):
        it = iter(seq)
        mod = types.SimpleNamespace(active_window_key=lambda: next(it))
        return mock.patch.dict(sys.modules, {"inkvault_agent.perceive.atspi": mod}), mod

    def test_stops_when_another_window_becomes_active(self):
        p, mod = self.fake_atspi([None, None, ("Firefox", 42, 0)])
        with p, mock.patch.object(perceive, "atspi", mod, create=True):
            probe = perceive.ocr_window_probe(min_interval=0)
            self.assertTrue(probe())                 # still the same (no accessible window active)
            self.assertFalse(probe())                # Firefox grabbed the keyboard
            self.assertFalse(probe())                # stays stopped

    def test_same_window_keeps_typing(self):
        key = ("xterm", 7, 0)
        p, mod = self.fake_atspi([key] * 5)
        with p, mock.patch.object(perceive, "atspi", mod, create=True):
            probe = perceive.ocr_window_probe(min_interval=0)
            self.assertTrue(all(probe() for _ in range(4)))

    def test_ocr_fieldset_gets_the_window_probe(self):
        fs = types.SimpleNamespace(source="ocr")
        with mock.patch.object(perceive, "ocr_window_probe", lambda: "probe"):
            self.assertEqual(perceive.focus_probe(fs, "f0"), "probe")


if __name__ == "__main__":
    unittest.main()
