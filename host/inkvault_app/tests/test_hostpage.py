"""Status page (HOST_PAGE, protocol 9): encoding, the usage-limits file, sending rules and the mock's checks."""
import json
import os
import tempfile
import time
import unittest

from inkvault_agent.link import wire
from inkvault_agent.link.device import LinkError
from inkvault_agent.link.mock import MockDevice
from inkvault_agent.link.wire import PlanError
from inkvault_app.devicemgr import NotConnected
from inkvault_app.events import Bus
from inkvault_app.hostpage import HostPage, read_limits, until


class Dev:
    def __init__(self, exc=None):
        self.sent, self.exc = [], exc

    def host_page(self, gauges=(), note=None, clear_note=False):
        if self.exc:
            raise self.exc
        wire.encode_host_page(gauges, note, clear_note)          # what the device would refuse raises here
        self.sent.append((list(gauges), note, clear_note))


class Mgr:
    def __init__(self, dev, unlocked=True, protocol=9, busy=False):
        self.dev, self.unlocked, self.protocol, self.busy = dev, unlocked, protocol, busy

    def state(self):
        return {"connected": True, "unlocked": self.unlocked, "uid": "A", "protocol": self.protocol}

    def use(self, what, fn, wait=True):
        if self.busy:
            raise NotConnected("device busy: fill")
        return fn(self.dev)


class Settings(dict):
    def get(self, k, default=None):
        return dict.get(self, k, default)


class FixedLoad:
    def sample(self):
        return 37, 61


class FixedSources:
    load = FixedLoad()

    def gauges(self, names):
        return [(n, 50, "x") for n in names]


class WireTests(unittest.TestCase):
    def test_layout(self):
        p = wire.encode_host_page([("cpu", 17, "17%"), ("5h", None, "2h10")], note="hi")
        self.assertEqual(p, bytes([1, 1, 2, 17, 3]) + b"cpu" + bytes([3]) + b"17%" +
                         bytes([255, 2]) + b"5h" + bytes([4]) + b"2h10" + bytes([2]) + b"hi")
        self.assertEqual(wire.encode_host_page(clear_note=True), bytes([1, 2, 0]))

    def test_cut_and_clean(self):
        p = wire.encode_host_page([("verylonglabel", 5, "üñî\x07text-too-long")], note="x" * 200)
        self.assertIn(b"verylong", p)
        self.assertNotIn(b"\x07", p[5:])
        self.assertEqual(len(p), 3 + 2 + 8 + 1 + 8 + 1 + 96)

    def test_refused(self):
        for bad in (dict(gauges=[("a", 1, "")] * 7), dict(gauges=[("a", 101, "")]), dict(gauges=[("", 1, "")]),
                    dict(note="x", clear_note=True), dict(note="")):
            with self.assertRaises(PlanError, msg=bad):
                wire.encode_host_page(**bad)

    def test_settings_decode(self):
        d = bytes([1, 0]) + bytes(14) + bytes([1])
        self.assertIs(wire.decode_settings(d)["host_text"], True)
        self.assertIsNone(wire.decode_settings(d[:16])["host_text"])


class LimitsTests(unittest.TestCase):
    def write(self, obj):
        fd, p = tempfile.mkstemp()
        with os.fdopen(fd, "w") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))
        self.addCleanup(os.unlink, p)
        return p

    def test_windows(self):
        now = 1_800_000_000
        p = self.write({"updated": now - 60, "windows": [
            {"label": "5h", "used_pct": 23.6, "resets_at": now + 7800},
            {"label": "week", "used_pct": 141, "resets_at": now + 3 * 86400},
            {"label": "old", "used_pct": 5, "resets_at": now - 1},
            {"label": "no reset", "used_pct": 7}, {"label": "bad"}, "junk"]})
        self.assertEqual(read_limits(p, now), [("5h", 24, "2h10"), ("week", 100, "3d"), ("no reset", 7, "")])

    def test_stale_missing_broken(self):
        now = 1_800_000_000
        self.assertEqual(read_limits(self.write({"updated": now - 7 * 3600, "windows": [
            {"label": "5h", "used_pct": 1}]}), now), [])
        self.assertEqual(read_limits("/nonexistent/limits.json", now), [])
        self.assertEqual(read_limits(self.write("{not json"), now), [])
        self.assertEqual(read_limits(self.write([1, 2]), now), [])

    def test_until(self):
        self.assertEqual(until(100, 100), "now")
        self.assertEqual(until(100 + 59, 100), "1m")
        self.assertEqual(until(100 + 3600 * 5 + 60 * 3, 100), "5h03")
        self.assertEqual(until(100 + 86400 * 12, 100), ">9d")
        self.assertEqual(until(None, 100), "")


class HostPageTests(unittest.TestCase):
    def make(self, dev=None, settings=None, allowed=True, **mgr):
        bus = Bus()
        dev = dev if dev is not None else Dev()
        hp = HostPage(bus, Mgr(dev, **mgr), Settings(settings or {}), allowed=lambda: allowed, sources=FixedSources())
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": mgr.get("unlocked", True)})
        return bus, dev, hp

    def test_gauges_and_note_once(self):
        bus, dev, hp = self.make(settings={"page_gauges": "cpu,limits,bogus"})
        hp.set_note("  build   done  ")
        self.assertTrue(hp.tick())
        self.assertTrue(hp.tick())
        self.assertEqual(dev.sent[0], ([("cpu", 50, "x"), ("limits", 50, "x")], "build done", False))
        self.assertEqual(dev.sent[1][1:], (None, False))               # the device keeps the note
        hp.set_note("")
        self.assertTrue(hp.tick())
        self.assertEqual(dev.sent[2][1:], (None, True))                # cleared once
        self.assertTrue(hp.tick())
        self.assertEqual(dev.sent[3][1:], (None, False))

    def test_note_again_after_lock(self):
        bus, dev, hp = self.make()
        hp.set_note("hello")
        hp.tick()
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": False})
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": True})
        hp.tick()
        self.assertEqual([s[1] for s in dev.sent], ["hello", "hello"])  # the device dropped it on lock

    def test_not_sent(self):
        for kw in (dict(unlocked=False), dict(protocol=8), dict(allowed=False), dict(settings={"host_page": False})):
            bus, dev, hp = self.make(**kw)
            self.assertFalse(hp.tick(), kw)
            self.assertEqual(dev.sent, [], kw)
        bus, dev, hp = self.make(busy=True)
        hp.set_note("waits")
        self.assertFalse(hp.tick())

    def test_refusals_go_quiet(self):
        for st in (1, 4, 17):
            bus, dev, hp = self.make(dev=Dev(LinkError("no", st)))
            self.assertFalse(hp.tick())
            self.assertEqual(hp.status["state"], "off_on_device")
            dev.exc = None
            self.assertFalse(hp.tick())                                # quiet until re-plug / unlock
            bus.publish("device", {"connected": True, "uid": "A", "unlocked": False})
            bus.publish("device", {"connected": True, "uid": "A", "unlocked": True})
            self.assertTrue(hp.tick())
        bus, dev, hp = self.make(dev=Dev(LinkError("off", 4)))
        self.assertFalse(hp.tick())
        dev.exc = None
        hp._quiet_until = time.time() - 1                              # 5 minutes later: asked again
        self.assertTrue(hp.tick())
        bus, dev, hp = self.make(dev=Dev(LinkError("not paired", 17)))
        self.assertFalse(hp.tick())
        dev.exc = None
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": True, "paired": True})
        self.assertTrue(hp.tick())                                     # a pairing: at once
        bus, dev, hp = self.make(dev=Dev(LinkError("old", 1)))
        self.assertFalse(hp.tick())
        dev.exc = None
        hp._quiet_until = 0.0
        self.assertFalse(hp.tick())                                    # no command: until re-plug only
        bus, dev, hp = self.make(dev=Dev(LinkError("busy", 6)))
        self.assertFalse(hp.tick())
        self.assertNotEqual(hp.status["state"], "off_on_device")


class MockTests(unittest.TestCase):
    def test_mock_rules(self):
        m = MockDevice()
        with self.assertRaises(LinkError) as e:
            m.host_page([("cpu", 1, "")])
        self.assertEqual(e.exception.status, 17)                        # paired computers only
        m._paired = True
        m._locked = False
        with self.assertRaises(LinkError) as e:
            m.host_page([("cpu", 1, "")])
        self.assertEqual(e.exception.status, 4)                         # "pc text" off by default
        m._settings["host_text"] = True
        m.host_page([("cpu", 1, "1%")], note="n")
        m.host_page([])
        self.assertEqual(m.host_page_last["note"], "n")
        m.host_page([], clear_note=True)
        self.assertEqual(m.host_page_last["note"], "")


if __name__ == "__main__":
    unittest.main()
