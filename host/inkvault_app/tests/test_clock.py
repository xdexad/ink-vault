"""Clock sync: only the owner's device, only with an NTP-synced host, every outcome in plain words."""
import unittest

from inkvault_agent.link.device import LinkError, Refused
from inkvault_app.clocksync import ClockSync
from inkvault_app.devicemgr import NotConnected
from inkvault_app.events import Bus


class FakeDev:
    def __init__(self, result=None, exc=None, pending=False):
        self.result, self.exc, self.pending, self.calls = result, exc, pending, 0

    def sync_time(self, on_pending=None):
        self.calls += 1
        if self.pending and on_pending:
            on_pending()
        if self.exc:
            raise self.exc
        return self.result


class OldDev:
    pass


class FakeManager:
    def __init__(self, dev, busy=False):
        self.dev, self.busy = dev, busy

    def use(self, what, fn, wait=True):
        if self.busy:
            raise NotConnected("device busy: fill")
        return fn(self.dev)


class ClockTests(unittest.TestCase):
    def make(self, dev, allowed=True, synced=True, busy=False):
        bus = Bus()
        return bus, ClockSync(bus, FakeManager(dev, busy), allowed=lambda: allowed, host_synced=lambda: synced)

    def test_synced_and_applied(self):
        dev = FakeDev({"offset_s": -42.4, "applied": True, "confirmed": True}, pending=True)
        bus, c = self.make(dev)
        c.check()
        self.assertEqual(c.status["state"], "synced")
        self.assertIn("confirmed on the device", c.status["text"])
        self.assertIn("-42.4 s", c.status["text"])
        self.assertEqual([e["data"]["state"] for e in bus.since(0) if e["type"] == "clock"], ["pending", "synced"])

    def test_in_step(self):
        _, c = self.make(FakeDev({"offset_s": 0.3, "applied": False, "confirmed": False}))
        c.check()
        self.assertEqual(c.status["state"], "synced")
        self.assertIn("in step", c.status["text"])

    def test_not_touched_without_ntp_or_for_another_device(self):
        dev = FakeDev({"offset_s": 0, "applied": False})
        _, c = self.make(dev, synced=False)
        c.check()
        self.assertEqual(c.status["state"], "host_unsynced")
        _, c = self.make(dev, allowed=False)
        c.check()
        self.assertEqual(dev.calls, 0)

    def test_declined_error_unsupported_busy(self):
        _, c = self.make(FakeDev(exc=Refused(1)))
        c.check()
        self.assertEqual(c.status["state"], "declined")
        _, c = self.make(FakeDev(exc=LinkError("refused on the device (or timed out)", 4)))   # Device.sync_time
        c.check()
        self.assertEqual(c.status["state"], "declined")
        _, c = self.make(FakeDev(exc=LinkError("cannot set", 9)))
        c.check()
        self.assertEqual(c.status["state"], "error")
        _, c = self.make(OldDev())
        c.check()
        self.assertEqual(c.status["state"], "unsupported")
        _, c = self.make(FakeDev({}), busy=True)
        self.assertEqual(c.check(), 30)                  # retried soon, not an hour later

    def test_declined_is_not_asked_again_unasked(self):
        dev = FakeDev(exc=LinkError("refused on the device (or timed out)", 4))
        bus, c = self.make(dev)
        self.assertEqual(c.check(), 24 * 3600)
        c._next = 1e12
        bus.publish("device", {"connected": False})
        bus.publish("device", {"connected": True, "uid": "A"})          # re-plug: no new question
        self.assertEqual(c._next, 1e12)
        self.assertEqual(c.sync_now(), (True, "checking the device clock"))   # the owner asks
        self.assertEqual(c._next, 0.0)

    def test_sync_now_refuses_without_device_or_gate(self):
        _, c = self.make(FakeDev({}), allowed=False)
        self.assertFalse(c.sync_now()[0])                                    # no device yet
        c._uid = "A"
        self.assertFalse(c.sync_now()[0])                                    # not the owner's device

    def test_never_set_clock(self):
        _, c = self.make(FakeDev({"offset_s": None, "applied": True, "confirmed": False}))
        c.check()
        self.assertIn("was not set before", c.status["text"])

    def test_with_the_link_mock(self):
        from inkvault_agent.link import MockDevice
        if not hasattr(MockDevice, "sync_time"):
            self.skipTest("link without sync_time")
        dev = MockDevice(out=lambda *a: None)
        dev.clock_offset_s = 12.0                        # inside the free budget: no question on the device
        _, c = self.make(dev)
        c.check()
        self.assertEqual(c.status["state"], "synced")
        self.assertIn("+12.0 s", c.status["text"])
        self.assertEqual(dev.clock_offset_s, 0.0)
        c.check()
        self.assertIn("in step", c.status["text"])

    def _tz(self, dev_tz, host_tz, exc=None, follow=True, allowed=True):
        class TzDev:
            def __init__(s):
                s.tz, s.asked = dev_tz, 0

            def settings(s):
                return {"tz_min": s.tz, "leds": True}

            def set_setting(s, name, value, on_pending=None):
                assert name == "tz_min"
                s.asked += 1
                if on_pending:
                    on_pending()
                if exc:
                    raise exc
                s.tz = value
                return s.settings()
        dev = TzDev()
        seen = []
        bus = Bus()
        c = ClockSync(bus, FakeManager(dev), tz_follow=lambda: follow, tz_allowed=lambda: allowed,
                      host_tz=lambda: host_tz, on_settings=seen.append)
        return bus, dev, c, seen

    def test_tz_follows_the_computer(self):
        _, dev, c, seen = self._tz(60, 120)                          # CET -> CEST
        self.assertEqual(c.tz_check(), "asked")
        self.assertEqual((dev.tz, dev.asked), (120, 1))
        self.assertEqual(seen[-1]["tz_min"], 120)
        self.assertEqual(c.status["state"], "unknown")               # the clock line is restored
        self.assertEqual(c.tz_check(), "same")
        self.assertEqual(dev.asked, 1)

    def test_tz_quiet_after_decline_and_switches(self):
        _, dev, c, _ = self._tz(60, 120, exc=LinkError("refused on the device (or timed out)", 4))
        self.assertEqual(c.tz_check(), "declined")
        self.assertEqual(c.tz_check(), "skipped")                    # not asked again today
        self.assertEqual(dev.asked, 1)
        c._uid = "A"
        c.allowed = lambda: True
        c.sync_now()                                                 # the owner asks: allowed again
        self.assertEqual(c.tz_check(), "declined")
        for kw in ({"follow": False}, {"allowed": False}):
            _, dev, c, _ = self._tz(60, 120, **kw)
            self.assertEqual(c.tz_check(), "skipped")
            self.assertEqual(dev.asked, 0)
        _, dev, c, _ = self._tz(60, 37)                              # not a 15-minute zone: left alone
        self.assertEqual(c.tz_check(), "skipped")

    def test_tz_with_the_link_mock(self):
        from inkvault_agent.link import MockDevice
        if not hasattr(MockDevice, "set_setting"):
            self.skipTest("link without settings")
        dev = MockDevice(approve=True, out=lambda *a: None)
        c = ClockSync(Bus(), FakeManager(dev), tz_follow=lambda: True, tz_allowed=lambda: True, host_tz=lambda: 60)
        r = c.tz_check()
        self.assertIn(r, ("asked", "same"))
        self.assertEqual(dev.settings()["tz_min"], 60)

    def test_gate_becoming_ok_triggers(self):                       # found in a hardware test
        bus, c = self.make(FakeDev({"offset_s": 0, "applied": False}))
        c._next = 1e12
        bus.publish("gate", {"state": "other_device", "ok": False})
        self.assertEqual(c._next, 1e12)
        bus.publish("gate", {"state": "locked", "ok": False})       # set up now, still locked: clock may sync
        self.assertEqual(c._next, 0.0)
        c._next = 1e12
        bus.publish("gate", {"state": "ok", "ok": True})            # unlocked: again (time zone needs ok)
        self.assertEqual(c._next, 0.0)
        c._next = 1e12
        bus.publish("gate", {"state": "ok", "ok": True})            # no change: nothing
        self.assertEqual(c._next, 1e12)

    def test_not_allowed_says_so_and_retries_soon(self):
        _, c = self.make(FakeDev({}), allowed=False)
        self.assertEqual(c.check(), 300)
        self.assertEqual(c.status["state"], "waiting")

    def test_reconnect_triggers(self):
        bus, c = self.make(FakeDev({"offset_s": 0, "applied": False}))
        c._next = 1e12
        bus.publish("device", {"connected": True, "uid": "A"})
        self.assertEqual(c._next, 0.0)
        self.assertTrue(c._wake.is_set())


if __name__ == "__main__":
    unittest.main()
