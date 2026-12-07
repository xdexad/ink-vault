"""Idle-screen host status: numbers and fixed codes only, per-kind switches, only the owner's unlocked device."""
import time
import unittest

from inkvault_agent.link.device import LinkError
from inkvault_app.devicemgr import NotConnected
from inkvault_app.events import Bus
from inkvault_app.hoststatus import (BACKUP_REMINDER, CLOCK_SYNCED, ENTRY_EXPIRES, FILL_BLOCKED, FILL_DONE,
                                       HostStatus, Load)


class Dev:
    def __init__(self, exc=None):
        self.sent, self.exc = [], exc

    def host_status(self, cpu_pct, ram_pct, codes=()):
        if self.exc:
            raise self.exc
        assert all(isinstance(c, int) and isinstance(a, int) for c, a in codes)
        self.sent.append((cpu_pct, ram_pct, list(codes)))


class OldDev:
    pass


class Mgr:
    def __init__(self, dev, unlocked=True, busy=False):
        self.dev, self.unlocked, self.busy = dev, unlocked, busy

    def state(self):
        return {"connected": True, "unlocked": self.unlocked, "uid": "A"}

    def use(self, what, fn, wait=True):
        if self.busy:
            raise NotConnected("device busy: fill")
        return fn(self.dev)


class Settings(dict):
    def get(self, k, default=None):
        return dict.get(self, k, default)


class Ops:
    def __init__(self, entries=(), backups=()):
        self.entries = list(entries)
        self._backups = list(backups)

    def state(self):
        return {"backups": self._backups}


class FixedLoad:
    def sample(self):
        return 37, 61


RECENT_BACKUP = [{"created": time.time() - 86400, "entries": 3}]


class HostStatusTests(unittest.TestCase):
    def make(self, dev=None, settings=None, ops=None, allowed=True, **mgr):
        bus = Bus()
        dev = dev if dev is not None else Dev()
        hs = HostStatus(bus, Mgr(dev, **mgr), Settings(settings or {}), ops or Ops(backups=RECENT_BACKUP),
                        allowed=lambda: allowed, load=FixedLoad())
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": mgr.get("unlocked", True)})
        return bus, dev, hs

    def test_numbers_and_codes(self):
        bus, dev, hs = self.make()
        bus.publish("fill_result", {"status": "done", "domain": "<script>x</script>", "message": "free text"})
        bus.publish("fill_result", {"status": "blocked"})
        bus.publish("clock", {"state": "synced", "offset_s": -42.6, "applied": True})
        bus.publish("clock", {"state": "synced", "offset_s": 0.2, "applied": False})       # nothing changed
        self.assertTrue(hs.tick())
        self.assertEqual(dev.sent, [(37, 61, [(FILL_DONE, 0), (FILL_BLOCKED, 0), (CLOCK_SYNCED, 42)])])
        self.assertEqual(hs.status["state"], "sent")
        self.assertTrue(hs.tick())                                     # codes are sent once
        self.assertEqual(dev.sent[-1], (37, 61, []))

    def test_switches(self):
        bus, dev, hs = self.make(settings={"host_stats": False, "notify_fill": False})
        bus.publish("fill_result", {"status": "done"})
        self.assertFalse(hs.tick())                                    # nothing to say at all
        bus.publish("clock", {"state": "synced", "offset_s": 5, "applied": True})
        self.assertTrue(hs.tick())
        self.assertEqual(dev.sent, [(None, None, [(CLOCK_SYNCED, 5)])])

    def test_expiry_and_backup_once_a_day(self):
        soon = {"id": 7, "title": "Card", "expires": int(time.time()) + 3 * 86400}
        later = {"id": 8, "title": "Far", "expires": int(time.time()) + 90 * 86400}
        _, dev, hs = self.make(ops=Ops([soon, later], backups=[]))
        hs.tick()
        self.assertEqual(dev.sent[0][2], [(ENTRY_EXPIRES, 7), (BACKUP_REMINDER, 0xFFFF)])
        hs.tick()
        self.assertEqual(dev.sent[1][2], [])                           # not again today

    def test_only_owner_unlocked_and_old_firmware(self):
        _, dev, hs = self.make(allowed=False)
        self.assertFalse(hs.tick())
        _, _, hs = self.make(dev=OldDev())
        self.assertFalse(hs.tick())
        self.assertEqual(hs.status["state"], "unsupported")
        self.assertFalse(hs.tick())                                    # left alone until re-plug
        _, _, hs = self.make(dev=Dev(exc=LinkError("unknown command", 1)))
        hs.tick()
        self.assertEqual(hs.status["state"], "unsupported")

    def test_device_rules(self):
        bus, dev, hs = self.make(dev=Dev(exc=LinkError("denied", 4)))
        self.assertFalse(hs.tick())
        self.assertEqual(hs.status["state"], "off_on_device")
        dev.exc = None
        self.assertFalse(hs.tick())                                    # quiet until the next unlock
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": False})
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": True})
        self.assertTrue(hs.tick())
        _, dev, hs = self.make()
        hs.devices.state = lambda: {"connected": True, "unlocked": True, "uid": "A",
                                    "caps": {"host_status": False, "audit": True}}
        self.assertFalse(hs.tick())
        self.assertEqual(hs.status["state"], "unsupported")
        self.assertEqual(dev.sent, [])

    def test_with_the_link_mock(self):
        from inkvault_agent.link import MockDevice
        if not hasattr(MockDevice, "host_status"):
            self.skipTest("link without host_status")
        dev = MockDevice(out=lambda *a: None)
        bus, _, hs = self.make(dev=dev)
        bus.publish("fill_result", {"status": "blocked"})
        self.assertTrue(hs.tick())
        self.assertEqual(dev.host_status_last, {"cpu": 37, "ram": 61, "codes": [(FILL_BLOCKED, 0)]})
        hs.settings["host_stats"] = False
        bus.publish("fill_result", {"status": "done"})
        self.assertTrue(hs.tick())
        self.assertEqual(dev.host_status_last, {"cpu": 255, "ram": 255, "codes": [(FILL_DONE, 0)]})

    def test_locked_numbers_only(self):
        bus, dev, hs = self.make(unlocked=False)
        bus.publish("fill_result", {"status": "done"})
        self.assertTrue(hs.tick())
        self.assertEqual(dev.sent, [(37, 61, [])])                     # no notice while locked
        hs.devices.unlocked = True
        self.assertTrue(hs.tick())
        self.assertEqual(dev.sent[-1][2], [])                          # dropped, not kept for after the unlock
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": True})
        bus.publish("fill_result", {"status": "blocked"})
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": False})   # locked before the next send
        hs.devices.unlocked = True
        hs.tick()
        self.assertEqual(dev.sent[-1][2], [])
        _, dev, hs = self.make(unlocked=False, settings={"host_stats": False})
        bus2 = hs.bus
        bus2.publish("fill_result", {"status": "done"})
        self.assertFalse(hs.tick())                                    # numbers off + locked: nothing at all
        self.assertEqual(dev.sent, [])

    def test_code_made_while_locked_is_dropped(self):
        bus, dev, hs = self.make(unlocked=False)
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": False})
        bus.publish("clock", {"state": "synced", "offset_s": 4, "applied": True})   # while locked
        bus.publish("device", {"connected": True, "uid": "A", "unlocked": True})    # unlock before any send
        hs.devices.unlocked = True
        self.assertTrue(hs.tick())
        self.assertEqual(dev.sent[-1][2], [])

    def test_locked_old_firmware_left_alone(self):
        bus, dev, hs = self.make(dev=Dev(exc=LinkError("vault locked", 8)), unlocked=False)
        self.assertFalse(hs.tick())
        dev.exc = None
        self.assertFalse(hs.tick())                                    # not asked again while locked
        hs.devices.unlocked = True
        self.assertTrue(hs.tick())
        bus.publish("device", {"connected": True, "uid": "B", "unlocked": False})   # re-plug: try again
        hs.devices.unlocked = False
        self.assertTrue(hs.tick())

    def test_busy_keeps_codes(self):
        bus, dev, hs = self.make(busy=True)
        bus.publish("fill_result", {"status": "done"})
        self.assertFalse(hs.tick())
        hs.devices.busy = False
        hs.tick()
        self.assertEqual(dev.sent[0][2], [(FILL_DONE, 0)])

    def test_load_reads_proc(self):
        ld = Load()
        ld.sample()
        cpu, ram = ld.sample()
        self.assertTrue(cpu is None or 0 <= cpu <= 100)
        self.assertTrue(0 <= ram <= 100)


if __name__ == "__main__":
    unittest.main()
