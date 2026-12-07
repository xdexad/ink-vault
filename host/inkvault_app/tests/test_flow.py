"""Multi-step sign-in flows run by the daemon (the agent's FlowRunner over scripted pages, mock device)."""
import os
import tempfile
import unittest

from inkvault_app.daemon import App
from inkvault_app.devicemgr import wait_connected


class FlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        for k in ("XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"):
            os.environ[k] = cls.tmp.name
        cls.notes = []
        cls.app = App(mock=True, mock_approve="buttons", port=0, fill_mode="stub", flows=True,
                      notifier=lambda t, b: cls.notes.append((t, b)), poll_s=0.2)
        cls.app.start()
        assert wait_connected(cls.app.devices)
        cls.app.settings.update({"device_uid": "MOCK"})    # app gate: this mock is the owner's device

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()
        cls.tmp.cleanup()

    def setUp(self):
        if not self.app.fills.flows:
            self.skipTest("flow engine (inkvault_agent.flow) not on this machine")

    def press_next(self, after, button="b4"):
        bus = self.app.bus
        ev = bus.wait_for(lambda e: e["type"] == "mock_waiting" and e["data"]["lines"], 8, after)
        self.assertIsNotNone(ev, "nothing on the device")
        self.app.board.press(button)
        return ev["id"]

    def result(self, after, timeout=20):
        ev = self.app.bus.wait_for(lambda e: e["type"] == "fill_result", timeout, after)
        self.assertIsNotNone(ev, "no result")
        return ev["data"]

    def test_full_flow_three_holds(self):
        after = self.app.bus.last_id
        self.assertEqual(self.app.ctl({"cmd": "fill"})["ok"], True)          # the hotkey
        mark = after
        for _ in range(3):                                                    # user, password, 2FA
            mark = self.press_next(mark)
        r = self.result(after)
        self.assertEqual(r["status"], "done", r)
        self.assertTrue(r["flow"])
        self.assertEqual([s["kind"] for s in r["steps"]], ["identifier", "password", "totp", "trust_device", "signed_in"])
        self.assertEqual([s["action"] for s in r["steps"]], ["filled", "filled", "filled", "waited", "done"])
        self.assertEqual(r["confirmations"], 3)
        self.assertEqual(r["domain"], "northwind-bank.localhost")
        kinds = [e["data"]["kind"] for e in self.app.bus.since(after) if e["type"] == "flow_page"]
        self.assertEqual(kinds[:3], ["identifier", "password", "totp"])
        self.assertTrue(any(t.endswith("Signed in") for t, _ in self.notes))

    def test_refused_on_device_ends_the_flow(self):
        after = self.app.bus.last_id
        self.app.ctl({"cmd": "fill"})
        self.press_next(after, "b1")
        r = self.result(after)
        self.assertEqual(r["status"], "refused", r)
        self.assertEqual(r["typed"], 0)
        self.assertFalse(r["resumable"])

    def test_stop_while_waiting_for_the_owner(self):
        after = self.app.bus.last_id
        self.app.ctl({"cmd": "fill"})
        mark = after
        for _ in range(3):
            mark = self.press_next(mark)
        ev = self.app.bus.wait_for(lambda e: e["type"] == "flow_step" and e["data"]["kind"] == "trust_device", 10, after)
        self.assertIsNotNone(ev)
        self.app.fills.flow.runner.grant.owner_s = 3600          # the owner does not click this time
        self.assertTrue(self.app.ctl({"cmd": "stop"})["ok"])
        r = self.result(after)
        self.assertIn(r["status"], ("cancelled", "stopped"), r)     # older engine / the engine's runner.stop()
        self.assertIn("Stopped by you", r["message"])

    def test_waiting_then_resume_keeps_one_attempt_per_secret(self):
        from inkvault_agent import flow
        old = flow.USER_WAIT_S
        flow.USER_WAIT_S = 1.0
        try:
            after = self.app.bus.last_id
            self.app.ctl({"cmd": "fill"})
            ev = self.app.bus.wait_for(lambda e: e["type"] == "flow_started", 5, after)
            self.assertIsNotNone(ev)
            mark = after
            for _ in range(3):
                mark = self.press_next(mark)
            self.app.fills.flow.runner.grant.owner_s = 3600       # trust page: nobody clicks -> "waiting"
            r = self.result(after)
            self.assertEqual(r["status"], "waiting", r)
            self.assertTrue(r["resumable"])
            self.assertTrue(self.app.snapshot()["daemon"]["can_resume"])
            self.app.fills.flow.runner.grant.owner_s = 0           # now the owner clicks "Not now"
            after = self.app.bus.last_id
            self.assertTrue(self.app.ctl({"cmd": "fill"})["ok"])   # next hotkey press resumes
            r = self.result(after)
            self.assertEqual(r["status"], "done", r)
            self.assertEqual(r["confirmations"], 3)                 # no extra hold after the resume
            self.assertEqual(self.app.fills.flow.runner.used_types, {"password", "totp"})
            pages = [e["data"]["kind"] for e in self.app.bus.since(after) if e["type"] == "flow_page"]
            self.assertNotIn("identifier", pages)                    # resumed, not started again
        finally:
            flow.USER_WAIT_S = old

    def test_nothing_secret_in_events(self):
        import json
        from inkvault_agent.link.mock import DEFAULT_VAULT
        with open(DEFAULT_VAULT) as f:
            vault = json.load(f)
        entries = vault["entries"] if isinstance(vault, dict) else vault
        secrets = [e[k] for e in entries for k in ("password",) if isinstance(e.get(k), str) and e[k]]
        dump = json.dumps(self.app.bus.since(0))
        for s in secrets:
            self.assertNotIn(s, dump)


if __name__ == "__main__":
    unittest.main()
