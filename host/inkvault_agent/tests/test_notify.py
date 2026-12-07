"""Notification codes and expiry notes (agent side).

    cd host && python3 -m unittest inkvault_agent.tests.test_notify -v
"""
import unittest

from inkvault_agent import fill, flow, notify
from inkvault_agent.tests.test_flow import DONE, IDENT, PASSWORD, TOTP
from inkvault_agent.tests.test_flow_grant import KwWrapper, run


class Expiring(KwWrapper):
    """The device reports the entry's expiry in FILL_OK: FillSession.expires_days."""
    days = 3

    def fill_begin(self, plan, on_pending=None, **kw):
        s = self.dev.fill_begin(plan, on_pending=on_pending, **kw)
        s.expires_days = self.days
        return s


class Expired(Expiring):
    days = -2


class CodesTest(unittest.TestCase):
    def test_fill_statuses(self):
        R = fill.FillResult
        self.assertEqual(notify.code_for(R("done", "")), "fill_done")
        self.assertEqual(notify.code_for(R("done", "", submit_pending=True)), "action_needed")
        self.assertEqual(notify.code_for(R("blocked", "")), "blocked")
        self.assertEqual(notify.code_for(R("refused", "")), "stopped")
        self.assertEqual(notify.code_for(R("no_entry", "")), "no_entry")
        self.assertEqual(notify.code_for(R("not_active", "")), "action_needed")
        self.assertEqual(notify.code_for(R("error", "")), "error")
        self.assertIsNone(notify.code_for(R("no_fields", "")))
        self.assertIsNone(notify.code_for(R("dry_run", "")))
        for status in ("done", "blocked", "refused", "no_entry", "not_active", "error", "weird"):
            c = notify.code_for(R(status, ""))
            self.assertIn(c, notify.CODES)

    def test_flow_signed_in(self):
        res, _, _, _ = run([IDENT, PASSWORD, TOTP, DONE])
        self.assertEqual(notify.code_for(res), "signin_done")
        self.assertIsNone(notify.expiry_code_for(res))

    def test_flow_stopped(self):
        res, _, _, _ = run([IDENT, PASSWORD], approve=False)
        self.assertEqual(notify.code_for(res), "stopped")


class ExpiryTest(unittest.TestCase):
    def test_note_words(self):
        self.assertEqual(fill.expiry_note(None), "")
        self.assertEqual(fill.expiry_note(30), "")
        self.assertEqual(fill.expiry_note(7), "")                 # device "!" marker: < 7 days or expired
        self.assertIn("expires in 6 days", fill.expiry_note(6))
        self.assertIn("expires in 3 days", fill.expiry_note(3, "DevHub"))
        self.assertIn("expires today", fill.expiry_note(0))
        self.assertIn("expired today", fill.expiry_note(-1))        # link: -1 = expired today
        self.assertIn("expired 1 day ago", fill.expiry_note(-2))
        from inkvault_agent.link import wire
        self.assertEqual(fill.EXPIRY_SOON_DAYS, wire.EXPIRY_SOON_DAYS)

    def test_flow_reports_expiry_without_changing_the_fill(self):
        res, screens, _, _ = run([IDENT, PASSWORD, TOTP, DONE], wrap=Expiring)
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual(screens, ["SIGN IN"])               # same fill, same one confirmation
        self.assertEqual(res.expires_days, 3)
        self.assertIn("expires in 3 days", res.message)
        self.assertEqual(notify.expiry_code_for(res), "entry_expiring")

    def test_expired_entry(self):
        res, _, _, _ = run([IDENT, PASSWORD, TOTP, DONE], wrap=Expired)
        self.assertEqual(res.status, "done", res.message)
        self.assertIn("expired 1 day ago", res.message)           # -2 = one whole day ago
        self.assertEqual(notify.expiry_code_for(res), "entry_expired")

    def test_mock_device_vault_expiry_end_to_end(self):
        # the link library's MockDevice computes FillSession.expires_days from "expires" (unix) in the vault
        import time
        from unittest import mock
        from inkvault_agent.link import mock as linkmock
        real = linkmock.load_vault

        def vault_with_expiry(path):
            v = real(path)
            for e in v:
                if e.get("title") == "Northwind Bank":
                    e["expires"] = int(time.time()) + 3 * 86400 - 60
            return v
        with mock.patch.object(linkmock, "load_vault", vault_with_expiry):
            res, screens, _, _ = run([IDENT, PASSWORD, TOTP, DONE])
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual(res.expires_days, 3)
        self.assertIn("expires in 3 days", res.message)

    def test_no_session_attribute_means_no_note(self):
        self.assertIsNone(fill.entry_expiry(object()))
        self.assertIsNone(fill.entry_expiry(type("S", (), {"expires_days": True})()))


if __name__ == "__main__":
    unittest.main()
