"""Flow grant through the link library's MockDevice: one confirmation for the whole sign-in, and the
fallback to one confirmation per page when the firmware has no FLOW option.

    cd host && python3 -m unittest discover -s inkvault_agent/tests -t . -v
"""
import unittest
from unittest import mock

from inkvault_agent import fill, flow
from inkvault_agent.tests.test_flow import DONE, IDENT, PASSWORD, TOTP, pg
from inkvault_agent.tests.test_planner import F


class Browser:
    """Scripted pages; the page moves on when the device presses Enter (submit step)."""

    def __init__(self, pages):
        self.pages, self.i, self.t = list(pages), 0, 0.0

    def on_device(self, line):
        self.lines.append(line)
        if "Enter (submit)" in line and self.i + 1 < len(self.pages):
            self.i += 1

    def perceive(self):
        return self.pages[self.i]

    def clock(self):
        return self.t

    def sleep(self, s):
        self.t += s


class NoFlowFirmware:
    """A device whose firmware was built without FLOW: the flow flag is a value error (status 5)."""

    def __init__(self, dev):
        self.dev = dev

    def fill_begin(self, plan, on_pending=None, flow=None):
        from inkvault_agent.link import LinkError, wire
        if flow:
            raise LinkError(wire.STATUS[wire.VALUE], wire.VALUE)
        return self.dev.fill_begin(plan, on_pending=on_pending)

    def __getattr__(self, name):
        return getattr(self.dev, name)


class KwWrapper:
    """Like the board test harness: fill_begin(plan, on_pending=None, **kw) wraps the real call."""

    def __init__(self, dev):
        self.dev = dev

    def fill_begin(self, plan, on_pending=None, **kw):
        return self.dev.fill_begin(plan, on_pending=on_pending, **kw)

    def __getattr__(self, name):
        return getattr(self.dev, name)


class NoFlowWrapper(KwWrapper):
    """Like the app's mock board: fill_begin without flow= at all."""

    def fill_begin(self, plan, on_pending=None):
        return self.dev.fill_begin(plan, on_pending=on_pending)


class CapsNoFlow(KwWrapper):
    """A build that reports its options (GET_INFO caps) and has no FLOW."""

    def info(self):
        i = dict(self.dev.info())
        i["caps"] = dict(i["caps"], flow_grant=False)
        return i

    def fill_begin(self, plan, on_pending=None, **kw):
        assert not kw.get("flow"), "no probe when the caps say no FLOW"
        return self.dev.fill_begin(plan, on_pending=on_pending)


def run(pages, wrap=None, approve=True):
    from inkvault_agent.link import MockDevice
    b = Browser(pages)
    b.lines = []
    screens = []

    def approver(lines):
        screens.append(lines[0])
        return approve
    dev = MockDevice(approve=approver, out=b.on_device)
    dev = wrap(dev) if wrap else dev
    with mock.patch.object(fill, "focus", lambda fs, fid: True), \
            mock.patch.object(fill, "focus_probe", lambda fs, fid: (lambda: True)), \
            mock.patch.object(fill, "field_char_count", lambda fs, fid: 0), \
            mock.patch.object(fill, "typed_char_count", lambda fs, fid: None), \
            mock.patch.object(fill, "field_status", lambda fs, fid: (True, fs.domain)), \
            mock.patch.object(fill, "_llm_from_options", lambda o: None):
        r = flow.FlowRunner(dev, {"llm": False}, perceive_fn=b.perceive, clock=b.clock, sleep=b.sleep)
        res = r.run(pages[0])
    return res, screens, b.lines, r


class FlowGrantTest(unittest.TestCase):
    def test_one_confirmation_for_three_pages(self):
        res, screens, lines, r = run([IDENT, PASSWORD, TOTP, DONE])
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual(screens, ["SIGN IN"])                    # one hold for identifier, password, 2FA
        self.assertEqual(res.confirmations, 1)
        self.assertIsInstance(r.grant, flow.FlowGrant)
        self.assertEqual([x.kind for x in res.steps], ["identifier", "password", "totp", "signed_in"])
        self.assertNotIn("Demo-", " ".join(lines))                # values never reach the host

    def test_firmware_without_flow_falls_back_per_page(self):
        res, screens, _, r = run([IDENT, PASSWORD, TOTP, DONE], wrap=NoFlowFirmware)
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual(screens, ["FILL REQUEST"] * 3)
        self.assertEqual(res.confirmations, 3)
        self.assertTrue(r.grant.unsupported)
        self.assertEqual(res.grant, "per page (firmware without flow grant)")

    def test_kwargs_wrapper_keeps_the_grant(self):
        res, screens, _, r = run([IDENT, PASSWORD, TOTP, DONE], wrap=KwWrapper)
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual(screens, ["SIGN IN"])
        self.assertEqual(res.grant, "one confirmation per sign-in")

    def test_wrapper_without_flow_goes_per_page(self):
        res, screens, _, r = run([IDENT, PASSWORD, TOTP, DONE], wrap=NoFlowWrapper)
        self.assertEqual(res.status, "done", res.message)
        self.assertIsInstance(r.grant, flow.PerPageGrant)
        self.assertEqual(res.confirmations, 3)
        self.assertEqual(res.grant, "one confirmation per page")

    def test_caps_without_flow_go_per_page_without_probing(self):
        res, screens, _, r = run([IDENT, PASSWORD, TOTP, DONE], wrap=CapsNoFlow)
        self.assertEqual(res.status, "done", res.message)
        self.assertIsInstance(r.grant, flow.PerPageGrant)
        self.assertEqual(screens, ["FILL REQUEST"] * 3)

    def test_checkout_form_on_the_hotkey_is_a_single_fill(self):
        from inkvault_agent.tests.test_planner import STANDARD, checkout
        fs = checkout(STANDARD)
        fs.window = dict(fs.window, active=True)
        res, screens, _, _ = run([fs])
        self.assertIn(res.status, ("done", "confirm_on_device"), res.message)
        self.assertEqual(res.confirmations, 1)
        self.assertEqual(len(screens), 1)                         # its own confirmation, no sign-in grant
        self.assertEqual([x.kind for x in res.steps], ["form"])
        self.assertTrue(res.steps[0].typed)

    def test_unknown_step_inside_a_sign_in_still_stops(self):
        from inkvault_agent.tests.test_planner import STANDARD, checkout
        fs = checkout(STANDARD)
        fs.window = dict(fs.window, active=True)
        res, _, _, _ = run([IDENT, fs])
        self.assertEqual(res.status, "stopped", res.message)

    def test_entry_without_2fa_gets_a_kit_without_the_code(self):
        dh_ident = pg(domain="devhub.localhost", title="DevHub", heading="Sign in",
                      fields=[F(0, label="Username or email address")])
        dh_pw = pg(domain="devhub.localhost", title="DevHub", heading="Enter your password",
                   fields=[F(0, "password", label="Password")])
        dh_done = pg(domain="devhub.localhost", title="DevHub", heading="Dashboard", alerts=["Signed in."],
                     buttons=["Sign out"])
        res, screens, _, _ = run([dh_ident, dh_pw, dh_done])
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual(screens, ["SIGN IN"])

    def test_reask_needs_a_fresh_confirmation_and_stops(self):
        again = pg(heading="Session expired", fields=[F(0, "password", label="Password")],
                   texts=["Session expired, enter your password again."])
        res, screens, _, _ = run([IDENT, PASSWORD, again])
        self.assertEqual(res.status, "stopped")
        self.assertIn("password again", res.message)
        self.assertEqual(screens, ["SIGN IN"])

    def test_owner_refuses_the_grant(self):
        res, screens, _, _ = run([IDENT, PASSWORD], approve=False)
        self.assertEqual(res.status, "refused")
        self.assertEqual(res.confirmations, 1)


if __name__ == "__main__":
    unittest.main()


class StepFails(KwWrapper):
    """The device link times out on the flow step (FillSession.step)."""

    def fill_begin(self, plan, on_pending=None, **kw):
        sess = self.dev.fill_begin(plan, on_pending=on_pending, **kw)
        outer = self

        class Proxy:
            ended = False

            def step(self, *a, **k):
                from inkvault_agent.link import LinkError
                raise LinkError("timeout", 0)

            def end(self):
                outer.ended = True
                self.ended = True
                return sess.end()

            def __getattr__(self, name):
                return getattr(sess, name)
        return Proxy()


class ReviewFixesTest(unittest.TestCase):
    def test_f3_link_error_on_step_closes_the_grant(self):
        holder = {}

        def wrap(dev):
            holder["w"] = StepFails(dev)
            return holder["w"]
        res, _, lines, r = run([IDENT, PASSWORD, TOTP, DONE], wrap=wrap)
        self.assertEqual(res.status, "error", res.message)
        self.assertTrue(getattr(holder["w"], "ended", False), "the flow grant's FillSession must be ended")
        self.assertIsNone(r.grant.session)

    def test_f4_stop_before_run_is_not_lost(self):
        from inkvault_agent.link import MockDevice
        b = Browser([IDENT, PASSWORD, TOTP, DONE])
        b.lines = []
        r = flow.FlowRunner(MockDevice(approve=lambda lines: True, out=b.on_device), {"llm": False},
                            perceive_fn=b.perceive, clock=b.clock, sleep=b.sleep)
        r.stop()                                   # Stop pressed while the app waited for the device lock
        res = r.run(IDENT)
        self.assertEqual(res.status, "stopped")
        self.assertEqual(r.confirmations, 0)
        res = r.resume(IDENT)                      # resume() does not forget the Stop either
        self.assertEqual(res.status, "stopped")
        r.arm()                                    # a new start / resume asked by the owner
        self.assertFalse(r.stopped)

    def test_f5_change_password_closes_the_grant_first(self):
        from types import SimpleNamespace
        from inkvault_agent.tests.test_flow import CREDS, EXPIRED
        from inkvault_agent.tests import test_flow as tf
        change = tf.pg(heading="Change password", fields=[F(0, "password", label="Current password"),
                                                          F(1, "password", label="New password"),
                                                          F(2, "password", label="Repeat new password")])
        sc = tf.Script([CREDS, EXPIRED, change])
        order = []

        class Grant:
            session = object()

            def fill(self, device, fs, options):
                return sc.fill(device, fs, options)

            def close(self):
                order.append("close")
                self.session = None
        r = flow.FlowRunner(None, {}, perceive_fn=sc.perceive, clock=sc.clock, sleep=sc.sleep)
        r.grant = Grant()
        done = SimpleNamespace(status="confirm_on_device", ok=True, typed=["f0", "f1", "f2"], message="ok",
                               submit_pending=False)

        def per_page(self, d, fs, o):
            order.append("per_page")
            return done
        with mock.patch.object(flow.PerPageGrant, "fill", per_page):
            res = r.run(CREDS)
        self.assertEqual(res.status, "confirm_on_device", res.message)
        i = order.index("per_page")
        self.assertGreater(i, 0)
        self.assertEqual(order[i - 1], "close")          # the grant ended BEFORE the change-password fill


class FinalReviewTest(unittest.TestCase):
    """Honest results and a fresh grant after a replug."""

    def _patches(self):
        return [mock.patch.object(fill, "focus", lambda fs, fid: True),
                mock.patch.object(fill, "focus_probe", lambda fs, fid: (lambda: True)),
                mock.patch.object(fill, "field_char_count", lambda fs, fid: 0),
                mock.patch.object(fill, "typed_char_count", lambda fs, fid: None),
                mock.patch.object(fill, "field_status", lambda fs, fid: (True, fs.domain)),
                mock.patch.object(fill, "_llm_from_options", lambda o: None)]

    def test_nothing_typed_is_not_done(self):
        from inkvault_agent.link import MockDevice
        with mock.patch.object(fill, "type_page", lambda *a, **k: (None, [], ["f0"], False)):
            res, screens, lines, r = run([IDENT, PASSWORD, TOTP, DONE])
        self.assertEqual(res.status, "error", res.message)
        self.assertIn("Nothing was typed", res.message)
        self.assertIsNone(r.grant.session)

    def test_resume_on_a_replugged_device_starts_a_fresh_grant(self):
        from inkvault_agent.link import MockDevice
        b = Browser([IDENT, PASSWORD, TOTP, DONE])
        b.lines = []
        holds = []
        dev1 = MockDevice(approve=lambda lines: holds.append(("dev1", lines[0])) or True, out=b.on_device)
        dev2 = MockDevice(approve=lambda lines: holds.append(("dev2", lines[0])) or True, out=b.on_device)
        g = flow.FlowGrant()
        ctx = self._patches()
        for c in ctx:
            c.start()
        try:
            res = g.fill(dev1, IDENT, {"llm": False})
            self.assertEqual(res.status, "done", res.message)
            old = g.session
            res = g.fill(dev2, PASSWORD, {"llm": False})          # the app replaced runner.device (USB replug)
            self.assertEqual(res.status, "done", res.message)
            self.assertIsNot(g.session, old)
            self.assertIs(g.device, dev2)
            self.assertEqual([h[0] for h in holds], ["dev1", "dev2"])   # a fresh confirmation on the new device
        finally:
            for c in ctx:
                c.stop()
            g.close()

    def test_first_read_waits_for_a_settled_stable_page(self):
        from inkvault_agent.link import MockDevice
        busy = IDENT.__class__(**dict(IDENT.__dict__, busy=True, fields=[]))
        reads = [busy, busy, IDENT, IDENT]
        b = Browser([IDENT, PASSWORD, TOTP, DONE])
        r = flow.FlowRunner(MockDevice(approve=lambda l: True), {"llm": False},
                            perceive_fn=lambda: reads.pop(0) if reads else IDENT, clock=b.clock, sleep=b.sleep)
        fs = r.first_read()
        self.assertFalse(fs.busy)
        self.assertTrue(fs.fields)
        self.assertEqual(reads, [])                                 # read until two equal settled pages
        # bounded: a page that never settles is returned after the wait
        r2 = flow.FlowRunner(MockDevice(approve=lambda l: True), {"llm": False},
                             perceive_fn=lambda: busy, clock=b.clock, sleep=b.sleep)
        t0 = b.t
        self.assertTrue(r2.first_read().busy)
        self.assertLessEqual(b.t - t0, flow.FIRST_SETTLE_S + flow.POLL_S)

    def test_rebind_keeps_the_sign_in_state_and_takes_a_fresh_grant(self):
        from inkvault_agent.link import MockDevice
        dev1, dev2 = MockDevice(approve=lambda l: True), MockDevice(approve=lambda l: True)
        r = flow.FlowRunner(dev1, {"llm": False}, perceive_fn=lambda: IDENT)
        old = r.grant
        old.session = mock.Mock(ended=False, end=mock.Mock(side_effect=OSError("port gone")))
        r.used_types, r.domains, r.confirmations = {"password"}, ["northwind-bank.localhost"], 1
        r.rebind(dev2)
        self.assertIs(r.device, dev2)
        self.assertIsNot(r.grant, old)
        self.assertIsNone(old.session)                    # closed although end() failed on the dead link
        self.assertEqual((r.used_types, r.domains, r.confirmations), ({"password"}, ["northwind-bank.localhost"], 1))
