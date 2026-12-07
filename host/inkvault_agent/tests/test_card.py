"""Payment card: card fields (rules only), the CVV left to the owner, address + card = two plans.

    cd host && python3 -m unittest inkvault_agent.tests.test_card -v
"""
import unittest
from unittest import mock

from inkvault_agent import planner, rules, steps
from inkvault_agent.tests.test_planner import STANDARD, F, checkout, page


def card_fields(start=0, split=False, csc_masked=False):
    i = start
    out = [F(i, label="Name on card", html_id="cc-name"), F(i + 1, label="Card number", html_id="cc-number")]
    if split:
        out += [F(i + 2, placeholder="MM", html_id="cc-exp-month"), F(i + 3, placeholder="YYYY", html_id="cc-exp-year")]
    else:
        out += [F(i + 2, label="Expiry (MM/YY)", html_id="cc-exp")]
    n = len(out)
    out.append(F(i + n, "password" if csc_masked else "text", label="Security code (CVV)", html_id="cc-csc"))
    return out


def card_page(split=False, csc_masked=False, with_address=False):
    fields = list(checkout(STANDARD).fields) if with_address else []
    fields += card_fields(len(fields), split, csc_masked)
    return page("eshop.localhost", "Checkout · eshop", fields, ["Checkout", "Delivery address", "Payment"])


def types(plan):
    return {f["id"]: f["type"] for f in plan["fields"]}


class CardRulesTest(unittest.TestCase):
    def test_card_only_page(self):
        fs = card_page()
        p = planner.build_plan(fs)
        self.assertEqual(p["page"]["kind"], "card_form")
        self.assertEqual(types(p), {"f0": "cc_name", "f1": "cc_number", "f2": "cc_exp"})
        self.assertEqual(p["submit"], "none")                  # never Enter / Pay on a card page
        self.assertEqual(p["_csc"], ["Security code (CVV)"])    # named for the owner, never planned
        self.assertIsNone(p["profile"])
        self.assertIsNone(p["_next_part"])

    def test_split_month_year(self):
        p = planner.build_plan(card_page(split=True))
        self.assertEqual(sorted(types(p).values()), ["cc_exp_month", "cc_exp_year4", "cc_name", "cc_number"])

    def test_masked_cvv_is_not_a_password(self):
        fs = card_page(csc_masked=True)
        g = rules.classify(fs)
        self.assertEqual(g[-1].type, "cc_csc")
        p = planner.build_plan(fs)
        self.assertNotIn("password", types(p).values())
        self.assertEqual(p["page"]["kind"], "card_form")

    def test_address_and_card_are_two_plans(self):
        fs = card_page(with_address=True)
        first = planner.build_plan(fs)
        self.assertEqual(first["page"]["kind"], "identity_form")
        self.assertFalse(any(t.startswith("cc_") for t in types(first).values()))
        self.assertEqual(first["_next_part"], "card")
        card = planner.build_plan(fs, part="card")
        self.assertEqual(card["page"]["kind"], "card_form")
        self.assertTrue(all(t.startswith("cc_") for t in types(card).values()))
        self.assertEqual(len(card["fields"]), 3)

    def test_card_words_mean_nothing_without_a_card_number(self):
        # "Security code" on a 2FA page stays a one-time code; "Expiry date" in an editor is not a card
        self.assertEqual(rules.classify(page("x.localhost", "Verify", [F(0, label="Security code")]))[0].type, "totp")
        g = rules.classify(page("x.localhost", "Edit", [F(0, label="Title"), F(1, label="Expiry date")]))
        self.assertNotIn(g[1].type, rules.CARD_TYPES)

    def test_llm_and_classifier_never_give_card_types(self):
        fs = page("x.localhost", "Form", [F(0, label="Number")])
        for t in rules.CARD_TYPES + ("cc_csc",):
            self.assertFalse(planner.llm_type_allowed(fs.fields[0], t, fs))

    def test_card_page_is_not_a_payment_stop_but_3ds_is(self):
        self.assertNotEqual(steps.step_kind(card_page())[0], "payment")
        ds = page("bank.localhost", "Verify", [F(0, label="Code")], ["3-D Secure"],
                  ["Confirm payment of £25.30 to eshop"])
        self.assertEqual(steps.step_kind(ds)[0], "payment")


if __name__ == "__main__":
    unittest.main()


def _wire_has_cards():
    from inkvault_agent.link import wire
    return "cc_number" in wire.FIELD_TYPES and "card_form" in wire.KINDS


@unittest.skipUnless(_wire_has_cards(), "link library without card types")
class CardFillTest(unittest.TestCase):
    """End to end with the link library's MockDevice (card entry for eshop.localhost from the demo vault)."""

    def run_with(self, fs, **kw):
        from inkvault_agent.tests.test_planner import RunFillTest
        return RunFillTest.run_with(self, fs, **kw)

    def test_card_only_one_hold_cvv_named(self):
        res, lines, focused = self.run_with(card_page())
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual(sorted(res.typed), ["f0", "f1", "f2"])
        self.assertNotIn("f3", focused)                       # the CVV box is never touched
        self.assertIn("security code (CVV) yourself", res.message)
        self.assertFalse(res.submit_pending)
        self.assertNotIn("4111", " ".join(lines) + res.message)   # the number never reaches the host

    def test_lookalike_payment_page_blocked_nothing_typed(self):
        res, lines, focused = self.run_with(demo_payment("eshop-pay.localhost"))
        self.assertEqual(res.status, "blocked", res.message)
        self.assertEqual(focused, [])
        self.assertEqual(res.typed, [])

    def test_demo_payment_page(self):
        res, lines, focused = self.run_with(demo_payment())
        self.assertEqual(res.status, "done", res.message)
        self.assertNotIn("f3", focused)
        self.assertIn("security code", res.message)
        self.assertFalse(res.submit_pending)
        self.assertNotIn("4111 1111", " ".join(lines) + res.message)

    def test_card_only_on_https_or_local_demo_hosts(self):
        # plain http to a real host or an IP literal -> refused, nothing asked
        for url, domain in [("http://shop.example.com/pay", "shop.example.com"),
                            ("https://192.0.2.10/pay", "192.0.2.10"), ("http://[2001:db8::1]/pay", "2001:db8::1")]:
            fs = card_page()
            fs.url, fs.domain = url, domain
            res, lines, focused = self.run_with(fs)
            self.assertEqual(res.status, "not_allowed", url)
            self.assertIn("https", res.message)
            self.assertEqual((lines, focused), ([], []))
        for url, domain in [("https://shop.example.com/pay", "shop.example.com"),
                            ("http://eshop.localhost:8800/card/split", "eshop.localhost"),
                            ("http://pay.shop.test/x", "pay.shop.test")]:
            self.assertTrue(planner.card_origin_ok(url, domain), url)
        for url, domain in [("https://2130706433/pay", "2130706433"), ("https://0x7f000001/pay", "0x7f000001"),
                            ("https://127.1/pay", "127.1"), ("https://evil.example/pay", "shop.example.com"),
                            (None, "eshop.localhost")]:
            self.assertFalse(planner.card_origin_ok(url, domain), (url, domain))

    def test_shop_host_too_long_is_refused_before_asking(self):
        fs = card_page()
        fs.domain = "secure-checkout.payments.very-long-company-name-international.example.com"
        fs.url = "https://%s/pay" % fs.domain
        res, lines, focused = self.run_with(fs)
        self.assertEqual(res.status, "refused", res.message)
        self.assertIn("too long", res.message)
        self.assertEqual(focused, [])
        self.assertEqual(lines, [])                            # the device was never asked
        self.assertFalse(res.hold)

    def test_device_reason_7_explained(self):
        from unittest import mock
        from inkvault_agent.link import Refused, MockDevice, wire

        def refuse(self, plan, on_pending=None, flow=None):
            raise Refused(wire.REASON_SHOP_TOO_LONG)
        with mock.patch.object(wire, "card_screen_fits", lambda d: True), \
                mock.patch.object(MockDevice, "fill_begin", refuse):
            res, _, focused = self.run_with(card_page())
        self.assertEqual(res.status, "refused")
        self.assertIn("too long", res.message)
        self.assertEqual(focused, [])

    def test_address_then_card_two_confirmations(self):
        res, lines, focused = self.run_with(card_page(with_address=True))
        self.assertEqual(res.status, "done", res.message)
        self.assertIn("Address:", res.message)
        self.assertIn("Card:", res.message)
        self.assertEqual(len([t for t in res.typed]), 8 + 3)
        self.assertNotIn("4111", " ".join(lines) + res.message)


class PanRedactionTest(unittest.TestCase):
    """A card number never reaches logs, results, events or the LLM."""

    def test_mask_pan(self):
        from inkvault_agent.redact import mask_pan
        self.assertEqual(mask_pan("Card 4111 1111 1111 1111 ok"), "Card •••• 1111 ok")
        self.assertEqual(mask_pan("x 4111-1111-1111-1111"), "x •••• 1111")
        self.assertEqual(mask_pan("order 4111111111111112"), "order 4111111111111112")   # not Luhn-valid
        self.assertEqual(mask_pan("call +44 7700 900123"), "call +44 7700 900123")          # too short
        self.assertEqual(mask_pan(""), "")
        # other separators and glued text
        for text in ["Card4111111111111111", "4111\u00a01111\u00a01111\u00a01111", "4111\u202f1111\u20091111 1111",
                     "4111.1111.1111.1111", "4111/1111/1111/1111", "4111  1111  1111  1111", "Total 25 4111 1111 1111 1111"]:
            m = mask_pan(text)
            self.assertIn("•••• 1111", m, repr(text))
            self.assertNotIn("4111", m.replace("•••• 1111", ""), repr(text))
        self.assertEqual(mask_pan("order 2026-11-29 12:30"), "order 2026-11-29 12:30")
        self.assertEqual(mask_pan("tel 0044 7700 900 123"), "tel 0044 7700 900 123")

    def test_page_text_is_scrubbed_before_planning_and_llm(self):
        from inkvault_agent.redact import scrub_fieldset
        fs = card_page()
        fs.texts = ["Saved card 5555 5555 5555 4444 will be charged"]
        fs.fields[0].near_text = "4111 1111 1111 1111"
        scrub_fieldset(fs)
        blob = repr(fs.texts) + fs.fields[0].near_text
        self.assertNotIn("5555 5555", blob)
        self.assertNotIn("4111 1111", blob)
        self.assertIn("•••• 4444", blob)

    def test_results_and_events_are_masked(self):
        from inkvault_agent import fill, flow
        r = fill.FillResult("done", "the site says 4111 1111 1111 1111", site_says="4111111111111111")
        self.assertNotIn("4111 1111", r.message)
        self.assertNotIn("4111111111111111", r.site_says)
        self.assertNotIn("4111 1111", flow.FlowResult("done", "x 4111 1111 1111 1111").message)
        seen = []
        runner = flow.FlowRunner(None, {"on_event": lambda e, d: seen.append(d), "out": seen.append,
                                        "flow_grant": False}, perceive_fn=lambda: None)
        runner.emit("page", why="text 4111 1111 1111 1111")
        runner.out("line 4111 1111 1111 1111")
        self.assertNotIn("4111 1111", repr(seen))

    def test_bank_redirect_pages_stop(self):
        for text in ["You are being redirected to your bank", "Verified by Visa", "Mastercard Identity Check",
                     "3-D Secure: verify your payment"]:
            fs = page("bank.localhost", "Verify", [F(0, label="One-time code", html_id="otp")], [text])
            self.assertEqual(steps.step_kind(fs)[0], "payment", text)
            with self.assertRaises(planner.PlanningError):
                planner.build_plan(fs)


def demo_payment(domain="eshop.localhost"):
    """demo eshop /checkout/payment (the payment-card test cases)."""
    fs = page(domain, "Payment · eshop", [
        F(0, label="Name on card", html_id="card-name"), F(1, label="Card number", html_id="card-number"),
        F(2, label="MM/YY", html_id="card-exp"), F(3, label="Security code", html_id="card-cvc")],
        ["Payment"], ["Demo store: use the published test card 4111 1111 1111 1111. Nothing is charged."])
    fs.buttons = ["Pay"]
    return fs


class QaPaymentPagesTest(unittest.TestCase):
    def test_payment_page(self):
        fs = demo_payment()
        p = planner.build_plan(fs)
        self.assertEqual(types(p), {"f0": "cc_name", "f1": "cc_number", "f2": "cc_exp"})
        self.assertEqual(p["submit"], "none")
        self.assertNotIn("4111 1111", repr(planner.public(p)))
        if _wire_has_cards():                                  # the uConsole may carry an older link copy
            planner.validate(planner.public(p))

    def test_lookalike_payment_page_is_high_risk(self):
        p = planner.build_plan(demo_payment("eshop-pay.localhost"), known_titles=["eshop", "Test Visa"])
        self.assertEqual(p["page"]["looks_like"], "eshop")
        self.assertEqual(p["page"]["phishing"]["risk"], "high")

    def test_lookalike_card_split_is_high_risk(self):
        fs = card_page(split=True, csc_masked=True)
        fs.domain, fs.url = "eshop-pay.localhost", "http://eshop-pay.localhost:8800/card/split"
        p = planner.build_plan(fs)
        self.assertEqual(p["page"]["phishing"]["risk"], "high")

    def test_card_3ds_confirm_payment_stops(self):
        fs = page("eshop.localhost", "Verify your payment · eshop", [F(0, label="One-time code", html_id="otp")],
                  ["3-D Secure: confirm payment"])
        self.assertEqual(steps.step_kind(fs)[0], "payment")

    def test_3ds_page_stops(self):
        fs = page("eshop.localhost", "Verify your payment · eshop", [F(0, label="One-time code", html_id="otp")],
                  ["3-D Secure: verify your payment"],
                  ["Your bank sent a one-time code to confirm the payment of £25.30 to eshop."])
        self.assertEqual(steps.step_kind(fs)[0], "payment")
        with self.assertRaises(planner.PlanningError):
            planner.build_plan(fs)


class SilentMissTest(unittest.TestCase):
    """Seen on the board (tallyra): a 2-digit month stayed empty although the fill said done - the keys arrived after
    the agent had moved on. Now the agent waits for each field's characters and stops honestly if none come."""

    def test_settled_count(self):
        from inkvault_agent import fill
        t = {"now": 0.0}

        def clock():
            return t["now"]

        def sleep(s):
            t["now"] += s

        def run(reads):
            it = iter(reads)
            with mock.patch.object(fill, "typed_char_count", lambda fs, fid: next(it, reads[-1])):
                return fill.settled_count(None, "f0", wait_s=0.5, poll_s=0.05, clock=clock, sleep=sleep)
        self.assertEqual(run([0, 0, 2, 2]), 2)          # late keys: waited for them
        self.assertEqual(run([0]), 0)                   # never arrived: empty
        self.assertIsNone(run([None]))                  # not readable (password, no text interface): no verdict
        self.assertEqual(run([1, 2, 2]), 2)             # still arriving: wait until stable

    def test_card_fill_stops_when_the_expiry_stays_empty(self):
        from inkvault_agent import fill
        fs = demo_payment()
        with mock.patch.object(fill, "SETTLE_WAIT_S", 0.1):
            res, lines, focused = CardFillTest.run_with(self, fs, counts={"f0": 9, "f1": 16, "f2": 0})
        self.assertEqual(res.status, "error", res.message)
        self.assertIn("still empty", res.message)
        self.assertNotIn("f2", res.typed)
        self.assertEqual(res.typed, ["f0", "f1"])
        self.assertNotIn("4111", " ".join(lines) + res.message)

    def test_card_fill_done_when_every_field_holds_text(self):
        res, _, _ = CardFillTest.run_with(self, demo_payment(), counts={"f0": 4, "f1": 16, "f2": 5})
        self.assertEqual(res.status, "done", res.message)
