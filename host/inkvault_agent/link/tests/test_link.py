"""Host tests of the link library: framing, plan conversion, policy, MockDevice.

    python3 host/inkvault_agent/link/tests/test_link.py
"""
import struct
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))

from inkvault_agent.link import LinkError, MockDevice, Refused, framing, policy, wire  # noqa: E402


def plan(kind="login", domain="devhub.localhost", fields=None, risk="low", looks=None, profile=None,
         app_kind="browser", name=None):
    return {
        "v": 1,
        "app": {"kind": app_kind, "name": name or "Firefox", "domain": domain},
        "page": {"kind": kind, "looks_like": looks, "phishing": {"risk": risk}},
        "profile": profile,
        "fields": fields or [{"id": "u", "type": "username", "after": "tab"},
                             {"id": "p", "type": "password", "after": "enter"}],
    }


class Framing(unittest.TestCase):
    def test_crc(self):
        self.assertEqual(framing.crc16_ccitt(b"123456789"), 0x29B1)

    def test_cobs_roundtrip(self):
        for data in (b"", b"\x00", b"\x00\x00", bytes(range(256)), b"\x01" * 600):
            enc = framing.cobs_encode(data)
            self.assertNotIn(0, enc)
            self.assertEqual(framing.cobs_decode(enc), data)

    def test_frame(self):
        raw = framing.encode_frame(0x82, 9, b"\x00hello")
        self.assertEqual(raw[-1], 0)
        self.assertEqual(framing.decode_frame(raw[:-1]), (0x82, 9, 0, b"hello"))
        bad = bytearray(framing.cobs_decode(raw[:-1]))
        bad[5] ^= 1
        with self.assertRaises(ValueError):
            framing.decode_frame(framing.cobs_encode(bytes(bad)))


class Wire(unittest.TestCase):
    def test_roundtrip(self):
        req = wire.plan_to_request(plan(looks="DevHub"))
        p = wire.encode_fill_begin(req)
        self.assertEqual(p[:3], bytes([1, 0, 0]))
        back = wire.decode_fill_begin(p)
        self.assertEqual(back["domain"], "devhub.localhost")
        self.assertEqual(back["looks_like"], "DevHub")
        self.assertEqual(back["types"], [1, 3])
        self.assertEqual(req["after"], [1, 2])

    def test_native_app_domain(self):
        req = wire.plan_to_request(plan(domain=None, app_kind="native", name="OpenVPN"))
        self.assertEqual(req["domain"], "app:openvpn")
        req = wire.plan_to_request(plan(domain=None, app_kind="native", name="Network Manager/VPN"))
        self.assertEqual(req["domain"], "app:network-manager-vpn")

    def test_rejects(self):
        for p in (plan(kind="unknown"),
                  plan(fields=[{"id": "x", "type": "street"}]),          # identity type in a login
                  plan(fields=[{"id": "x", "type": "other"}]),
                  plan(domain="Bad Host"),
                  plan(domain="evil.com:8080"),
                  plan(domain="dev_hub.localhost"),
                  plan(domain="app:Open VPN"),
                  plan(fields=[{"id": "u", "type": "username"}] * 17)):
            with self.assertRaises(wire.PlanError):
                wire.plan_to_request(p)

    def test_malformed_plans(self):                         # always PlanError
        for bad in ([], "x", {"v": 1, "page": ["login"]}, dict(plan(), fields="x"), dict(plan(), profile=[]),
                    dict(plan(), page={"kind": ["login"], "phishing": {"risk": "low"}}),
                    dict(plan(), fields=[{"id": "u", "type": ["username"]}])):
            with self.assertRaises(wire.PlanError):
                wire.plan_to_request(bad)

    def test_url_must_match_domain(self):
        p = plan()
        p["app"]["url"] = "https://evil.localhost/login"
        with self.assertRaises(wire.PlanError):
            wire.plan_to_request(p)
        p["app"]["url"] = "https://devhub.localhost/login"
        wire.plan_to_request(p)

    def test_type_table_matches_schema(self):
        import json
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "..", "..", "schema", "fill_plan.schema.json")) as f:
            schema = json.load(f)
        names = schema["properties"]["fields"]["items"]["properties"]["type"]["enum"]
        self.assertEqual(set(names), set(wire.FIELD_TYPES))


class Policy(unittest.TestCase):
    from inkvault_agent.link.mock import DEFAULT_VAULT, load_vault
    vault = load_vault(DEFAULT_VAULT)

    def test_host_and_registrable(self):
        self.assertEqual(policy.host_of_url("https://User@Login.DevHub.localhost:8443/a?b#c"),
                         "login.devhub.localhost")
        self.assertEqual(policy.registrable("login.devhub.localhost"), "devhub.localhost")
        self.assertEqual(policy.registrable("www.shop.co.uk"), "shop.co.uk")
        self.assertEqual(policy.registrable("a.b.gov.sk"), "b.gov.sk")
        self.assertEqual(policy.registrable("192.168.1.10"), "192.168.1.10")
        self.assertEqual(policy.registrable("app:openvpn"), "app:openvpn")
        self.assertTrue(policy.same_site("login.devhub.localhost", "devhub.localhost"))
        self.assertTrue(policy.host_match("devhub.localhost", "devhub.localhost"))
        self.assertFalse(policy.host_match("devhub.localhost", "login.devhub.localhost"))
        self.assertFalse(policy.host_match("a.github.io", "b.github.io"))
        self.assertTrue(policy.host_match("*.devhub.localhost", "login.devhub.localhost"))
        self.assertTrue(policy.host_match("*.devhub.localhost", "devhub.localhost"))
        self.assertFalse(policy.host_match("*.devhub.localhost", "evildevhub.localhost"))
        self.assertFalse(policy.lookalike("No", "Northwind Bank"))
        # same as fill_policy.c — no scheme before the first / ? #, bytes not characters
        self.assertEqual(policy.host_of_url("bank.example/?r=https://evil.example"), "bank.example")
        self.assertFalse(policy.lookalike("z\u00fc", "Xz\u00fcY") is None)
        self.assertFalse(policy.same_site("devhub.localhost.evil.com", "devhub.localhost"))
        self.assertFalse(policy.same_site("devhub-localhost.com", "devhub.localhost"))

    def decide(self, **kw):
        return policy.decide(wire.plan_to_request(plan(**kw)), self.vault)

    def test_bound_entry(self):
        d = self.decide(domain="devhub.localhost")
        self.assertEqual((d.action, d.candidates), ("ask", ["DevHub"]))
        # a subdomain without a wildcard entry: no entry, and not a look-alike (same registrable domain)
        d = self.decide(domain="login.devhub.localhost", looks="DevHub")
        self.assertEqual((d.action, d.reason), ("refuse", wire.REASON_NO_ENTRY))

    def test_no_entry(self):
        self.assertEqual(self.decide(domain="example.localhost").reason, wire.REASON_NO_ENTRY)

    def test_lookalike(self):
        d = self.decide(domain="northwind-bank.example", looks="Northwind Bank")
        self.assertEqual((d.action, d.reason, d.looks_like_title), ("block", 2, "Northwind Bank"))
        d = self.decide(domain="northwlnd-bank.localhost", looks="northwind")
        self.assertEqual(d.action, "block")

    def test_hint_never_loosens(self):
        # looks_like naming the right brand does not help on the wrong domain without an entry
        self.assertEqual(self.decide(domain="evil.localhost", looks="DevHub").action, "block")
        # high risk blocks even where an entry is bound
        self.assertEqual(self.decide(domain="devhub.localhost", risk="high").action, "block")
        # an unrelated looks_like does not block the bound entry
        self.assertEqual(self.decide(domain="devhub.localhost", looks="Something").action, "ask")

    def test_totp(self):
        f = [{"id": "c", "type": "totp", "after": "enter"}]
        self.assertEqual(self.decide(kind="totp", domain="northwind-bank.localhost", fields=f).action, "ask")
        self.assertEqual(self.decide(kind="totp", domain="devhub.localhost", fields=f).reason, 3)

    def test_app_binding(self):
        p = plan(domain="app:ssh:build-01.example.org", app_kind="terminal", name="ssh",
                 fields=[{"id": "p", "type": "password", "after": "enter"}])
        d = policy.decide(wire.plan_to_request(p), self.vault)
        self.assertEqual(d.candidates, ["build-01 SSH"])
        p["app"]["domain"] = "app:ssh:build-02.example.org"     # another host: no entry
        self.assertEqual(policy.decide(wire.plan_to_request(p), self.vault).reason, wire.REASON_NO_ENTRY)

    def test_identity(self):
        f = [{"id": "n", "type": "full_name"}, {"id": "s", "type": "street"}, {"id": "e", "type": "email"}]
        d = self.decide(kind="identity_form", domain="shop.localhost", fields=f, profile="work")
        self.assertEqual(d.candidates, ["Work"])
        d = self.decide(kind="identity_form", domain="shop.localhost", fields=f)
        self.assertEqual(len(d.candidates), 2)


class Mock(unittest.TestCase):
    def setUp(self):
        self.lines = []
        self.dev = MockDevice(approve=True, out=self.lines.append)

    def test_fill(self):
        with self.dev.fill_begin(plan()) as fs:
            self.assertEqual((fs.entry_title, fs.n), ("DevHub", 2))
            self.assertTrue(fs.type_field(0))
            self.assertTrue(fs.type_field("p"))
            with self.assertRaises(LinkError) as e:
                fs.type_field(1)                         # each field once
            self.assertEqual(e.exception.status, wire.VALUE)
        self.assertIn("[would type username into focused field + Tab]", self.lines)
        self.assertFalse(any("Demo-" in ln for ln in self.lines))   # never a value
        self.assertFalse(any("Demo-" in repr(v) for v in vars(fs).values()))   # no value in public attributes
        self.assertFalse("Demo-" in repr(self.dev.vault))
        self.assertEqual([t for _, _, _, t in self.dev.entries()][:2], ["Northwind Bank", "DevHub"])
        with self.assertRaises(LinkError) as e:
            fs.type_field(0)
        self.assertEqual(e.exception.status, wire.NO_FILL)

    def test_guarded_watch(self):
        calls = []
        fs = self.dev.fill_begin(plan())
        self.assertTrue(fs.type_field(0, watch=lambda: calls.append(1) or True))
        self.assertEqual(calls, [])                      # username is not chunked
        self.assertTrue(fs.type_field(1, watch=lambda: calls.append(1) or True))
        self.assertEqual(len(calls), 7)                  # 16-char password: 8 chunks, watch before 7 of them
        fs2 = self.dev.fill_begin(plan())
        fs2.type_field(0)
        with self.assertRaises(LinkError):
            fs2.type_field(1, watch=lambda: False)       # focus moved: stop after the first chunk
        self.assertTrue(fs2.ended)
        self.assertIn("[stopped password after chunk 1 of 8]", self.lines)

    def test_submit(self):
        fs = self.dev.fill_begin(plan())
        with self.assertRaises(LinkError):
            fs.submit()                                  # not all fields typed yet
        fs.type_field(0)
        fs.type_field(1, after="none")
        self.assertTrue(fs.submit())
        with self.assertRaises(LinkError):
            fs.submit()                                  # only once
        self.assertIn("[would press Enter (submit)]", self.lines)

    def test_refusals(self):
        with self.assertRaises(Refused) as e:
            self.dev.fill_begin(plan(domain="northwind-bank.example", looks="Northwind Bank"))
        self.assertEqual(e.exception.reason, wire.REASON_PHISHING)
        with self.assertRaises(Refused) as e:
            MockDevice(approve=False, out=self.lines.append).fill_begin(plan())
        self.assertEqual(e.exception.reason, wire.REASON_USER)

    def test_new_fill_ends_old(self):
        a = self.dev.fill_begin(plan())
        b = self.dev.fill_begin(plan())
        with self.assertRaises(LinkError):
            a.type_field(0)
        b.type_field(0)

    def test_expiry(self):
        dev = MockDevice(approve=True, out=self.lines.append, fill_timeout_s=0.0)
        fs = dev.fill_begin(plan())
        with self.assertRaises(LinkError) as e:
            fs.type_field(0)
        self.assertEqual(e.exception.status, wire.NO_FILL)

    def test_add_totp(self):
        uri = "otpauth://totp/Example%20Shop:jane?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Shop"
        n = self.dev.add_totp(uri, "shop.localhost")
        self.assertEqual(n, len(self.dev.entries()))
        self.assertFalse(any("JBSWY3DP" in ln for ln in self.lines))
        p = plan(kind="totp", domain="shop.localhost", fields=[{"id": "c", "type": "totp", "after": "enter"}])
        self.assertEqual(self.dev.fill_begin(p).entry_title, "Example Shop")
        with self.assertRaises(wire.PlanError):
            self.dev.add_totp(uri, "Bad Host")

    def test_get_delete_lock(self):
        t, flags, f = self.dev.get(2)
        self.assertEqual((t, f[1], f[2]), (wire.ENTRY_PASSWORD, b"DevHub", b"demo.dev"))
        self.assertNotIn(3, f)                                    # never the password
        self.assertTrue(flags & 1)
        self.assertEqual(self.dev.delete(2), 2)
        self.assertNotIn("DevHub", [x[3] for x in self.dev.entries()])
        with self.assertRaises(Refused):
            self.dev.fill_begin(plan())                           # DevHub is gone: no entry
        self.dev.lock()
        self.assertFalse(self.dev.info()["unlocked"])
        with self.assertRaises(LinkError) as e:
            self.dev.get(1)
        self.assertEqual(e.exception.status, 8)

    def test_flow_grant(self):
        p = plan(fields=[{"id": "u", "type": "username", "after": "enter"}, {"id": "p", "type": "password"},
                         {"id": "c", "type": "totp"}])
        p["page"]["looks_like"] = None
        p["app"]["domain"] = "northwind-bank.localhost"
        fs = self.dev.fill_begin(p, flow={"max_steps": 3, "ttl_s": 120})
        with self.assertRaises(LinkError):
            fs.type_field(0)                                      # no step announced yet
        fs.step("northwind-bank.localhost", "login", ["u"])
        fs.type_field("u")
        fs.step("northwind-bank.localhost", "login", ["p"])
        fs.type_field("p", after="none")
        fs.submit()
        with self.assertRaises(Refused) as e:
            fs.step("northwind-bank.localhost", "login", ["p"])    # the password asked again
        self.assertEqual(e.exception.reason, wire.REASON_NEW_CONFIRM)
        fs2 = self.dev.fill_begin(p, flow=True)
        with self.assertRaises(Refused):
            fs2.step("id.northwind-bank.localhost", "login", ["u"])   # another host: new confirmation
        req = wire.plan_to_request(p)
        self.assertEqual(wire.encode_fill_begin(req, {"max_steps": 2, "ttl_s": 90})[-3:], bytes([1, 2, 90]))
        with self.assertRaises(wire.PlanError):
            wire.encode_fill_begin(req, {"max_steps": 9, "ttl_s": 90})

    def test_audit(self):
        fs = self.dev.fill_begin(plan())
        fs.type_field("u")
        fs.end()
        with self.assertRaises(Refused):
            self.dev.fill_begin(plan(domain="devhub-login.example.net", looks="DevHub"))
        recs = self.dev.audit()
        self.assertEqual([r["result"] for r in recs], ["partial", "blocked"])
        self.assertEqual(recs[0]["done"], ["username"])
        self.assertEqual(recs[0]["types"], ["username", "password"])
        self.assertEqual(recs[1]["title"], "DevHub")
        self.assertEqual(self.dev.audit(after=recs[0]["no"]), recs[1:])
        # the device wire format: one record, AUDIT_READ framing
        rec = (struct.pack("<IIBBBBBB", 7, 1795894016, 1, 2, 0, 1, 0, 2) + bytes([1, 3]) + struct.pack("<H", 1)
               + bytes([16]) + b"devhub.localhost" + bytes([6]) + b"DevHub" + bytes([12]) + b"agent gone!!")
        last, got = wire.decode_audit_read(struct.pack("<I", 7) + bytes([len(rec)]) + rec)
        self.assertEqual(last, 7)
        self.assertEqual(got[0]["result"], "partial")
        self.assertEqual(got[0]["done"], ["username"])
        self.assertEqual(got[0]["domain"], "devhub.localhost")
        self.assertEqual(got[0]["kind"], "login")
        self.assertEqual(got[0]["note"], "agent gone!!")

    def test_caps(self):
        self.assertEqual(wire.decode_caps((1 << 10) | (1 << 12) | 7),
                         {"secure_link": False, "flow_grant": True, "new_password": False, "audit": True,
                          "expiry": False, "host_status": False})
        self.assertTrue(wire.decode_caps(1 << 14)["expiry"])
        self.assertTrue(all(self.dev.info()["caps"].values()))

    def test_card(self):
        cc = [{"id": "n", "type": "cc_name"}, {"id": "c", "type": "cc_number"}, {"id": "e", "type": "cc_exp"},
              {"id": "v", "type": "other", "label": "CVV"}]
        self.assertTrue(wire.card_number_ok("4111111111111111"))
        self.assertFalse(wire.card_number_ok("4111111111111112") or wire.card_number_ok("4111-1111-1111-1111"))
        self.assertTrue(wire.card_expiry_ok("12/29") and not wire.card_expiry_ok("13/29"))
        with self.assertRaises(wire.PlanError):
            wire.card_fields("X", "4111111111111112", "12/29")
        with self.assertRaises(wire.PlanError):                    # no Enter / Tab in a value
            wire.card_fields("X\n", "4111111111111111", "12/29")
        with self.assertRaises(wire.PlanError):                    # a card plan cannot carry login fields
            wire.plan_to_request(plan("card_form", "eshop.localhost",
                                      fields=[{"id": "p", "type": "password"}]))
        with self.assertRaises(wire.PlanError):                    # never under a flow grant
            self.dev.fill_begin(plan("card_form", "eshop.localhost", fields=cc), flow={"max_steps": 2})
        with self.dev.fill_begin(plan("card_form", "eshop.localhost", fields=cc)) as fs:
            self.assertEqual(fs.entry_title, "Test Visa")
            self.assertTrue(fs.type_field("c"))
        self.assertFalse(any("4111111111111111" in ln for ln in self.lines))   # never the number
        self.assertTrue(any("**** 1111" in ln for ln in self.lines))
        eid = [i for i, t, _, ti in self.dev.entries() if ti == "Test Visa"][0]
        f = self.dev.get(eid)[2]
        self.assertEqual(f[wire.TAG_CARD_LAST4], b"1111")
        self.assertNotIn(wire.CARD_TAGS["number"], f)
        self.assertNotIn(wire.CARD_TAGS["expiry"], f)
        for bad in ("10.0.0.5", "app:shop"):
            with self.assertRaises(wire.PlanError):
                wire.plan_to_request(plan("card_form", bad, fields=cc))
        with self.assertRaises(wire.PlanError):
            wire.plan_to_request(plan("card_form", "eshop.localhost",
                                      fields=[{"id": "c", "type": "cc_number", "after": "enter"}]))
        with self.assertRaises(Refused) as e:                       # the shop must fit the screen in full
            self.dev.fill_begin(plan("card_form", "x" * 81 + ".localhost", fields=cc))
        self.assertEqual(e.exception.reason, wire.REASON_SHOP_TOO_LONG)
        self.assertEqual(wire.wrap_domain("checkout.payments.northwind-outdoor-supply.localhost", 20, 4),
                         ["checkout.payments.", "northwind-outdoor-", "supply.localhost"])
        with self.assertRaises(Refused) as e:                       # look-alike of a bound entry -> BLOCK
            self.dev.fill_begin(plan("card_form", "devhub-pay.example", fields=cc, looks="DevHub"))
        self.assertEqual(e.exception.reason, wire.REASON_PHISHING)

    def test_demo_base(self):                                       # demo vault on another base domain
        from inkvault_agent.link import mock as m
        self.assertEqual(m.rebase_url("https://devhub.localhost/login", "pb.example"), "https://devhub.pb.example/login")
        self.assertEqual(m.rebase_url("app:openvpn", "pb.example"), "app:openvpn")
        self.assertEqual(m.rebase_url("https://example.com/", "pb.example"), "https://example.com/")
        moved = m.load_vault(m.DEFAULT_VAULT, base="pb.example")
        self.assertTrue(any(e.get("url") == "https://devhub.pb.example" for e in moved))
        self.assertEqual(wire.encode_expires("2026-12-03"), struct.pack("<I", 1796256000))

    def test_host_status(self):
        self.assertEqual(wire.encode_host_status(23, None, [("fill_done", 0), (4, 7)]),
                         bytes([1, 23, 255, 2, 1, 0, 0, 4, 7, 0]))
        for bad in ((101, 0, ()), (0, 0, [(6, 0)]), (0, 0, [(1, 0)] * 5), (-1, 0, ())):
            with self.assertRaises(wire.PlanError):
                wire.encode_host_status(*bad)
        self.dev.host_status(40, 61.6, [("backup_due", 0xFFFF)])
        self.assertEqual(self.dev.host_status_last, {"cpu": 40, "ram": 62, "codes": [(5, 0xFFFF)]})
        self.dev.lock()
        with self.assertRaises(LinkError) as e:
            self.dev.host_status(1, 1)
        self.assertEqual(e.exception.status, 8)
        self.dev.unlock()

    def test_expiry(self):
        self.assertEqual(wire.encode_expires(1795905426), struct.pack("<I", 1795905426))
        self.assertEqual(wire.encode_expires(None), b"")
        for bad in (0, 946684799, 4102444801):
            with self.assertRaises(wire.PlanError):
                wire.encode_expires(bad)
        now = 1795905426
        self.assertEqual([wire.expiry_days(now + s, now) for s in (1, 86400, 86401, 0, -1, -86400, -86401)],
                         [1, 1, 2, -1, -1, -2, -2])
        ok = bytes([3, 2, 4]) + b"Bank"
        self.assertEqual(wire.decode_fill_ok(ok + struct.pack("<h", 5)), (3, 2, "Bank"))
        self.assertIsNone(wire.decode_fill_ok_expiry(ok))                         # older firmware
        self.assertIsNone(wire.decode_fill_ok_expiry(ok + struct.pack("<h", 0x7FFF)))
        self.assertEqual(wire.decode_fill_ok_expiry(ok + struct.pack("<h", -3)), -3)
        import time as t
        self.dev._vault[1]["expires"] = int(t.time()) + 5 * 86400 - 60        # DevHub
        with self.dev.fill_begin(plan()) as fs:
            self.assertEqual(fs.expires_days, 5)
        self.assertEqual(self.dev.get(2)[2][wire.TAG_EXPIRES], wire.encode_expires(self.dev._vault[1]["expires"]))
        del self.dev._vault[1]["expires"]
        with self.dev.fill_begin(plan()) as fs:
            self.assertIsNone(fs.expires_days)

    def test_change_password(self):
        p = plan(kind="change_password", fields=[{"id": "c", "type": "current_password", "after": "tab"},
                                                 {"id": "n", "type": "new_password", "after": "tab"},
                                                 {"id": "r", "type": "new_password", "after": "none"}])
        fs = self.dev.fill_begin(p)
        for fid in ("c", "n", "r"):
            fs.type_field(fid)
        self.assertTrue(fs.end())
        self.assertEqual(self.dev.audit()[-1]["result"], "pw_saved")
        fs = self.dev.fill_begin(p)
        fs.type_field("c")
        self.assertFalse(fs.end())                                  # new password never typed: nothing to ask

    def test_settings(self):
        self.assertEqual(self.dev.settings()["full_refresh"], "rare")
        self.assertEqual(self.dev.set_setting("full_refresh", "off")["full_refresh"], "off")
        for bad in (("autolock_s", 0), ("pin", "1234"), ("full_refresh", "never"), ("tz_min", 7)):
            with self.assertRaises(wire.PlanError):
                self.dev.set_setting(*bad)
        self.assertEqual(wire.encode_setting("autolock_s", 300), bytes([2, 0x2C, 0x01]))
        self.assertEqual(wire.encode_setting("tz_min", -60), bytes([4, 0xC4, 0xFF]))
        self.assertEqual(wire.decode_settings(bytes([1, 0, 120, 0, 44, 1, 60, 0, 2, 1]))["full_refresh"], "off")
        self.assertIsNone(wire.decode_settings(bytes([1, 0, 120, 0, 44, 1, 60, 0, 2, 1]))["idle_s"])   # older firmware
        self.assertEqual(wire.decode_settings(bytes([1, 0, 120, 0, 44, 1, 60, 0, 2, 1, 120, 0]))["idle_s"], 120)
        self.assertEqual(wire.encode_setting("idle_s", 0), bytes([7, 0, 0]))
        with self.assertRaises(wire.PlanError):
            wire.encode_setting("idle_s", 30)
        self.assertEqual(self.dev.set_setting("idle_s", 120)["idle_s"], 120)
        self.assertEqual(wire.encode_setting("usb_lock", True), bytes([8, 1]))           # USB lock: only on
        with self.assertRaises(wire.PlanError):
            wire.encode_setting("usb_lock", False)
        self.assertEqual(wire.encode_setting("host_info", False), bytes([9, 0]))
        s = wire.decode_settings(bytes([1, 0, 120, 0, 44, 1, 60, 0, 2, 1, 120, 0, 1, 0]))
        self.assertEqual((s["usb_lock"], s["host_info"]), (True, False))

    def test_info(self):
        i = self.dev.info()
        self.assertEqual((i["protocol"], i["mock"], i["unlocked"], i["pin_off"]), (wire.PROTO, True, True, None))
        self.dev.pin_off = True
        self.assertTrue(self.dev.info()["pin_off"])


class ClockSync(unittest.TestCase):
    def test_mock(self):
        from inkvault_agent.link import MockDevice
        dev = MockDevice(approve=True, out=lambda *a: None)
        dev.clock_offset_s = 0.5
        self.assertEqual(dev.sync_time(), {"offset_s": 0.5, "applied": False, "confirmed": False})
        dev.clock_offset_s = 100.0
        self.assertEqual(dev.sync_time(), {"offset_s": 100.0, "applied": True, "confirmed": False})
        dev.clock_offset_s = 250.0                                   # budget 300 s used up -> asks
        asked = []
        self.assertTrue(dev.sync_time(on_pending=lambda: asked.append(1))["confirmed"])
        self.assertEqual((asked, dev.clock_offset_s), ([1], 0.0))
        dev.clock_offset_s = None                                    # never set: free
        self.assertEqual(dev.sync_time()["applied"], True)
        dev.approve, dev.clock_offset_s = False, -4000.0
        with self.assertRaises(LinkError):
            dev.sync_time()

    def _device(self, answers, dev_time):
        from inkvault_agent.link import Device
        import inkvault_agent.link.device as devmod
        sent = []

        class D(Device):
            def __init__(self):
                pass

            def exchange(self, cmd, payload=b""):
                sent.append((cmd, bytes(payload)))
                if cmd == wire.CMD_GET_TIME:
                    if dev_time is None:
                        return 0, bytes(7)
                    return 0, struct.pack("<BIH", 1, int(dev_time), int(dev_time % 1 * 1000))
                return answers.pop(0)
        self.addCleanup(setattr, devmod.time, "sleep", devmod.time.sleep)
        devmod.time.sleep = lambda s: None
        return D(), sent

    def test_device_in_sync(self):
        import time as t
        dev, sent = self._device([], t.time() + 0.3)
        r = dev.sync_time()
        self.assertFalse(r["applied"])
        self.assertAlmostEqual(r["offset_s"], 0.3, delta=0.2)
        self.assertEqual([c for c, _ in sent], [wire.CMD_GET_TIME])

    def test_device_small_and_unset(self):
        dev, sent = self._device([(wire.OK, b"")], None)
        self.assertEqual(dev.sync_time(), {"offset_s": None, "applied": True, "confirmed": False})
        self.assertEqual([c for c, _ in sent], [wire.CMD_GET_TIME, wire.CMD_SET_TIME])

    def test_device_confirmed(self):
        import time as t
        dev, sent = self._device([(wire.PENDING, b""), (wire.PENDING, b""), (wire.OK, b""), (wire.OK, b"")],
                                 t.time() - 3600)
        asked = []
        r = dev.sync_time(on_pending=lambda: asked.append(1))
        self.assertEqual((r["applied"], r["confirmed"], asked), (True, True, [1]))
        self.assertAlmostEqual(r["offset_s"], -3600, delta=2)
        self.assertEqual([c for c, _ in sent], [wire.CMD_GET_TIME, wire.CMD_SET_TIME, wire.CMD_POLL,
                                                wire.CMD_POLL, wire.CMD_SET_TIME])
        self.assertAlmostEqual(struct.unpack("<I", sent[-1][1])[0], t.time(), delta=2)

    def test_device_refused(self):
        import time as t
        dev, _ = self._device([(wire.PENDING, b""), (wire.DENIED, b"")], t.time() + 900)
        with self.assertRaises(LinkError) as cm:
            dev.sync_time()
        self.assertEqual(cm.exception.status, wire.DENIED)


class HostRobustness(unittest.TestCase):                              # short answers, END errors, audit paging
    def _dev(self, answer):
        from inkvault_agent.link import Device

        class D(Device):
            def __init__(self):
                pass

            def exchange(self, cmd, payload=b""):
                return answer(cmd, payload)
        return D()

    def test_short_info(self):
        dev = self._dev(lambda c, p: (0, bytes(10)))
        with self.assertRaises(LinkError):
            dev.info()

    def test_list_must_advance(self):
        rec = struct.pack("<HBBB", 1, 1, 0, 1) + b"A"
        dev = self._dev(lambda c, p: (0, rec))              # always the same page: id 1 again
        with self.assertRaises(LinkError):
            dev.entries()

    def test_end_keeps_open_on_error(self):
        from inkvault_agent.link.device import FillSession
        calls = []

        def answer(c, p):
            calls.append(c)
            return (13, b"") if len(calls) == 1 else (0, b"\x00")
        dev = self._dev(answer)
        fs = FillSession(dev, 3, 1, "X", {"types": [1], "after": [0]}, {"fields": [{"id": "u"}]})
        with self.assertRaises(LinkError):
            fs.end()
        self.assertFalse(fs.ended)                          # a failed END can be retried
        fs.end()
        self.assertTrue(fs.ended)
        self.assertEqual(calls, [wire.CMD_FILL_END, wire.CMD_FILL_END])


class FakeSerial:
    """Device side of PAIR / SECURE in Python (for the host code paths; the firmware is tested on the board)."""

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        self.ec = ec
        self.rx = bytearray()
        self.out = bytearray()
        self.st = "none"
        self.rx_ctr = self.tx_ctr = 0
        self.locked = False
        self.pairs = {}                 # v5: id -> pair key, kept by the "vault"
        self.uid = (0x11111111, 0x22222222, 0x33333333)
        self.proto = 5
        self.proof_priv = None          # v7: the device proof key (None: no DEVICE_PROOF)
        self.proof_bad = False          # answer with a broken signature

    def proof(self, chal):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        if self.proof_priv is None:
            return 1, b""
        want_fp = len(chal) == 33 and chal[32] == 1 and self.proto >= 10     # v10 asks with a flag byte
        if len(chal) != 32 and not want_fp:
            return 2, b""                                                     # bad length (also: v7..v9 and 33)
        chal = chal[:32]
        pub = self.proof_priv.public_key().public_bytes(serialization.Encoding.X962,
                                                        serialization.PublicFormat.UncompressedPoint)
        r, s = decode_dss_signature(self.proof_priv.sign(wire.PROOF_DOMAIN + bytes(chal),
                                                          self.ec.ECDSA(hashes.SHA256())))
        if self.proof_bad:
            s ^= 1
        fp = b"\x39\xe6\x2a\x7b\x12" if want_fp else b""             # v10: the fingerprint after the signature
        return 0, pub + r.to_bytes(32, "big") + s.to_bytes(32, "big") + fp

    def reset_input_buffer(self):
        pass

    def read_until(self, term):
        i = self.out.index(0) + 1
        frame, self.out = bytes(self.out[:i]), self.out[i:]
        return frame

    def reply(self, cmd, seq, status, data=b""):
        import struct as st
        body = st.pack("<BBH", cmd | 0x80, seq, 1 + len(data)) + bytes([status]) + data
        self.out += framing.cobs_encode(body + st.pack("<H", framing.crc16_ccitt(body))) + b"\x00"

    def info(self):
        flags = (0 if self.locked else 4) | (128 if self.st == "paired" else 0) | (256 if self.pairs else 0)
        return st_pack("<BBBBH", self.proto, 0, 14, 0, flags) + st_pack("<III", *self.uid) + b"fake"

    def write(self, raw):
        import hashlib
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        f = framing.cobs_decode(raw[:-1])
        cmd, seq, n = f[0], f[1], f[2] | f[3] << 8
        p = f[4:4 + n]
        if cmd == wire.CMD_GET_INFO:
            return self.reply(cmd, seq, 0, self.info())
        if cmd == wire.CMD_DEVICE_PROOF:                     # plain, also locked
            return self.reply(cmd, seq, *self.proof(p))
        if cmd == wire.CMD_PAIR_RESUME:
            if self.locked:
                return self.reply(cmd, seq, 8)
            if self.st == "paired" and self.proven:
                return self.reply(cmd, seq, 6)
            key = self.pairs.get(bytes(p[:8]))
            if key is None:
                return self.reply(cmd, seq, 10)
            import os as _os
            nd = _os.urandom(16)
            okm = HKDF(hashes.SHA256(), 64, salt=bytes(p[8:24]) + nd, info=b"InkVault link v5 resume").derive(key)
            self.k_hd, self.k_dh = okm[:32], okm[32:]
            self.st, self.proven, self.rx_ctr, self.tx_ctr = "paired", False, 0, 0
            self.resumes = getattr(self, "resumes", 0) + 1
            return self.reply(cmd, seq, 0, nd)
        if cmd == wire.CMD_PAIR_COMMIT:
            self.h = bytes(p)
            self.priv = self.ec.generate_private_key(self.ec.SECP256R1())
            self.dev_pub = self.priv.public_key().public_bytes(serialization.Encoding.X962,
                                                               serialization.PublicFormat.UncompressedPoint)
            self.reply(cmd, seq, 0, self.dev_pub)
        elif cmd == wire.CMD_PAIR_REVEAL:
            if hashlib.sha256(b"IV-COMMIT" + bytes(p)).digest() != self.h:
                return self.reply(cmd, seq, 15)
            peer = self.ec.EllipticCurvePublicKey.from_encoded_point(self.ec.SECP256R1(), bytes(p))
            okm = HKDF(hashes.SHA256(), 64, salt=bytes(p) + self.dev_pub, info=b"InkVault link v4").derive(
                self.priv.exchange(self.ec.ECDH(), peer))
            self.k_hd, self.k_dh = okm[:32], okm[32:]
            self.pk = HKDF(hashes.SHA256(), 32, salt=bytes(p) + self.dev_pub, info=b"InkVault pair key v5").derive(
                self.priv.exchange(self.ec.ECDH(), peer))
            self.sas = "%06d" % (int.from_bytes(hashlib.sha256(b"IV-SAS" + bytes(p) + self.dev_pub).digest()[:4],
                                                "big") % 1000000)
            self.st = "ask"
            self.reply(cmd, seq, 7)
        elif cmd == wire.CMD_POLL and self.st == "ask":
            self.st, self.proven = "paired", True
            self.pairs[hashlib.sha256(b"IV-PAIR-ID" + self.pk).digest()[:8]] = self.pk
            self.rx_ctr = self.tx_ctr = 0
            self.reply(cmd, seq, 0)
        elif cmd == wire.CMD_SECURE:
            c = int.from_bytes(p[:4], "little")
            if self.st != "paired":
                return self.reply(cmd, seq, 9)
            if c <= self.rx_ctr:
                return self.reply(cmd, seq, 3)
            inner = AESGCM(self.k_hd).decrypt(b"\x00" + bytes(7) + c.to_bytes(4, "big"), bytes(p[4:]),
                                              bytes([cmd, seq]))
            self.rx_ctr = c
            self.proven = True
            icmd, ip = inner[0], inner[1:]
            ist, idata = ((0, bytes(ip)) if icmd == wire.CMD_PING else (0, b"secret list") if icmd == wire.CMD_LIST
                          else (0, self.info()) if icmd == wire.CMD_GET_INFO
                          else self.proof(ip) if icmd == wire.CMD_DEVICE_PROOF else (1, b""))
            self.tx_ctr += 1
            ct = AESGCM(self.k_dh).encrypt(b"\x01" + bytes(7) + self.tx_ctr.to_bytes(4, "big"), bytes([ist]) + idata,
                                           bytes([cmd | 0x80, seq]) + c.to_bytes(4, "little"))
            self.reply(cmd, seq, 0, self.tx_ctr.to_bytes(4, "little") + ct)
        elif cmd == wire.CMD_PING:
            self.reply(cmd, seq, 0, bytes(p))
        else:
            self.reply(cmd, seq, 17 if (self.st == "paired" or self.pairs) else 1)


def st_pack(fmt, *v):
    import struct as st
    return st.pack(fmt, *v)


class SecureLink(unittest.TestCase):
    def setUp(self):
        import tempfile
        from inkvault_agent.link.pairstore import PairStore
        self.tmp = tempfile.TemporaryDirectory()
        self.store_path = os.path.join(self.tmp.name, "cfg", "inkvault", "pairs.json")
        self.store = PairStore(self.store_path)

    def tearDown(self):
        self.tmp.cleanup()

    def _paired(self, fake=None):
        from inkvault_agent.link import Device
        import inkvault_agent.link.device as devmod
        fake = fake or FakeSerial()
        dev = Device(fake, pairs=self.store)
        codes = []
        orig = devmod.time.sleep
        devmod.time.sleep = lambda s: None
        try:
            self.assertTrue(dev.pair(show_sas=codes.append))
        finally:
            devmod.time.sleep = orig
        self.assertEqual(codes, [fake.sas])                       # the host shows the device's code
        return fake, dev

    def test_pair_and_secure_ping(self):
        fake, dev = self._paired()
        self.assertTrue(dev.paired)
        for msg in (b"hello", b"", bytes(range(200))):
            self.assertEqual(dev.exchange(wire.CMD_PING, msg), (0, msg))
        self.assertEqual(fake.rx_ctr, 3)
        fake.st, fake.locked = "none", True                        # device locked: session gone
        with self.assertRaises(LinkError) as cm:
            dev.exchange(wire.CMD_PING, b"x")
        self.assertEqual(cm.exception.status, wire.NO_SESSION)
        self.assertFalse(dev.paired)

    def test_pair_key_stored_private_and_matches_device(self):
        from inkvault_agent.link.pairstore import pair_id
        fake, dev = self._paired()
        uid = dev.info()["uid"]
        key = self.store.get(uid)
        self.assertEqual(key, fake.pk)                             # both sides derived the same pair key
        self.assertIn(pair_id(key), fake.pairs)
        self.assertEqual(os.stat(self.store_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(self.store_path)).st_mode & 0o777, 0o700)

    def test_resume_after_unlock_without_code(self):
        from inkvault_agent.link import Device
        fake, dev = self._paired()
        fake.st, fake.locked = "none", True                        # lock: the session ends, the pair stays
        dev2 = Device(fake, pairs=self.store)                      # a new connection (app restart)
        self.assertEqual(dev2.exchange(wire.CMD_LIST), (wire.LOCKED, b""))   # locked: says so, no 17
        fake.locked = False                                        # owner unlocked with the PIN
        self.assertEqual(dev2.exchange(wire.CMD_LIST), (0, b"secret list"))  # resumed + sent inside SECURE
        self.assertTrue(dev2.paired)
        self.assertEqual(fake.resumes, 1)
        fake.st = "none"                                           # e.g. USB re-plug ended the session
        self.assertEqual(dev2.exchange(wire.CMD_LIST), (0, b"secret list"))  # 9 -> resumed once more
        self.assertEqual(fake.resumes, 2)

    def test_resume_without_key_or_forgotten(self):
        from inkvault_agent.link import Device
        from inkvault_agent.link.pairstore import PairStore
        fake, dev = self._paired()
        fake.st = "none"
        other = Device(fake, pairs=PairStore(os.path.join(self.tmp.name, "other.json")))
        self.assertFalse(other.resume())                           # another computer: no key
        self.assertEqual(other.exchange(wire.CMD_LIST)[0], wire.NOT_PAIRED)
        fake.pairs.clear()                                         # "forget computers" on the device
        fake.pairs[b"\x00" * 8] = bytes(32)                       # ... and some other computer paired since
        dev2 = Device(fake, pairs=self.store)
        self.assertFalse(dev2.resume())
        self.assertIsNone(self.store.get(dev2.uid()))              # the useless key is dropped

    def test_used_session_not_replaced_by_resume(self):
        from inkvault_agent.link import Device
        fake, dev = self._paired()
        self.assertEqual(dev.exchange(wire.CMD_PING, b"a"), (0, b"a"))     # session in use
        dev2 = Device(fake, pairs=self.store)
        with self.assertRaises(LinkError) as cm:
            dev2.resume()
        self.assertEqual(cm.exception.status, wire.BUSY)

    def test_store_survives_garbage(self):
        from inkvault_agent.link.pairstore import PairStore
        os.makedirs(os.path.dirname(self.store_path), exist_ok=True)
        with open(self.store_path, "w") as f:
            f.write("{not json")
        st = PairStore(self.store_path)
        self.assertIsNone(st.get("X"))
        st.put("X", bytes(range(32)))
        self.assertEqual(st.get("X"), bytes(range(32)))
        with self.assertRaises(ValueError):
            st.put("Y", b"short")
        st.forget("X")
        self.assertEqual(st.devices(), [])

    def test_mock_resume(self):
        m = MockDevice(approve=True, out=lambda *a: None)
        self.assertFalse(m.resume())
        self.assertTrue(m.pair(show_sas=lambda c: None))
        m.lock()
        self.assertFalse(m.info()["paired"])
        self.assertTrue(m.info()["secure_required"])
        with self.assertRaises(LinkError):
            m.resume()
        m.unlock()
        self.assertTrue(m.resume())
        m.forget_pairs()
        self.assertFalse(m.info()["secure_required"])


if __name__ == "__main__":
    unittest.main()


class DeviceProof(unittest.TestCase):
    """DEVICE_PROOF (link v7): the computer keeps the device's proof key from pairing and checks a fresh
    signature at every connect, also while the device is locked (before the PIN)."""

    def setUp(self):
        import tempfile
        from cryptography.hazmat.primitives.asymmetric import ec
        from inkvault_agent.link.pairstore import PairStore
        self.ec = ec
        self.tmp = tempfile.TemporaryDirectory()
        self.store = PairStore(os.path.join(self.tmp.name, "pairs.json"))

    def tearDown(self):
        self.tmp.cleanup()

    def _fake(self, proto=7):
        f = FakeSerial()
        f.proto = proto
        f.proof_priv = self.ec.generate_private_key(self.ec.SECP256R1()) if proto >= 7 else None
        return f

    def _pair(self, fake):
        from inkvault_agent.link import Device
        import inkvault_agent.link.device as devmod
        dev = Device(fake, pairs=self.store)
        orig, devmod.time.sleep = devmod.time.sleep, lambda s: None
        try:
            self.assertTrue(dev.pair(show_sas=lambda c: None))
        finally:
            devmod.time.sleep = orig
        return dev

    def test_verify_answer(self):
        f = self._fake()
        chal = os.urandom(32)
        st, ans = f.proof(chal)
        key, ok = wire.verify_device_proof(chal, ans)
        self.assertTrue(ok)
        self.assertEqual((len(key), key[0]), (65, 4))
        self.assertFalse(wire.verify_device_proof(os.urandom(32), ans)[1])          # another challenge
        bad = bytearray(ans)
        bad[100] ^= 1
        self.assertFalse(wire.verify_device_proof(chal, bytes(bad))[1])             # broken signature
        self.assertFalse(wire.verify_device_proof(chal, b"\x04" + bytes(128))[1])   # not a curve point
        with self.assertRaises(ValueError):
            wire.verify_device_proof(chal, ans[:-1])

    def test_pairing_learns_key_and_check_works_locked(self):
        from inkvault_agent.link import Device
        f = self._fake()
        dev = self._pair(f)
        uid = dev.info()["uid"]
        self.assertIsNotNone(self.store.get_proof(uid))
        f.st, f.locked = "none", True                       # locked, no session: the check still works
        dev2 = Device(f, pairs=self.store)
        self.assertEqual(dev2.check_device(), {"state": "verified", "code": None})   # v7: no fingerprint sent

    def test_fingerprint_only_when_asked(self):
        """v10 firmware adds the fingerprint only after the 0x01 flag byte: an older app (exactly 32 bytes, expects
        129 bytes back) keeps working; the new app falls back to 32 bytes on firmware before v10."""
        from inkvault_agent.link import Device
        f = self._fake(proto=10)
        chal = os.urandom(32)
        st, ans = f.proof(chal)                                  # what an app before 1.8.0 sends
        self.assertEqual((st, len(ans)), (0, 129))
        self.assertTrue(wire.verify_device_proof(chal, ans)[1])
        st, ans = f.proof(chal + b"\x01")
        self.assertEqual((st, len(ans), ans[129:]), (0, 134, b"\x39\xe6\x2a\x7b\x12"))
        self.assertEqual(f.proof(chal + b"\x02")[0], 2)          # an unknown flag: bad length
        r = Device(f, pairs=self.store).device_proof()
        self.assertEqual((r["valid"], r["fp"]), (True, b"\x39\xe6\x2a\x7b\x12"))
        old = self._fake(proto=9)
        r = Device(old, pairs=self.store).device_proof()
        self.assertEqual((r["valid"], r["fp"]), (True, None))

    def test_pairing_learns_the_fingerprint_code(self):
        from inkvault_agent.link import Device
        self.assertEqual(wire.fp_code(bytes(5)), "0000-0000")
        self.assertEqual(wire.fp_code(b"\xff" * 5), "ZZZZ-ZZZZ")
        f = self._fake(proto=10)
        dev = self._pair(f)
        uid = dev.info()["uid"]
        self.assertEqual(self.store.get_fp(uid), b"\x39\xe6\x2a\x7b\x12")
        f.st, f.locked = "none", True
        r = Device(f, pairs=self.store).check_device()
        self.assertEqual(r, {"state": "verified", "code": wire.fp_code(b"\x39\xe6\x2a\x7b\x12")})
        for ch in "ILOU":                                   # never a character that reads like another
            self.assertNotIn(ch, wire.fp_code(bytes([0xA5, 0x5A, 0xC3, 0x3C, 0x99])))

    def test_look_alike_with_the_same_uid_is_different(self):
        from inkvault_agent.link import Device
        f = self._fake()
        self._pair(f)
        fake2 = self._fake()                                # same uid, another chip (another key)
        fake2.locked = True
        r = Device(fake2, pairs=self.store).check_device()
        self.assertEqual(r["state"], "different")
        f.st, f.locked, f.proof_bad = "none", True, True    # the right key, a bad signature
        self.assertEqual(Device(f, pairs=self.store).check_device()["state"], "different")
        f.proof_priv = None                                 # no answer at all
        self.assertEqual(Device(f, pairs=self.store).check_device()["state"], "different")

    def test_old_pairing_learns_key_at_resume(self):
        from inkvault_agent.link import Device
        f = self._fake(proto=5)
        dev = self._pair(f)
        uid = dev.info()["uid"]
        self.assertIsNone(self.store.get_proof(uid))
        self.assertEqual(Device(f, pairs=self.store).check_device()["state"], "unsupported")
        f.proto, f.proof_priv = 7, self.ec.generate_private_key(self.ec.SECP256R1())   # firmware updated
        f.st = "none"
        dev2 = Device(f, pairs=self.store)
        self.assertEqual(dev2.check_device()["state"], "unknown")
        self.assertEqual(dev2.exchange(wire.CMD_LIST), (0, b"secret list"))    # resume (authenticated)
        self.assertIsNotNone(self.store.get_proof(uid))
        self.assertEqual(Device(f, pairs=self.store).check_device()["state"], "verified")

    def test_store_rules(self):
        with self.assertRaises(KeyError):
            self.store.set_proof("X", b"\x04" + bytes(64))                     # no pairing for it
        self.store.put("X", bytes(32))
        with self.assertRaises(ValueError):
            self.store.set_proof("X", bytes(65))                               # not an uncompressed point
        self.store.set_proof("X", b"\x04" + bytes(64))
        self.assertEqual(self.store.get_proof("X"), b"\x04" + bytes(64))
        self.assertIsNone(self.store.get_fp("X"))
        with self.assertRaises(ValueError):
            self.store.set_proof("X", b"\x04" + bytes(64), b"\x01")                # a fingerprint is 5 bytes
        self.store.set_proof("X", b"\x04" + bytes(64), bytes(range(5)))
        self.assertEqual(self.store.get_fp("X"), bytes(range(5)))
        self.store.put("X", bytes(32))                                         # pairing again: learned again
        self.assertIsNone(self.store.get_proof("X"))
