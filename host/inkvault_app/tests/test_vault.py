"""Vault input checks and the vault / lock / pairing operations with the mock board."""
import base64
import json
import os
import tempfile
import unittest

from inkvault_app.daemon import App
from inkvault_app.devicemgr import wait_connected
from inkvault_app.vault import (T_PINNED, T_CARD_EXPIRY, T_CARD_LAST4, T_CARD_NUMBER, T_EXPIRES, T_GENERATE, T_TOTP_SECRET, T_URL, VaultError, parse_otpauth,
                                  public_entry, put_request, site_to_url)

SECRET = base64.b32encode(b"0123456789abcdefghij").decode().rstrip("=")
URI = ("otpauth://totp/Northwind%20Bank:demo.user?secret=" + SECRET
       + "&issuer=Northwind%20Bank&digits=6&period=30")


class InputTests(unittest.TestCase):
    def test_site_binding(self):
        self.assertEqual(site_to_url("Northwind-Bank.localhost"), "https://northwind-bank.localhost")
        self.assertEqual(site_to_url("*.example.com"), "https://*.example.com")
        self.assertEqual(site_to_url("app:openvpn"), "app:openvpn")
        self.assertEqual(site_to_url("app:ssh:build-01.example.org"), "app:ssh:build-01.example.org")
        self.assertEqual(site_to_url(""), "")
        for bad in ("https://x.com", "x.com/login", "x.com:443", "user@x.com", "*.com", "app:", "a b.com",
                    "-x.com", "app:Open VPN"):
            with self.assertRaises(VaultError, msg=bad):
                site_to_url(bad)

    def test_otpauth(self):
        fields, label = parse_otpauth(URI)
        self.assertEqual(label, {"issuer": "Northwind Bank", "account": "demo.user"})
        self.assertEqual(dict(fields)[T_TOTP_SECRET], b"0123456789abcdefghij")
        for bad in ("https://x", "otpauth://hotp/x?secret=" + SECRET, "otpauth://totp/x?secret=!!",
                    "otpauth://totp/x?secret=" + SECRET + "&digits=9", "otpauth://totp/x?secret=AAAA"):
            with self.assertRaises(VaultError, msg=bad) as cm:
                parse_otpauth(bad)
            self.assertNotIn(SECRET, str(cm.exception))

    def test_get_from_the_library_tuple(self):
        """Device.get returns (type, flags, {tag: bytes}); the app turns it into its public dict."""
        from inkvault_app.vault import link

        class Dev:
            def get(self, eid):
                return 1, 0b1111, {1: b"Northwind Bank", 2: b"demo.user", 4: b"https://northwind-bank.localhost",
                                   8: bytes([6]), 9: (30).to_bytes(2, "little"), 10: bytes([0])}
        g = link.get(Dev(), 7)
        self.assertEqual((g["id"], g["type"], g["title"], g["user"]), (7, "password", "Northwind Bank", "demo.user"))
        self.assertEqual(g["url"], "https://northwind-bank.localhost")
        self.assertEqual(g["totp"], {"digits": 6, "period": 30, "algorithm": "SHA1"})

    def test_put_never_takes_a_password(self):
        for key in ("password", "secret", "pin"):
            with self.assertRaises(VaultError):
                put_request({"title": "x", key: "hunter2"})

    def test_card_input(self):
        eid, etype, fields = put_request({"type": "card", "title": "Visa", "holder": "A Person",
                                          "card_number": "4111 1111-1111 1111", "card_expiry": "12/29"})
        f = dict(fields)
        self.assertEqual(f[T_CARD_NUMBER], b"4111111111111111")
        self.assertEqual(f[T_CARD_EXPIRY], b"12/29")
        self.assertEqual(dict(put_request({"id": 4, "card": True, "card_expiry": "1/2031"})[2])[T_CARD_EXPIRY], b"01/31")
        with self.assertRaises(VaultError):                       # the device needs the expiry for a new card
            put_request({"type": "card", "title": "V", "card_number": "4111111111111111"})
        self.assertNotIn(T_CARD_EXPIRY, dict(put_request({"id": 4, "card": True, "holder": "B"})[2]))
        for bad in ({"card_number": "4111111111111112"}, {"card_number": "1234"}, {"card_number": "4111x"},
                    {"card_expiry": "13/29"}, {"card_expiry": "1229"}, {"cvv": "123"}, {"card_number": None},
                    {"expires": 1893456000}):
            body = {"type": "card", "title": "V", "card_number": "4111111111111111", "card_expiry": "12/29"}
            body.update(bad)
            with self.assertRaises(VaultError, msg=bad):
                put_request(body)
        with self.assertRaises(VaultError):                       # a number only on a card entry
            put_request({"title": "x", "card_number": "4111111111111111"})
        e = public_entry(5, 6, 0, [(1, b"Visa"), (T_CARD_LAST4, b"1111"), (T_CARD_EXPIRY, b"12/29"),
                                   (T_CARD_NUMBER, b"4111111111111111")])     # a broken device sends the number
        self.assertEqual((e["last4"], e["card_expiry"]), ("1111", "12/29"))
        self.assertNotIn("4111111111111111", json.dumps(e))

    def test_expires(self):
        f = dict(put_request({"title": "Card", "expires": 1893456000})[2])
        self.assertEqual(f[T_EXPIRES], (1893456000).to_bytes(4, "little"))
        self.assertEqual(dict(put_request({"id": 3, "expires": 0})[2])[T_EXPIRES], b"")     # remove
        self.assertNotIn(T_EXPIRES, dict(put_request({"title": "New", "expires": None})[2]))
        for bad in (True, "2030-01-01", 12, 5000000000, 1.5e9):
            with self.assertRaises(VaultError, msg=bad):
                put_request({"title": "x", "expires": bad})
        e = public_entry(3, 1, 0, [(1, b"Card"), (T_EXPIRES, (1893456000).to_bytes(4, "little"))])
        self.assertEqual(e["expires"], 1893456000)
        self.assertNotIn("expires", public_entry(3, 1, 0, [(1, b"Card"), (T_EXPIRES, b"\x01\x02")]))   # broken device

    def test_pinned(self):
        self.assertEqual(dict(put_request({"title": "Bank", "pinned": True})[2])[T_PINNED], b"\x01")
        self.assertEqual(dict(put_request({"id": 3, "pinned": False})[2])[T_PINNED], b"")      # unpin
        self.assertNotIn(T_PINNED, dict(put_request({"title": "New", "pinned": False})[2]))
        with self.assertRaises(VaultError):
            put_request({"id": 3, "pinned": 1})
        self.assertIs(public_entry(3, 1, 0, [(1, b"Bank"), (T_PINNED, b"\x01")])["pinned"], True)
        self.assertNotIn("pinned", public_entry(3, 1, 0, [(1, b"Bank"), (T_PINNED, b"\x02")]))
        self.assertEqual(public_entry(3, 1, 0, [(1, b"Bank"), (15, b"\x00\x2f\x68\x59")])["changed"], 1500000000)
        self.assertNotIn("changed", public_entry(3, 1, 0, [(1, b"Bank"), (15, b"\x01")]))

    def test_put_fields(self):
        eid, etype, fields = put_request({"title": "Shop", "user": "me", "site": "shop.localhost",
                                          "generate_password": True})
        self.assertEqual((eid, etype), (0, 1))
        f = dict(fields)
        self.assertEqual(f[T_URL], b"https://shop.localhost")
        self.assertEqual(f[T_GENERATE], b"")
        with self.assertRaises(VaultError):
            put_request({"user": "no title"})
        with self.assertRaises(VaultError):
            put_request({"title": "x" * 65})
        with self.assertRaises(VaultError):
            put_request({"type": "identity", "title": "P"})          # profile missing
        eid, etype, fields = put_request({"type": "identity", "title": "P", "profile": "work", "city": "X"})
        self.assertEqual(etype, 5)


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = self.tmp.name

    def tearDown(self):
        if self.old is None:
            os.environ.pop("XDG_CONFIG_HOME", None)
        else:
            os.environ["XDG_CONFIG_HOME"] = self.old
        self.tmp.cleanup()

    def test_update_and_reload(self):
        from inkvault_app.settings import Settings, path
        st = Settings()
        self.assertEqual(st.get("model"), "1.7b")
        self.assertFalse(os.path.exists(path()), "nothing is written until the user changes something")
        self.assertEqual(st.update({"model": "0.6b", "model_autostart": True}), (True, "saved"))
        self.assertEqual(os.stat(path()).st_mode & 0o777, 0o600)
        self.assertEqual(Settings().get("model"), "0.6b")
        for bad in ({"model": "7b"}, {"pin": "1234"}, {"model_autostart": "yes"}, {}):
            self.assertFalse(st.update(bad)[0], bad)
        with open(path(), "w") as f:
            f.write("{broken")
        self.assertEqual(Settings().get("model"), "1.7b")


class OpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["XDG_RUNTIME_DIR"] = cls.tmp.name
        os.environ["XDG_CONFIG_HOME"] = cls.tmp.name
        os.environ["XDG_DATA_HOME"] = cls.tmp.name
        cls.app = App(mock=True, mock_approve="buttons", port=0, fill_mode="stub",
                      notifier=lambda t, b: None, poll_s=0.2)
        cls.app.start()
        assert wait_connected(cls.app.devices)
        cls.app.settings.update({"device_uid": "MOCK"})    # app gate: this mock is the owner's device

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()
        cls.tmp.cleanup()

    def setUp(self):
        st = self.app.board.store          # every test starts like a fresh unlock: no session yet
        st.unlocked, st.session_open = True, False
        self.app.ops.entries, self.app.ops.loaded = [], None

    def op(self, kind, body=None, press="b4"):
        bus = self.app.bus
        after = bus.last_id
        ok, msg = self.app.ops.start(kind, body or {})
        self.assertTrue(ok, msg)
        if press:
            ev = bus.wait_for(lambda e: e["type"] == "op" and e["data"]["state"] == "device", 5, after)
            self.assertIsNotNone(ev, "op did not reach the device")
            self.app.board.press(press)
        ev = bus.wait_for(lambda e: e["type"] == "op" and e["data"]["state"] in ("done", "failed"), 5, after)
        self.assertIsNotNone(ev)
        return ev["data"]

    def titles(self):
        return [e["title"] for e in self.app.ops.entries]

    def test_vault_flow(self):
        r = self.op("refresh", press=None)
        self.assertEqual(r["state"], "failed")                     # no session yet
        self.assertIn("allow the app", r["message"])
        self.assertEqual(self.op("session", press="b1")["state"], "failed")
        self.assertEqual(self.op("session")["state"], "done")
        self.assertIn("Northwind Bank", self.titles())
        nw = next(e for e in self.app.ops.entries if e["title"] == "Northwind Bank")
        self.assertEqual(nw["site"], "northwind-bank.localhost")
        self.assertEqual(nw["user"], "demo.user")
        self.assertTrue(nw["password"])
        self.assertIsNotNone(nw["totp"])
        kt = self.app.devices.known_titles             # password entries only (the demo vault may grow)
        self.assertTrue({"Northwind Bank", "DevHub"} <= set(kt), kt)
        self.assertFalse({"Personal", "Work"} & set(kt), kt)

        r = self.op("put", {"title": "Shop", "user": "me", "site": "shop.localhost", "generate_password": True})
        self.assertEqual(r["state"], "done", r)
        shop = next(e for e in self.app.ops.entries if e["title"] == "Shop")
        self.assertTrue(shop["password"])
        self.assertEqual(shop["site"], "shop.localhost")
        self.assertGreater(shop.get("changed", 0), 1_700_000_000)          # the device stamps a new password
        self.assertEqual(self.op("put", {"id": shop["id"], "title": "Shop 2"}, press="b1")["state"], "failed")
        self.assertEqual(self.op("put", {"id": shop["id"], "title": "Shop 2"})["state"], "done")
        self.assertIn("Shop 2", self.titles())
        self.assertEqual(self.op("put", {"id": shop["id"], "pinned": True})["state"], "done")     # pin, then unpin
        self.assertIs(next(e for e in self.app.ops.entries if e["id"] == shop["id"]).get("pinned"), True)
        self.assertEqual(self.op("put", {"id": shop["id"], "pinned": False})["state"], "done")
        self.assertNotIn("pinned", next(e for e in self.app.ops.entries if e["id"] == shop["id"]))
        secret_note = "door code 4711, never echoed"                 # notes are write-only for the app
        self.assertEqual(self.op("put", {"id": shop["id"], "note": secret_note})["state"], "done")
        self.assertIs(next(e for e in self.app.ops.entries if e["id"] == shop["id"])["has_note"], True)
        r = self.op("put", {"type": "note", "title": "Wifi", "note": "network demo, key on the router"})
        self.assertEqual(r["state"], "done", r)
        wifi = next(e for e in self.app.ops.entries if e["title"] == "Wifi")
        self.assertEqual((wifi["type"], wifi["has_note"]), ("note", True))
        self.assertEqual(self.op("put", {"id": shop["id"], "remove_note": True})["state"], "done")
        self.assertIs(next(e for e in self.app.ops.entries if e["id"] == shop["id"])["has_note"], False)
        self.assertFalse(self.app.ops.start("put", {"type": "note", "title": "Empty"})[0])
        self.assertFalse(self.app.ops.start("put", {"id": shop["id"], "note": "x" * 161})[0])
        self.assertNotIn(secret_note, json.dumps(self.app.snapshot()) + json.dumps(self.app.bus.since(0)))
        card = "4111111111111111"                                   # published test number
        demo = next((e for e in self.app.ops.entries if e["type"] == "card"), None)   # demo vault "Test Visa"
        if demo:
            self.assertEqual((demo["last4"], demo["card_expiry"]), ("1111", "12/29"))
        r = self.op("put", {"type": "card", "title": "Shop Visa", "holder": "A Person", "card_number": card,
                            "card_expiry": "12/29"})
        self.assertEqual(r["state"], "done", r)
        visa = next(e for e in self.app.ops.entries if e["title"] == "Shop Visa")
        self.assertEqual((visa["type"], visa["last4"], visa["card_expiry"], visa["holder"]),
                         ("card", "1111", "12/29", "A Person"))
        self.assertEqual(self.op("put", {"id": visa["id"], "card": True, "card_number": "5555 5555 5555 4444"})["state"], "done")
        self.assertEqual(next(e for e in self.app.ops.entries if e["id"] == visa["id"])["last4"], "4444")
        dump = json.dumps(self.app.snapshot()) + json.dumps(self.app.bus.since(0))
        self.assertNotIn(card, dump)
        self.assertNotIn("5555555555554444", dump)
        self.assertNotIn("Shop Visa", self.app.devices.known_titles)
        with self.assertRaises(Exception):                         # never changes to / from a card
            self.app.board.store.put(visa["id"], 1, [(1, b"x")])
        self.assertEqual(self.op("delete", {"id": visa["id"]})["state"], "done")
        self.assertEqual(self.op("put", {"id": shop["id"], "expires": 1893456000})["state"], "done")   # expiry date
        self.assertEqual(next(e for e in self.app.ops.entries if e["id"] == shop["id"])["expires"], 1893456000)
        with self.assertRaises(Exception):                         # mock vault: 4 bytes or nothing
            self.app.board.store.put(shop["id"], 0, [(T_EXPIRES, b"\x01\x02")])
        self.assertEqual(self.op("put", {"id": shop["id"], "expires": 0})["state"], "done")
        self.assertNotIn("expires", next(e for e in self.app.ops.entries if e["id"] == shop["id"]))

        self.assertEqual(self.op("totp", {"id": shop["id"], "uri": URI})["state"], "done")
        shop = next(e for e in self.app.ops.entries if e["title"] == "Shop 2")
        self.assertIsNotNone(shop["totp"])
        self.assertEqual(self.op("totp", {"uri": URI, "site": "northwind-bank.localhost"})["state"], "done")
        self.assertIn("Northwind Bank", self.titles())

        self.assertEqual(self.op("delete", {"id": shop["id"]})["state"], "done")
        self.assertNotIn("Shop 2", self.titles())

        r = self.op("put", {"type": "identity", "title": "Travel", "profile": "personal", "city": "Exampleton"})
        self.assertEqual(r["state"], "done")
        tr = next(e for e in self.app.ops.entries if e["title"] == "Travel")
        self.assertEqual((tr["type"], tr["profile"], tr["city"]), ("identity", "personal", "Exampleton"))

        dump = json.dumps(self.app.bus.since(0)) + json.dumps(self.app.snapshot())
        self.assertNotIn(SECRET, dump)
        self.assertNotIn("otpauth", dump)

        self.assertEqual(self.op("lock", press=None)["state"], "done")
        self.assertEqual(self.app.ops.entries, [])
        self.assertEqual(self.op("session", press=None)["state"], "failed")      # locked
        self.app.board.unlock()

    def test_demo_vault(self):
        self.assertEqual(self.op("session")["state"], "done")
        dev = next(e for e in self.app.ops.entries if e["title"] == "DevHub")
        self.assertEqual(self.op("delete", {"id": dev["id"]})["state"], "done")
        r = self.op("demo")                                  # one new entry -> one confirmation
        self.assertEqual(r["state"], "done", r)
        self.assertIn("1 added", r["message"])
        self.assertIn("DevHub", self.titles())
        self.assertTrue(next(e for e in self.app.ops.entries if e["title"] == "DevHub")["password"])

    def test_backup_and_restore(self):
        from inkvault_app.ops import backup_dir
        from inkvault_app.vault import backup_split
        self.assertEqual(self.op("session")["state"], "done")
        r = self.op("backup")
        self.assertEqual(r["state"], "done", r)
        names = [b["name"] for b in self.app.ops.state()["backups"]]
        self.assertEqual(len(names), 1)
        path = os.path.join(backup_dir(), names[0])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path, "rb") as f:
            hdr, recs = backup_split(f.read())
        n = len(self.app.ops.entries)
        victim = self.app.ops.entries[0]
        self.assertEqual(self.op("delete", {"id": victim["id"]})["state"], "done")
        self.assertEqual(self.op("restore", {"name": names[0]}, press="b1")["state"], "failed")
        self.assertEqual(len(self.app.ops.entries), n - 1)
        r = self.op("restore", {"name": names[0]})
        self.assertEqual(r["state"], "done", r)
        self.assertEqual(len(self.app.ops.entries), n)
        self.assertIn(victim["title"], self.titles())
        self.assertEqual(self.op("delete", {"id": next(e for e in self.app.ops.entries
                                                       if e["title"] == victim["title"])["id"]})["state"], "done")
        r = self.op("restore", {"name": names[0], "merge": True})      # adds the deleted one, deletes nothing
        self.assertEqual(r["state"], "done", r)
        self.assertIn("Merged: 1 new entry added", r["message"])
        self.assertEqual(len(self.app.ops.entries), n)
        self.assertIn(victim["title"], self.titles())
        st = self.app.ops.state()["backups"][0]
        if st.get("settings"):                                          # settings saved next to the backup
            with open(path + ".settings.json") as f:
                saved = json.load(f)["settings"]
            self.assertEqual(os.stat(path + ".settings.json").st_mode & 0o777, 0o600)
            self.assertNotIn("usb_lock", [k for k, v in saved.items() if v is False])
            other = "dark" if saved.get("theme") == "light" else "light"
            self.assertEqual(self.op("setting", {"name": "theme", "value": other})["state"], "done")
            r = self.op("settings_restore", {"name": names[0]})
            self.assertEqual(r["state"], "done", r)
            self.assertIn("theme", r["message"])
            self.assertEqual(self.app.ops.device_settings["theme"], saved["theme"])
            r = self.op("settings_restore", {"name": names[0]}, press=None)     # nothing differs: no question
            self.assertIn("already", r["message"])
        self.assertFalse(self.app.ops.start("settings_restore", {"name": "../x"})[0])
        r = self.op("restore", {"name": names[0], "merge": True})      # all there: nothing added
        self.assertIn("Merged: 0 new entries", r["message"])
        self.assertEqual(len(self.app.ops.entries), n)
        for bad in ("../x.pbbak", "inkvault-backup-1.pbbak", ""):
            self.assertFalse(self.app.ops.start("restore", {"name": bad})[0], bad)
        for blob in (b"", b"IVB1" + bytes(56), b"XXXX" + bytes(100), hdr + recs[0][:-1]):
            with self.assertRaises(VaultError):
                backup_split(blob)

    def test_device_settings(self):
        from inkvault_agent.link import MockDevice
        r = self.op("settings", press=None)
        if not hasattr(MockDevice, "settings"):            # older link library: a clear message, no crash
            self.assertEqual(r["state"], "failed")
            self.assertIn("cannot read device settings", r["message"])
            self.skipTest("link library without settings()")
        self.assertEqual(r["state"], "done", r)
        ds = self.app.ops.device_settings
        self.assertIn("autolock_s", ds)
        new = 300 if ds["autolock_s"] != 300 else 600
        self.assertEqual(self.op("setting", {"name": "autolock_s", "value": new}, press="b1")["state"], "failed")
        self.assertEqual(self.op("setting", {"name": "autolock_s", "value": new})["state"], "done")
        self.assertEqual(self.app.ops.device_settings["autolock_s"], new)
        self.assertEqual(self.op("setting", {"name": "leds", "value": False})["state"], "done")
        if ds.get("host_info") is not None:                 # idle-screen host info device switch
            self.assertEqual(self.op("setting", {"name": "host_info", "value": False})["state"], "done")
            self.assertIs(self.app.ops.device_settings["host_info"], False)
        if ds.get("theme") is not None:                     # list order and theme (firmware 0.15)
            self.assertEqual(self.op("setting", {"name": "theme", "value": "dark"})["state"], "done")
            self.assertEqual(self.app.ops.device_settings["theme"], "dark")
            self.assertEqual(self.op("setting", {"name": "list_order", "value": "az"})["state"], "done")
            self.assertEqual(self.app.ops.device_settings["list_order"], "az")
            self.assertFalse(self.app.ops.start("setting", {"name": "theme", "value": "blue"})[0])
            self.assertFalse(self.app.ops.start("setting", {"name": "list_order", "value": True})[0])
        if ds.get("usb_lock") is not None:                  # USB lock: off is device-only
            self.assertFalse(self.app.ops.start("setting", {"name": "usb_lock", "value": False})[0])
            self.assertFalse(self.app.ops.start("setting", {"name": "usb_lock", "value": 1})[0])
        if "idle_s" in ds:                                   # idle screen timeout (link with idle_s)
            self.assertEqual(self.op("setting", {"name": "idle_s", "value": 120})["state"], "done")
            self.assertEqual(self.app.ops.device_settings["idle_s"], 120)
            self.assertFalse(self.app.ops.start("setting", {"name": "idle_s", "value": 45})[0])
        for bad in ({"name": "pin", "value": 1234}, {"name": "autolock_s", "value": 45},
                    {"name": "autolock_s", "value": "300"}, {"name": "leds", "value": 1},
                    {"name": "tz_min", "value": 7}, {"name": "wipe", "value": True}):
            ok, msg = self.app.ops.start("setting", bad)
            self.assertFalse(ok, bad)
        self.assertIsNone(self.app.ops.current)

    def test_bad_input_never_reaches_the_device(self):
        ok, msg = self.app.ops.start("put", {"title": "x", "password": "p"})
        self.assertFalse(ok)
        ok, msg = self.app.ops.start("totp", {"uri": "otpauth://totp/x?secret=!!"})
        self.assertFalse(ok)
        self.assertIsNone(self.app.ops.current)

    def test_pair(self):
        after = self.app.bus.last_id
        r = self.op("pair")
        self.assertEqual(r["state"], "done", r)
        ev = self.app.bus.wait_for(lambda e: e["type"] == "op" and e["data"].get("sas"), 1, after)
        self.assertRegex(ev["data"]["sas"], r"^\d{6}$")
        self.assertTrue(self.app.board.store.paired)


if __name__ == "__main__":
    unittest.main()
