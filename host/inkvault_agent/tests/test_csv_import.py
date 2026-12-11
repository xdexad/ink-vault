"""CSV import (inkvault_agent.link.csv_import): format detection, row rules and the import flow with one
confirmation per 250 entries. Synthetic data only."""
import unittest

from inkvault_agent.link import LinkError, csv_import, wire

CHROME = """name,url,username,password,note
DevHub,https://devhub.example/login,demo.dev,Demo-DevHub-2958,
Mail,https://mail.example,alice,Pw-Alice-1,first account
Mail,https://mail.example,bob,Pw-Bob-2,
Umlaut,https://u.example,anna,päss,
"""

FIREFOX = """"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"
"https://www.shop.example","sam","Shop-Pw-9",,"https://www.shop.example","{1}","1","2","3"
"https://nopw.example","sam","",,"","{2}","1","2","3"
"""

BITWARDEN = """folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
,1,login,Northwind Bank,,,0,https://northwind.example,demo.user,Demo-Northwind-7341,otpauth://totp/NW:demo?secret=JBSWY3DPEHPK3PXP&issuer=NW
,,note,Wifi,the code,,0,,,,
,,card,Visa,,,0,,,,
,,login,Bad TOTP,,,0,https://bad.example,x,y,otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP
"""

KEEPASS = """"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"
"Root","Build server","deploy","Ssh-Pass-1","ssh://build.example","","","0","",""
"Root/Recycle Bin","Old","old","Old-1","https://old.example","","","0","",""
"""


class FakeDevice:
    """Enough of Device for import_entries: session, entries, import_begin, put."""

    def __init__(self, titles=(), supports_import=True):
        self.titles = list(titles)
        self.supports_import = supports_import
        self.grant = 0
        self.confirmations = 0
        self.puts = []

    def session(self, on_pending=None):
        pass

    def entries(self):
        return [(i + 1, 1, 0, t) for i, t in enumerate(self.titles)]

    def import_begin(self, count, on_pending=None):
        if not self.supports_import:
            return False
        self.confirmations += 1
        self.grant = count
        return True

    def put(self, eid, etype, fields, on_pending=None):
        if self.grant > 0:
            self.grant -= 1
        else:
            self.confirmations += 1
        title = dict(fields)[1].decode()
        self.titles.append(title)
        self.puts.append((etype, fields))
        return len(self.titles)

ONEPASSWORD = """Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes
Keystone,https://keystone.example,demo.user,Ks-Pass-31,otpauth://totp/K:d?secret=JBSWY3DPEHPK3PXP,false,false,,
Old shop,https://old.example,demo.user,Old-Pass-2,,false,true,,
"""

PROTON = """type,name,url,email,username,password,note,totp,createTime,modifyTime,vault
login,Mailwick,https://mailwick.example,demo@mailwick.example,,Mw-Pass-77,,JBSWY3DPEHPK3PXP,1,2,Personal
alias,Alias,,a1@alias.example,,,,,1,2,Personal
note,Wifi,,,,,the code,,1,2,Personal
"""

DASHLANE = """username,username2,username3,title,password,note,url,category,otpSecret
,demo@dash.example,,Dash,Da-Pass-5,,https://dash.example,,JBSWY3DPEHPK3PXP
"""

LASTPASS = """url,username,password,totp,extra,name,grouping,fav
https://termwell.example,demo,Tw-Pass-8,,a note,Termwell,Work,0
http://sn,,,,the note,Secure note,Notes,0
"""


class TestParse(unittest.TestCase):
    def test_1password_archived_skipped(self):
        fmt, entries, skipped = csv_import.parse(ONEPASSWORD)
        self.assertEqual(fmt, "1password")
        self.assertEqual([e["title"] for e in entries], ["Keystone"])
        self.assertEqual(entries[0]["totp"]["secret"], "JBSWY3DPEHPK3PXP")
        self.assertEqual(skipped[0][2], "archived")

    def test_protonpass_logins_and_email(self):
        fmt, entries, skipped = csv_import.parse(PROTON)
        self.assertEqual(fmt, "protonpass")
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["user"], "demo@mailwick.example")
        self.assertEqual(entries[0]["totp"]["secret"], "JBSWY3DPEHPK3PXP")
        self.assertEqual(entries[1], {"type": "note", "title": "Wifi", "notes": "the code"})
        self.assertEqual([r for _, _, r in skipped], ["not a login (alias)"])

    def test_dashlane_and_lastpass(self):
        fmt, entries, _ = csv_import.parse(DASHLANE)
        self.assertEqual(fmt, "dashlane")
        self.assertEqual((entries[0]["title"], entries[0]["user"]), ("Dash", "demo@dash.example"))
        self.assertIn("totp", entries[0])
        fmt, entries, skipped = csv_import.parse(LASTPASS)
        self.assertEqual(fmt, "lastpass")
        self.assertEqual((entries[0]["title"], entries[0]["notes"]), ("Termwell", "a note"))
        self.assertEqual(entries[1], {"type": "note", "title": "Secure note", "notes": "the note"})   # http://sn
        _, entries, _ = csv_import.parse('url,username,password,totp,extra,name,grouping,fav\r\n'
                                         'http://sn,,,,"line one\r\nline two",Multi,Notes,0\r\n')
        self.assertEqual(entries[0]["notes"], "line one\nline two")         # as the device wraps lines
        self.assertEqual(skipped, [])

    def test_chrome(self):
        fmt, entries, skipped = csv_import.parse(CHROME)
        self.assertEqual(fmt, "chrome")
        self.assertEqual([e["title"] for e in entries], ["DevHub", "Mail", "Mail"])
        self.assertEqual(entries[1]["notes"], "first account")
        self.assertEqual(len(skipped), 1)
        self.assertIn("ASCII", skipped[0][2])

    def test_firefox_titles_from_host(self):
        fmt, entries, skipped = csv_import.parse(FIREFOX)
        self.assertEqual(fmt, "firefox")
        self.assertEqual(entries[0]["title"], "shop.example")
        self.assertEqual(skipped[0][2], "no password")

    def test_bitwarden_totp_and_types(self):
        fmt, entries, skipped = csv_import.parse(BITWARDEN)
        self.assertEqual(fmt, "bitwarden")
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["totp"]["secret"], "JBSWY3DPEHPK3PXP")
        self.assertIs(entries[0].get("pinned"), True)                    # favorite -> pinned
        self.assertEqual(entries[1], {"type": "note", "title": "Wifi", "notes": "the code"})   # secure note
        etype, fields = csv_import.put_spec(entries[1])
        self.assertEqual((etype, dict(fields)), (3, {1: b"Wifi", 5: b"the code"}))
        self.assertIn((14, b"\x01"), csv_import.put_spec(entries[0])[1])
        self.assertNotIn((14, b"\x01"), csv_import.put_spec(entries[0], pin=False)[1])
        reasons = " ".join(r for _, _, r in skipped)
        self.assertIn("not a login", reasons)
        self.assertIn("HOTP", reasons)

    def test_keepassxc_recycle_bin(self):
        fmt, entries, skipped = csv_import.parse(KEEPASS)
        self.assertEqual(fmt, "keepassxc")
        self.assertEqual([e["title"] for e in entries], ["Build server"])
        self.assertEqual(skipped[0][2], "in the recycle bin")

    def test_bom_and_generic(self):
        fmt, entries, _ = csv_import.parse("﻿Website,Login,Pass\nhttps://a.example,u,p1\n")
        self.assertEqual(fmt, "generic")
        self.assertEqual(entries[0]["title"], "a.example")

    def test_not_an_export(self):
        with self.assertRaises(csv_import.ImportError_):
            csv_import.parse("a,b,c\n1,2,3\n")

    def test_notes_cut_to_one_request(self):
        e = {"type": "password", "title": "T", "user": "u", "password": "p", "url": "https://t.example",
             "notes": "x" * 1000}
        etype, fields = csv_import.put_spec(e)
        size = 3 + sum(2 + len(v) for _, v in fields)
        self.assertLessEqual(size, 256 - csv_import.LINK_OVERHEAD)         # fits the encrypted link too
        self.assertEqual(dict(fields)[csv_import.NOTES_TAG][:3], b"xxx")
        self.assertIsNone(csv_import.put_spec(dict(e, url="https://" + "y" * 300)))


class TestImport(unittest.TestCase):
    def test_one_confirmation_and_duplicates(self):
        _, entries, _ = csv_import.parse(CHROME)
        dev = FakeDevice(titles=["DevHub"])
        added, dup = csv_import.import_entries(dev, entries, out=lambda *_: None)
        self.assertEqual(added, 2)
        self.assertEqual(dev.confirmations, 1)
        self.assertEqual(dev.titles[1:], ["Mail (alice)", "Mail (bob)"])
        self.assertEqual(dup, ["DevHub"])
        again, _ = csv_import.import_entries(dev, entries, out=lambda *_: None)
        self.assertEqual(again, 0)

    def test_old_firmware_confirms_each(self):
        _, entries, _ = csv_import.parse(CHROME)
        dev = FakeDevice(supports_import=False)
        added, _ = csv_import.import_entries(dev, entries, out=lambda *_: None)
        self.assertEqual(added, 3)
        self.assertEqual(dev.confirmations, 3)

    def test_chunks_of_250(self):
        rows = "".join("Site %d,https://s%d.example,u,p%d\n" % (i, i, i) for i in range(260))
        _, entries, _ = csv_import.parse("name,url,username,password\n" + rows)
        dev = FakeDevice()
        added, _ = csv_import.import_entries(dev, entries, out=lambda *_: None)
        self.assertEqual(added, 260)
        self.assertEqual(dev.confirmations, 2)

    def test_dry_run_changes_nothing(self):
        _, entries, _ = csv_import.parse(CHROME)
        dev = FakeDevice()
        added, _ = csv_import.import_entries(dev, entries, out=lambda *_: None, dry_run=True)
        self.assertEqual((added, dev.puts, dev.confirmations), (0, [], 0))

    def test_locked_stops(self):
        _, entries, _ = csv_import.parse(CHROME)
        dev = FakeDevice()

        def locked(*a, **k):
            raise LinkError("vault locked", wire.LOCKED)
        dev.put = locked
        added, _ = csv_import.import_entries(dev, entries, out=lambda *_: None)
        self.assertEqual(added, 0)


if __name__ == "__main__":
    unittest.main()
