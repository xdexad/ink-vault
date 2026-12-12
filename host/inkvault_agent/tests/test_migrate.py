"""Moving in and out: long notes (APPEND), SSH keys from a directory, encrypted backup files opened with the
words, exports for browsers / Bitwarden / KeePassXC / text / JSON. Synthetic data and throw-away keys only."""
import base64
import csv
import hashlib
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest

from inkvault_agent.link import LinkError, backupfile, csv_import, export, ssh_keys, wire

WORDS = "acorn bakery cactus dancer eagle fabric"


def tlv(tag, v):
    return bytes([tag]) + struct.pack("<H", len(v)) + v


def make_backup(entries, words=WORDS, iterations=1000):
    """A backup file as the device writes it (firmware/BACKUP_FORMAT.md). entries: [(id, type, [(tag, bytes)])]."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, prefix = os.urandom(16), os.urandom(8)
    hdr = bytearray(60)
    hdr[0:6] = b"IVB1" + bytes([1, 1])
    struct.pack_into("<I", hdr, 8, iterations)
    hdr[12:28] = salt
    hdr[28:36] = prefix
    struct.pack_into("<IHBB", hdr, 36, 1800000000, len(entries), 1, 3)
    key = hashlib.pbkdf2_hmac("sha256", words.encode(), salt, iterations, 32)
    gcm = AESGCM(key)
    hdr[44:60] = gcm.encrypt(prefix + b"\xff" * 4, b"", bytes(hdr[:44]))
    stream = b""
    for eid, etype, fields in entries:
        body = b"".join(tlv(t, v) for t, v in fields)
        stream += struct.pack("<HBH", eid, etype, len(body)) + body
    chunks = [stream[i:i + 192] for i in range(0, len(stream), 192)] or [b""]
    out = bytes(hdr)
    for i, c in enumerate(chunks):
        flags = 1 if i == len(chunks) - 1 else 0
        aad = bytes(hdr[:44]) + struct.pack("<IBB", i, flags, len(c))
        out += bytes([flags, len(c)]) + gcm.encrypt(prefix + struct.pack(">I", i), c, aad)
    return out


class NotesDevice:
    """Device stand-in that keeps the fields and grows notes like the firmware (APPEND only to the entry made
    last, NOTES_MAX at most)."""

    def __init__(self, long_notes=True):
        self.items, self.fresh, self.long = {}, 0, long_notes
        self.confirmations, self.grant = 0, 0

    def session(self, on_pending=None):
        pass

    def info(self):
        return {"firmware": "1.3.0", "protocol": 6 if self.long else 5}

    def long_notes(self):
        return self.long

    def entries(self):
        return [(i, it["type"], 0, it[1].decode()) for i, it in self.items.items()]

    def import_begin(self, count, on_pending=None):
        self.confirmations += 1
        self.grant = count
        return True

    def put(self, eid, etype, fields, on_pending=None):
        if len(struct.pack("<HB", 0, 0) + b"".join(bytes([t, len(v)]) + v for t, v in fields)) > 256 - 21:
            raise LinkError("too long", 2)
        if self.grant:
            self.grant -= 1
        else:
            self.confirmations += 1
        eid = len(self.items) + 1
        self.items[eid] = dict(fields, type=etype)
        self.fresh = eid
        return eid

    def append(self, eid, tag, data):
        if eid != self.fresh or tag != 5:
            raise LinkError("denied", 4)
        for i in range(0, len(data), wire.APPEND_CHUNK):
            piece = data[i:i + wire.APPEND_CHUNK]
            if len(self.items[eid].get(5, b"")) + len(piece) > wire.NOTES_MAX:
                raise LinkError("bad value", 5)
            self.items[eid][5] = self.items[eid].get(5, b"") + piece

    def as_backup(self):
        return [(eid, it["type"], [(t, v) for t, v in it.items() if t != "type"]) for eid, it in self.items.items()]


class LongNotes(unittest.TestCase):
    def test_long_note_goes_in_pieces(self):
        dev = NotesDevice()
        text = "".join("line %04d of a long note\n" % i for i in range(120))      # 3000 bytes
        added, _ = csv_import.import_entries(dev, [{"type": "note", "title": "Long", "notes": text}],
                                             out=lambda *_: None)
        self.assertEqual(added, 1)
        self.assertEqual(dev.items[1][5].decode(), text)

    def test_cut_on_old_firmware_and_at_the_limit(self):
        dev = NotesDevice(long_notes=False)
        csv_import.import_entries(dev, [{"type": "note", "title": "Long", "notes": "x" * 3000}], out=lambda *_: None)
        self.assertLess(len(dev.items[1][5]), 256)
        dev = NotesDevice()
        csv_import.import_entries(dev, [{"type": "note", "title": "Huge", "notes": "é" * 4000}], out=lambda *_: None)
        self.assertLessEqual(len(dev.items[1][5]), wire.NOTES_MAX)
        dev.items[1][5].decode("utf-8")                                              # never half a character

    def test_mock_vault_append_rules(self):
        from inkvault_app.vault import MockVault
        v = MockVault([], confirm=lambda lines: True, screen=lambda lines: None)
        v.session()
        a = v.put(0, wire.ENTRY_NOTE, [(1, b"A"), (5, b"x")])
        b = v.put(0, wire.ENTRY_NOTE, [(1, b"B"), (5, b"y")])
        v.append(b, 5, b"z" * 1000)
        with self.assertRaises(LinkError):
            v.append(a, 5, b"z")                     # not the entry made last
        with self.assertRaises(LinkError):
            v.append(b, 5, b"z" * wire.NOTES_MAX)    # over the limit


class BackupFiles(unittest.TestCase):
    ENTRIES = [
        (3, 1, [(1, b"DevHub"), (2, b"demo.dev"), (3, b"Demo-DevHub-2958"), (4, b"https://devhub.example"),
                (5, b"two lines\nof notes"), (7, base64.b32decode("JBSWY3DPEHPK3PXP")), (8, b"\x06"),
                (9, struct.pack("<H", 30)), (10, b"\x00"), (14, b"\x01"), (15, struct.pack("<I", 1700000000))]),
        (4, 1, [(1, b"build-01 SSH"), (2, b"deploy"), (3, b"Demo-SSH-Pass"), (4, b"app:ssh:build-01.example")]),
        (5, 3, [(1, b"Wifi"), (5, b"code 1234")]),
        (6, 5, [(1, b"Personal"), (32, b"Jane"), (33, b"Tester"), (40, b"jane@example.org"), (43, b"\x01")]),
        (7, 6, [(1, b"Visa"), (44, b"JANE TESTER"), (45, b"4111111111111111"), (46, b"12/29")]),
        (8, 4, [(1, b"PIV key"), (5, b"never exported")]),
    ]

    def setUp(self):
        self.blob = make_backup(self.ENTRIES)

    def test_decrypt_with_the_words(self):
        info, entries = backupfile.decrypt(self.blob, "  ACORN bakery cactus dancer eagle fabric\n")
        self.assertEqual(info["entries"], 6)
        self.assertEqual([e["title"] for e in entries], ["DevHub", "build-01 SSH", "Wifi", "Personal", "Visa"])
        dh = entries[0]
        self.assertEqual((dh["user"], dh["password"], dh["notes"], dh["pinned"], dh["password_set"]),
                         ("demo.dev", "Demo-DevHub-2958", "two lines\nof notes", True, 1700000000))
        self.assertEqual(dh["totp"], {"secret": "JBSWY3DPEHPK3PXP", "digits": 6, "period": 30, "algorithm": "SHA1"})
        self.assertEqual((entries[3]["given_name"], entries[3]["profile"]), ("Jane", "personal"))
        self.assertEqual((entries[4]["number"], entries[4]["expiry"]), ("4111111111111111", "12/29"))

    def test_wrong_words_and_damage(self):
        with self.assertRaisesRegex(LinkError, "do not open"):
            backupfile.decrypt(self.blob, "acorn bakery cactus dancer eagle eagle")
        with self.assertRaises(LinkError):
            backupfile.decrypt(self.blob, "only five words here now")
        bad = bytearray(self.blob)
        bad[100] ^= 1
        with self.assertRaisesRegex(LinkError, "damaged"):
            backupfile.decrypt(bytes(bad), WORDS)
        with self.assertRaises(LinkError):
            backupfile.decrypt(self.blob[:-5], WORDS)

    def test_exports_import_back(self):
        _, entries = backupfile.decrypt(self.blob, WORDS)
        text, skipped = export.render(entries, "browser")
        self.assertIn("build-01 SSH", skipped)                 # not a web login
        fmt, rows, _ = csv_import.parse(text)
        self.assertEqual(fmt, "chrome")
        self.assertEqual([(r["title"], r["password"]) for r in rows], [("DevHub", "Demo-DevHub-2958")])
        text, _ = export.render(entries, "bitwarden")
        fmt, rows, _ = csv_import.parse(text)
        self.assertEqual(fmt, "bitwarden")
        nw = [r for r in rows if r["title"] == "DevHub"][0]
        self.assertEqual((nw["totp"]["secret"], nw.get("pinned")), ("JBSWY3DPEHPK3PXP", True))
        self.assertIn("Wifi", [r["title"] for r in rows])
        text, _ = export.render(entries, "keepassxc")
        fmt, rows, _ = csv_import.parse(text)
        self.assertEqual(fmt, "keepassxc")
        self.assertIn(("build-01 SSH", "Demo-SSH-Pass"), [(r["title"], r["password"]) for r in rows])
        text, _ = export.render(entries, "txt")
        self.assertIn("4111111111111111", text)
        self.assertIn("JBSWY3DPEHPK3PXP", text)
        text, _ = export.render(entries, "json")
        doc = json.loads(text)
        self.assertEqual(len(doc["entries"]), 5)
        self.assertNotIn("id", doc["entries"][0])

    def test_json_export_loads_back(self):
        from inkvault_agent.link import vault_loader
        _, entries = backupfile.decrypt(self.blob, WORDS)
        entries[2]["notes"] = "n" * 3000                     # a long note too
        text, _ = export.render(entries, "json")
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "v.json")
            open(p, "w").write(text)
            dev = NotesDevice()
            added = vault_loader.load(dev, p, out=lambda *_: None)
        finally:
            shutil.rmtree(d)
        self.assertEqual(added, 5)
        back = make_backup(dev.as_backup())
        _, again = backupfile.decrypt(back, WORDS)
        strip = lambda e: {k: v for k, v in e.items() if k not in ("id", "password_set")}   # noqa: E731
        self.assertEqual([strip(e) for e in again], [strip(e) for e in entries])

    def test_write_private(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "out.csv")
            export.write_private(p, "secret")
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                export.write_private(p, "again")
            export.write_private(p, "again", force=True)
            self.assertEqual(open(p).read(), "again")
        finally:
            shutil.rmtree(d)


@unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
class SshKeys(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.ssh = os.path.join(self.d, "ssh")
        os.mkdir(self.ssh, 0o700)

        def gen(name, *args):
            subprocess.run(["ssh-keygen", "-q", "-f", os.path.join(self.ssh, name), "-C", "test@" + name] + list(args),
                           check=True, stdin=subprocess.DEVNULL)
        gen("id_ed25519", "-t", "ed25519", "-N", "")
        gen("id_rsa", "-t", "rsa", "-b", "4096", "-N", "")
        gen("id_ecdsa_pass", "-t", "ecdsa", "-b", "256", "-N", "Test-Passphrase-1")
        gen("legacy_pem", "-t", "rsa", "-b", "2048", "-N", "", "-m", "PEM")
        os.remove(os.path.join(self.ssh, "legacy_pem.pub"))
        for n in ("known_hosts", "config"):
            open(os.path.join(self.ssh, n), "w").write("not a key\n")

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_scan(self):
        keys = {k["file"]: k for k in ssh_keys.scan(self.ssh)}
        self.assertEqual(sorted(keys), ["id_ecdsa_pass", "id_ed25519", "id_rsa", "legacy_pem"])
        self.assertEqual((keys["id_ed25519"]["kind"], keys["id_ed25519"]["encrypted"]), ("ssh-ed25519", False))
        self.assertEqual(keys["id_ed25519"]["comment"], "test@id_ed25519")
        self.assertTrue(keys["id_ecdsa_pass"]["encrypted"])
        self.assertTrue(keys["id_ecdsa_pass"]["pub"].startswith("ecdsa-sha2-nistp256 "))
        fp = subprocess.run(["ssh-keygen", "-l", "-f", os.path.join(self.ssh, "id_rsa.pub")], capture_output=True,
                            text=True).stdout.split()[1]
        self.assertEqual(keys["id_rsa"]["fingerprint"], fp)
        self.assertEqual(keys["legacy_pem"]["kind"], "rsa")

    def test_round_trip_through_the_device_and_a_backup(self):
        dev = NotesDevice()
        added, _ = ssh_keys.import_keys(dev, ssh_keys.scan(self.ssh), out=lambda *_: None)
        self.assertEqual((added, dev.confirmations), (4, 1))
        again, _ = ssh_keys.import_keys(dev, ssh_keys.scan(self.ssh), out=lambda *_: None)
        self.assertEqual(again, 0)
        _, entries = backupfile.decrypt(make_backup(dev.as_backup()), WORDS)
        out = os.path.join(self.d, "restored")
        written = ssh_keys.export_keys(entries, out, out=lambda *_: None)
        self.assertEqual(len(written), 4)
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)
        for name in ("id_ed25519", "id_rsa", "id_ecdsa_pass", "legacy_pem"):
            a = open(os.path.join(self.ssh, name)).read()
            b = open(os.path.join(out, name)).read()
            self.assertEqual(a.strip(), b.strip(), name)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, name)).st_mode), 0o600)
        pub = subprocess.run(["ssh-keygen", "-y", "-f", os.path.join(out, "id_ed25519")], capture_output=True,
                             text=True, check=True).stdout.split()[:2]
        self.assertEqual(pub, open(os.path.join(out, "id_ed25519.pub")).read().split()[:2])
        self.assertEqual(ssh_keys.export_keys(entries, out, out=lambda *_: None), [])     # never overwritten

    def test_old_firmware_refused(self):
        with self.assertRaisesRegex(LinkError, "long notes"):
            ssh_keys.import_keys(NotesDevice(long_notes=False), ssh_keys.scan(self.ssh), out=lambda *_: None)


class Cli(unittest.TestCase):
    def test_export_from_the_command_line(self):
        from inkvault_agent.link.__main__ import main
        d = tempfile.mkdtemp()
        try:
            f = os.path.join(d, "b.ivb")
            open(f, "wb").write(make_backup(BackupFiles.ENTRIES))
            import sys
            old = sys.stdin
            try:
                sys.stdin = io.StringIO(WORDS + "\n")
                rc = main(["export", f, "--format", "browser", "-o", os.path.join(d, "out.csv"), "--words-stdin"])
            finally:
                sys.stdin = old
            self.assertEqual(rc, 0)
            rows = list(csv.reader(open(os.path.join(d, "out.csv"))))
            self.assertEqual(rows[0], ["name", "url", "username", "password", "note"])
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
