"""Signed firmware: fw_sign.py (signing tool) and fwupdate.py (host side of the bootloader's update mode).

The bootloader itself is tested on the board (host/e2e/hw_checks.py signed); here: the signature format
against the `cryptography` package, the manifest layout against the C header, damaged files, and the
line protocol against a model of firmware/bootloader/boot_update.c.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "firmware", "tools"))
sys.path.insert(0, os.path.join(ROOT, "host"))

import fw_sign  # noqa: E402
from inkvault_agent.link import fwupdate  # noqa: E402


def image(n=3 * 8192 + 1000, seed=b"x"):
    out = b""
    while len(out) < n:
        seed = hashlib.sha256(seed).digest()
        out += seed
    return out[:n]


class Signing(unittest.TestCase):
    def test_sign_verify_and_rfc6979(self):
        d = fw_sign.dev_key()
        pt = fw_sign.pub_of(d)
        self.assertTrue(fw_sign.on_curve(pt))
        h = hashlib.sha256(b"inkvault").digest()
        r, s = fw_sign.sign(d, h)
        self.assertEqual((r, s), fw_sign.sign(d, h))                   # deterministic
        self.assertLessEqual(s, fw_sign.N // 2)                         # low s
        self.assertTrue(fw_sign.verify(pt, h, r, s))
        self.assertFalse(fw_sign.verify(pt, h, r, (s + 1) % fw_sign.N))
        self.assertFalse(fw_sign.verify(pt, hashlib.sha256(b"other").digest(), r, s))

    def test_rfc6979_vector(self):
        # RFC 6979 A.2.5, P-256, SHA-256, message "sample"
        d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
        r, s = fw_sign.sign(d, hashlib.sha256(b"sample").digest())
        self.assertEqual(r, 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716)
        self.assertEqual(min(s, fw_sign.N - s),
                         min(0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
                             fw_sign.N - 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8))

    def test_against_cryptography(self):
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec, utils
        except ImportError:
            self.skipTest("cryptography not installed")
        d = fw_sign.dev_key()
        key = ec.derive_private_key(d, ec.SECP256R1())
        h = hashlib.sha256(b"cross").digest()
        r, s = fw_sign.sign(d, h)
        key.public_key().verify(utils.encode_dss_signature(r, s), h, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r2, s2 = utils.decode_dss_signature(key.sign(h, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
        self.assertTrue(fw_sign.verify(fw_sign.pub_of(d), h, r2, s2))
        tmp = tempfile.mkdtemp()
        try:
            p = os.path.join(tmp, "k.pem")
            with open(p, "w") as f:
                f.write(fw_sign.key_pem(d))
            self.assertEqual(fw_sign.load_key(p), ("priv", d))
            loaded = serialization.load_pem_private_key(open(p, "rb").read(), None)
            self.assertEqual(loaded.private_numbers().private_value, d)
            pk8 = os.path.join(tmp, "k8.pem")
            with open(pk8, "wb") as f:
                f.write(loaded.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
            self.assertEqual(fw_sign.load_key(pk8), ("priv", d))
            pub = os.path.join(tmp, "p.pem")
            with open(pub, "w") as f:
                f.write(fw_sign.pub_pem(fw_sign.pub_of(d)))
            self.assertEqual(fw_sign.load_key(pub), ("pub", fw_sign.pub_of(d)))
        finally:
            shutil.rmtree(tmp)

    def test_release_key_in_header(self):
        rel = fw_sign.load_key(os.path.join(ROOT, "firmware", "bootloader", "keys", "release.pub.pem"))[1]
        text = open(os.path.join(ROOT, "firmware", "bootloader", "boot_keys.h")).read()
        hexes = "".join(text.split("boot_key_release[65] = {", 1)[1].split("};", 1)[0].split())
        raw = bytes(int(x, 16) for x in hexes.replace("0x", " ").replace(",", " ").split())
        self.assertEqual(raw, fw_sign.pub_bytes(rel))


class Manifest(unittest.TestCase):
    def test_layout_matches_c_header(self):
        cc = shutil.which("cc") or shutil.which("gcc")
        if not cc:
            self.skipTest("no C compiler")
        tmp = tempfile.mkdtemp()
        try:
            src = os.path.join(tmp, "t.c")
            with open(src, "w") as f:
                f.write('#include <stdio.h>\n#include <stddef.h>\n#include "boot_image.h"\nint main(void){'
                        'printf("%zu %zu %zu %zu %zu %zu\\n", offsetof(iv_manifest_t, version_str),'
                        'offsetof(iv_manifest_t, key_id), offsetof(iv_manifest_t, git), '
                        'offsetof(iv_manifest_t, image_sha256), offsetof(iv_manifest_t, page_sha256), '
                        'offsetof(iv_manifest_t, sig_r)); return 0; }\n')
            exe = os.path.join(tmp, "t")
            subprocess.run([cc, "-I", os.path.join(ROOT, "firmware", "bootloader"), src, "-o", exe], check=True)
            got = [int(x) for x in subprocess.run([exe], capture_output=True, text=True).stdout.split()]
            self.assertEqual(got, [32, 48, 56, 64, 96, fw_sign.MAN_SIGNED])
        finally:
            shutil.rmtree(tmp)

    def test_bootloader_file(self):
        img = bytearray(b"\xa5" * 15190)                   # padded to 15200
        img[fw_sign.BOOT_INFO_OFS:fw_sign.BOOT_INFO_OFS + 8] = (fw_sign.BOOT_INFO_MAGIC.to_bytes(4, "little") +
                                                                 (4).to_bytes(4, "little"))
        man, img = fw_sign.make_boot_manifest(bytes(img), fw_sign.dev_key(), 4, git="abc1234", flags=fw_sign.FLAG_DEV)
        self.assertEqual(len(img), 15200)
        blob = man + img
        bad, m = fw_sign.check_file(blob, fw_sign.known_keys())
        self.assertEqual(bad, [])
        self.assertEqual((m["version_str"], m["load_addr"], m["flags"]), ("boot 4", fw_sign.BOOT_BASE,
                                                                          fw_sign.FLAG_BOOT | fw_sign.FLAG_DEV))
        with self.assertRaisesRegex(fwupdate.UpdateError, "boot-update"):
            fwupdate.parse(blob)                            # never sent to the bootloader's update mode
        with self.assertRaises(ValueError):
            fw_sign.make_boot_manifest(b"\0" * (fw_sign.BOOT_IMAGE_MAX + 16), fw_sign.dev_key(), 4)
        broken = bytearray(blob)
        broken[fw_sign.MAN_SIZE + 100] ^= 1
        self.assertTrue(fw_sign.check_file(bytes(broken), fw_sign.known_keys())[0])

    def test_file_checks(self):
        img = image()
        blob = fw_sign.make_manifest(img, fw_sign.dev_key(), "1.3.0", git="abc1234", flags=fw_sign.FLAG_DEV) + img
        bad, m = fw_sign.check_file(blob, fw_sign.known_keys())
        self.assertEqual(bad, [])
        self.assertEqual((m["version_str"], m["git"], m["key_name"]), ("1.3.0", "abc1234", "development"))
        p = fwupdate.parse(blob)
        self.assertTrue(p["dev"])
        self.assertEqual(p["version"], 1 << 24 | 3 << 16)
        broken = bytearray(blob)
        broken[fw_sign.MAN_SIZE + 2 * 8192 + 7] ^= 1
        with self.assertRaisesRegex(fwupdate.UpdateError, "hash"):
            fwupdate.parse(bytes(broken))
        self.assertTrue(fw_sign.check_file(bytes(broken), fw_sign.known_keys())[0])
        sig = bytearray(blob)
        sig[fw_sign.MAN_SIGNED + 3] ^= 1
        self.assertIn("bad signature", fw_sign.check_file(bytes(sig), fw_sign.known_keys())[0])
        with self.assertRaises(fwupdate.UpdateError):
            fwupdate.parse(b"\0" * 4096)
        with self.assertRaises(ValueError):
            fw_sign.make_manifest(b"\0" * (fw_sign.APP_MAX + 1), fw_sign.dev_key(), "1.0.0")
        with self.assertRaises(ValueError):
            fw_sign.make_manifest(b"\0" * 1000, fw_sign.dev_key(), "1.0.0")      # the bootloader takes >= 1024
        with self.assertRaises(ValueError):
            fw_sign.pack_version("1.256.0")                                         # would pack to 2.0.0

    def test_elf_and_hex(self):
        chunks = [(0x08000000, b"\x01\x02\x03"), (0x0800A000, bytes(range(40)))]
        text = fw_sign.ihex(chunks)
        lines = text.splitlines()
        self.assertEqual(lines[-1], ":00000001FF")
        for ln in lines:
            b = bytes.fromhex(ln[1:])
            self.assertEqual(sum(b) & 0xFF, 0)


class FakeBootloader:
    """Model of boot_update.c on a fake serial port."""

    def __init__(self, keys, installed=None, release=False, floor=None):
        self.keys, self.release, self.floor = keys, release, floor
        self.installed = installed
        self.out = b""
        self.inbuf = b""
        self.state = "line"
        self.total = self.got = 0
        self.data = b""
        self.writes = []

    # serial.Serial interface used by fwupdate.Bootloader
    def reset_input_buffer(self):
        pass

    def flush(self):
        pass

    def close(self):
        pass

    def readline(self):
        i = self.out.find(b"\n")
        if i < 0:
            return b""
        ln, self.out = self.out[:i + 1], self.out[i + 1:]
        return ln

    def _reply(self, s):
        self.out += s.encode() + b"\n"

    def write(self, b):
        self.inbuf += b
        while self.inbuf:
            if self.state == "line":
                i = self.inbuf.find(b"\n")
                if i < 0:
                    return
                ln, self.inbuf = self.inbuf[:i].decode(), self.inbuf[i + 1:]
                if ln == "INFO":
                    ids = ",".join(fw_sign.key_id(k).hex() for k in self.keys)
                    self._reply("IVBOOT 2 %s keys=%s slot=%d installed=%s floor=%s valid=%d key=0 uid=00" % (
                        "release" if self.release else "dev", ids, fw_sign.APP_MAX, self.installed or "none",
                        self.floor or "none", 1 if self.installed else 0))
                elif ln.startswith("WRITE "):
                    self.total, self.got, self.data, self.state = int(ln[6:]), 0, b"", "data"
                    self._reply("OK")
            else:
                take = min(len(self.inbuf), 1024 - len(self.data) % 1024 if len(self.data) % 1024 else 1024,
                           self.total - len(self.data))
                self.data += self.inbuf[:take]
                self.inbuf = self.inbuf[take:]
                if len(self.data) % 1024 == 0 or len(self.data) == self.total:
                    self._chunk()

    def _chunk(self):
        if len(self.data) >= fw_sign.MAN_SIZE and not self.writes:
            man = fw_sign.parse_manifest(self.data)
            known = [k for k in self.keys if fw_sign.key_id(k) == man["key_id"]]
            if not known:
                self.state = "line"
                return self._reply("ERR unknown signing key")
            if not fw_sign.verify(known[0], hashlib.sha256(self.data[:fw_sign.MAN_SIGNED]).digest(), man["r"], man["s"]):
                self.state = "line"
                return self._reply("ERR bad signature")
            self.writes.append("erase manifest")
        if len(self.data) < self.total:
            return self._reply("OK %d" % len(self.data))
        bad, m = fw_sign.check_file(self.data, {str(i): k for i, k in enumerate(self.keys)})
        self.state = "line"
        if bad:
            return self._reply("ERR " + bad[0])
        self.installed = m["version_str"]
        self._reply("DONE " + m["version_str"])


class Protocol(unittest.TestCase):
    def boot(self, fake):
        bl = fwupdate.Bootloader.__new__(fwupdate.Bootloader)
        bl.s = fake
        return bl

    def test_write_and_refusals(self):
        img = image(5 * 8192)
        dev = fw_sign.pub_of(fw_sign.dev_key())
        good = fw_sign.make_manifest(img, fw_sign.dev_key(), "1.3.0") + img
        fake = FakeBootloader([dev], installed="1.2.0")
        bl = self.boot(fake)
        info = bl.info()
        self.assertEqual((info["kind"], info["valid"], info["keys"]), ("dev", True, [fw_sign.key_id(dev).hex()]))
        seen = []
        self.assertEqual(bl.write(good, progress=lambda a, b: seen.append(a)), "1.3.0")
        self.assertEqual(seen[-1], len(good))
        other = fw_sign.make_manifest(img, 12345, "1.3.0") + img
        with self.assertRaisesRegex(fwupdate.UpdateError, "unknown signing key"):
            self.boot(FakeBootloader([dev])).write(other)
        sig = bytearray(good)
        sig[fw_sign.MAN_SIGNED] ^= 1
        with self.assertRaisesRegex(fwupdate.UpdateError, "bad signature"):
            self.boot(FakeBootloader([dev])).write(bytes(sig))

    def test_release_floor_refused_before_sending(self):
        img = image(2 * 8192)
        d = fw_sign.dev_key()
        old = fw_sign.make_manifest(img, d, "1.2.0") + img
        for installed, floor in ((None, "1.3.0"), ("1.3.0", None)):
            fake = FakeBootloader([fw_sign.pub_of(d)], installed=installed, release=True, floor=floor)
            with self.assertRaisesRegex(fwupdate.UpdateError, "older than 1.3.0"):
                self._send(fake, old)
            self.assertEqual(fake.writes, [])
        fake = FakeBootloader([fw_sign.pub_of(d)], installed=None, release=True, floor="1.1.0")
        self.assertEqual(self._send(fake, old), "1.2.0")
        self.assertEqual(fwupdate._packed("1.3.0"), 0x01030000)
        self.assertEqual(fwupdate._packed("none"), 0)

    def _send(self, fake, blob):
        orig = fwupdate.Bootloader.__init__

        def init(bl, port, timeout=10.0):
            bl.s = fake
        fwupdate.Bootloader.__init__ = init
        try:
            return fwupdate.send("/dev/fake", blob, fwupdate.parse(blob), out=lambda *_: None, wait_app=False)
        finally:
            fwupdate.Bootloader.__init__ = orig

    def test_update_refuses_untrusted_key_before_sending(self):
        img = image(2 * 8192)
        blob = fw_sign.make_manifest(img, 777, "1.3.0") + img
        fake = FakeBootloader([fw_sign.pub_of(fw_sign.dev_key())])
        orig_find, orig_boot = fwupdate.find_port, fwupdate.Bootloader.__init__
        try:
            fwupdate.find_port = lambda: "/dev/fake"

            def init(self, port, timeout=10.0):
                self.s = fake
            fwupdate.Bootloader.__init__ = init
            with self.assertRaisesRegex(fwupdate.UpdateError, "does not trust"):
                fwupdate.update(blob, out=lambda *_: None, wait_app=False)
            self.assertEqual(fake.writes, [])
        finally:
            fwupdate.find_port, fwupdate.Bootloader.__init__ = orig_find, orig_boot


if __name__ == "__main__":
    unittest.main()
