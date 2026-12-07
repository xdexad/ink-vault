"""2FA enrolment from the screen without a screen: decoder output mocked.

    cd host && python3 -m unittest discover -s inkvault_agent/tests -t . -v
"""
import unittest
from unittest import mock

from inkvault_agent import enroll

SECRET = "KRSXG5CTMVRXEZLUKN2XAZLSNBQXG5DB"
URI = "otpauth://totp/DevHub:demo.dev?secret=%s&issuer=DevHub&digits=6&period=30" % SECRET
BANK = "otpauth://totp/Northwind%%20Bank:demo.user?secret=%s&issuer=Northwind%%20Bank" % SECRET


def run(uris, bind="devhub.localhost", approve=True, titles=("Northwind Bank", "DevHub"), page=None):
    from inkvault_agent.link import MockDevice
    lines = []
    dev = MockDevice(approve=approve, out=lines.append)
    with mock.patch.object(enroll, "available", lambda: True), \
            mock.patch.object(enroll, "screen_uris", lambda: list(uris)), \
            mock.patch.object(enroll, "page_bind", lambda: (bind, page)):
        res = enroll.run_enroll(dev, options={"out": lines.append, "known_titles": list(titles)})
    return res, lines, dev


class EnrollTest(unittest.TestCase):
    def assertNoSecret(self, res, lines):
        blob = " ".join(lines) + " " + repr(res)
        self.assertNotIn(SECRET, blob)
        self.assertNotIn(SECRET.lower(), blob.lower())

    def test_stores_on_device_bound_to_page(self):
        res, lines, dev = run([URI])
        self.assertEqual(res.status, "done", res.message)
        self.assertEqual((res.issuer, res.account, res.bind), ("DevHub", "demo.dev", "devhub.localhost"))
        self.assertTrue(any("ADD ENTRY" in l for l in lines))           # the device asked the owner
        self.assertNoSecret(res, lines)
        titles = [t for _, _, _, t in dev.entries()]
        self.assertIn("DevHub", titles)

    def test_owner_refuses(self):
        res, lines, _ = run([URI], approve=False)
        self.assertEqual(res.status, "refused")
        self.assertNoSecret(res, lines)

    def test_bank_qr_on_a_copy_is_not_stored(self):
        res, lines, _ = run([BANK], bind="northwind-bank-login.localhost")
        self.assertEqual(res.status, "mismatch", res.message)
        self.assertFalse(any("ADD ENTRY" in l for l in lines))           # the device was never asked
        self.assertNoSecret(res, lines)

    def test_issuer_of_another_service(self):
        res, _, _ = run([URI], bind="eshop.localhost")
        self.assertEqual(res.status, "mismatch")
        self.assertIn("DevHub", res.message)

    def test_none_or_several(self):
        self.assertEqual(run([])[0].status, "no_qr")
        res, lines, _ = run([URI, BANK])
        self.assertEqual(res.status, "several_qr")
        self.assertNoSecret(res, lines)

    def test_no_bind_without_a_page(self):
        res, _, _ = run([URI], bind=None)
        self.assertEqual(res.status, "no_bind")

    def test_decoder_dedups_and_kinds(self):
        class R:
            stdout = ("https://example.org\n%s\n%s\nWIFI:S:demo;;\n" % (URI, URI)).encode()
        with mock.patch.object(enroll.subprocess, "run", lambda *a, **k: R()):
            found = enroll.decode_png("/nonexistent.png")
        self.assertEqual(found, ["https://example.org", URI, "WIFI:S:demo;;"])
        self.assertEqual([enroll.qr_kind(u) for u in found], ["other", "totp", "other"])
        self.assertEqual(enroll.qr_kind("otpauth-migration://offline?data=x"), "migration")
        self.assertEqual(enroll.qr_kind("otpauth://hotp/x?secret=y"), "hotp")

    # -- QRLjacking ------------------------------------------------------------------------

    def test_sign_in_qr_is_refused_and_never_shown(self):
        token = "https://northwind-bank.localhost/qr-login?session=DEMO-SESSION-SECRET-42"
        res, lines, _ = run([token], bind="northwind-bank.localhost")
        self.assertEqual(res.status, "qr_login_refused", res.message)
        self.assertIn("never scans, forwards or acts", res.message)
        blob = " ".join(lines) + repr(res)
        self.assertNotIn("DEMO-SESSION-SECRET-42", blob)
        self.assertFalse(any("ADD ENTRY" in l for l in lines))

    def test_scan_to_log_in_page_refused_even_with_otpauth(self):
        from inkvault_agent.tests.test_flow import pg
        p = pg(heading="Sign in with the app", texts=["Scan this QR code with your phone to log in."])
        res, lines, _ = run([URI], page=p)
        self.assertEqual(res.status, "qr_login_refused")
        self.assertFalse(any("ADD ENTRY" in l for l in lines))
        self.assertNoSecret(res, lines)

    def test_authenticator_setup_page_is_not_a_qr_login(self):
        # demo DevHub /settings/2fa: "Scan this code with your authenticator" + an otpauth QR = enrolment
        from inkvault_agent.tests.test_flow import pg
        p = pg(domain="devhub.localhost", title="DevHub", heading="Turn on two-factor authentication",
               texts=["Scan this code with your authenticator, then enter a code to confirm."])
        res, lines, _ = run([URI], page=p)
        self.assertEqual(res.status, "done", res.message)
        self.assertTrue(any("ADD ENTRY" in l for l in lines))
        self.assertNoSecret(res, lines)
        # ... but a sign-in token on the same kind of page is still refused
        res, lines, _ = run(["https://devhub.localhost/qr-login?session=X"], page=p)
        self.assertEqual(res.status, "qr_login_refused")

    def test_migration_and_hotp_explained(self):
        res, _, _ = run(["otpauth-migration://offline?data=CjEKCkhlbGxv"])
        self.assertIn("migration export", res.message)
        self.assertNotIn("CjEK", res.message)
        res, _, _ = run(["otpauth://hotp/X?secret=%s&counter=1" % SECRET])
        self.assertIn("HOTP", res.message)
        self.assertNotIn(SECRET, res.message)

    def test_other_qr_next_to_a_setup_qr_is_ignored(self):
        res, lines, _ = run([URI, "https://example.org/menu"])
        self.assertEqual(res.status, "done", res.message)
        self.assertTrue(any("ignored 1 other QR" in l for l in lines))

    def test_describe_is_public_only(self):
        self.assertEqual(enroll.describe(URI), ("DevHub", "demo.dev"))
        self.assertEqual(enroll.describe(BANK), ("Northwind Bank", "demo.user"))


if __name__ == "__main__":
    unittest.main()
