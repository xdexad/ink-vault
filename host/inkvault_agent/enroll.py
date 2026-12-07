"""2FA enrolment from the screen: find the otpauth:// QR code a site shows when you turn on
two-factor login, and let the device store the secret (Device.add_totp).

    python -m inkvault_agent enroll [--mock] [--bind host]
    run_enroll(device, options) -> EnrollResult            (for the app daemon)

Safety rules:
- The URI holds the TOTP secret. It lives only in memory between the QR decoder's output pipe and
  add_totp(); it is never printed, logged, stored or put into a result. The screenshot is a 0600 temp
  file deleted right after decoding.
- The entry is bound to the domain of the page that shows the QR (read from the browser through
  AT-SPI), or to an explicit --bind. The QR's issuer must fit that domain (phishing signals): a copy of
  a bank's 2FA page on another domain must not get a code bound to the copy.
- The device shows issuer, account and binding and asks the owner (hold B4).
"""
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

from . import phishing
from .model import FieldSet
from .perceive import PerceptionError

ZBAR_TIMEOUT_S = 20


@dataclass
class EnrollResult:
    status: str                 # done | no_qr | several_qr | qr_login_refused | mismatch | no_bind | refused | error
    message: str
    issuer: str = ""
    account: str = ""
    bind: Optional[str] = None
    entry_id: Optional[int] = None

    @property
    def ok(self):
        return self.status == "done"


def available():
    return bool(shutil.which("zbarimg"))


def describe(uri):
    """Issuer and account of an otpauth URI - the public part only (never the secret)."""
    u = urlparse(uri)
    q = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
    label = unquote(u.path.lstrip("/"))
    issuer, _, account = label.partition(":") if ":" in label else ("", "", label)
    return (q.get("issuer") or issuer).strip()[:40], account.strip()[:64]


def decode_png(path):
    """-> every QR payload in the image (zbarimg, QR codes only), de-duplicated. The payloads stay
    in memory: they are never printed (a sign-in QR carries a session token)."""
    r = subprocess.run(["zbarimg", "--quiet", "--raw", "-Sdisable", "-Sqrcode.enable", path],
                       capture_output=True, timeout=ZBAR_TIMEOUT_S)
    found = []
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line and line not in found:
            found.append(line)
    return found


def qr_kind(payload):
    """What a QR is for - without revealing it: totp | hotp | migration | other."""
    p = payload.strip().lower()
    if p.startswith("otpauth://totp/"):
        return "totp"
    if p.startswith("otpauth://hotp/"):
        return "hotp"
    if p.startswith("otpauth-migration://"):
        return "migration"
    return "other"


def screen_uris():
    from .perceive import ocr
    d = os.environ.get("XDG_RUNTIME_DIR")
    d = d if d and os.path.isdir(d) else None
    fd, path = tempfile.mkstemp(prefix="iv-qr-", suffix=".png", dir=d)
    os.close(fd)
    os.chmod(path, 0o600)
    try:
        ocr.screenshot(path)
        return decode_png(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def page_bind():
    """Domain of the active browser page (AT-SPI) -> (bind, FieldSet) or (None, fs)."""
    from .perceive import perceive
    fs = perceive(source="atspi")
    return (fs.domain if fs.app_kind == "browser" else None), fs


def check_issuer(issuer, bind, known_titles=()):
    """The QR's issuer must fit the domain it is bound to. -> None if fine, else a reason."""
    if not bind or bind.startswith("app:") or not issuer:
        return None
    fs = FieldSet(source="enroll", app_kind="browser", domain=bind)
    risk, reasons = phishing.assess(fs, issuer, known_titles)
    if risk != "low":
        return "; ".join(reasons) or "issuer %s does not fit %s" % (issuer, bind)
    lab = phishing.slug(phishing.site_label(bind))
    iss = phishing.slug(issuer)
    if iss and lab and iss not in lab and lab not in iss:
        return "the QR is for %s but the page is %s" % (issuer, bind)
    return None


def run_enroll(device, *, options=None):
    options = dict(options or {})
    out = options.get("out") or (lambda s: None)
    if not available():
        return EnrollResult("error", "No QR decoder: sudo apt install zbar-tools.")
    bind = options.get("bind")
    fs = None
    if not bind:
        try:
            bind, fs = page_bind()
        except PerceptionError as e:
            return EnrollResult("no_bind", "Cannot tell which site shows the QR (%s); use --bind." % e)
        if not bind:
            return EnrollResult("no_bind", "The QR is not shown by a web page; use --bind app:<id> or a host.")
    try:
        uris = screen_uris()
    except (PerceptionError, OSError, subprocess.SubprocessError) as e:
        return EnrollResult("error", "Screenshot / QR decoding failed: %s." % e.__class__.__name__)
    kinds = [qr_kind(u) for u in uris]
    totp = [u for u, k in zip(uris, kinds) if k == "totp"]
    others = len(uris) - len(totp)
    del uris
    page_says_qr_login = False
    if not options.get("bind"):
        from . import steps
        try:
            page_says_qr_login = fs is not None and steps.step_kind(fs)[0] == "qr_login" and \
                not (steps.is_2fa_setup(fs) and totp and not others)
        except Exception:                      # noqa: BLE001 - only an extra refusal reason
            page_says_qr_login = False
    if page_says_qr_login or (not totp and others):
        # QRLjacking: a sign-in QR for a phone app is a live session token. Never decode it
        # for use, forward it, open it or act on it - and never show its content.
        del totp
        what = "migration export from an authenticator app (not supported)" if "migration" in kinds else \
            "HOTP counter code (not supported)" if "hotp" in kinds and not page_says_qr_login else \
            "sign-in code for a phone app (QR login)"
        return EnrollResult("qr_login_refused",
                            "Not used: the QR code on the screen is a %s, not a 2FA setup code. InkVault never "
                            "scans, forwards or acts on it." % what, bind=bind)
    if not totp:
        return EnrollResult("no_qr", "No 2FA setup QR code (otpauth://totp) found on the screen.", bind=bind)
    if len(totp) > 1:
        del totp
        return EnrollResult("several_qr", "Several 2FA QR codes on the screen: show only one.", bind=bind)
    if others:
        out("ignored %d other QR code(s) on the screen" % others)
    uri = totp.pop()
    issuer, account = describe(uri)
    why = check_issuer(issuer, bind, options.get("known_titles") or ())
    if why:
        del uri
        return EnrollResult("mismatch", "Not stored: %s." % why, issuer, account, bind)
    out("QR: %s (%s) -> bind %s; confirm on the device" % (issuer or "?", account or "-", bind))
    from .link import LinkError, Refused
    try:
        eid = device.add_totp(uri, bind=bind)
    except Refused:
        return EnrollResult("refused", "Not stored: refused on the device.", issuer, account, bind)
    except (LinkError, ValueError) as e:
        return EnrollResult("error", "Not stored: %s." % e, issuer, account, bind)
    finally:
        del uri
    return EnrollResult("done", "2FA for %s (%s) stored on the device, bound to %s."
                        % (issuer or bind, account or "-", bind), issuer, account, bind, eid)
