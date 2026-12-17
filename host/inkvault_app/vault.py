"""Vault access for the app: public fields only, every change confirmed on the device.

The app never sends, shows or stores a password: a new or changed password is made by the device
(tag 0x80 "generate"). A TOTP secret only passes through: an otpauth:// URI is parsed in memory and
put straight to the device (never logged, never kept, never returned).

`link` is the adapter to the device: the public `Device` API where it exists (session, entries,
put) and the documented v2 commands GET / DELETE / LOCK where the link library has no method yet.
`MockVault` gives the mock board the same calls.
"""
import base64
import json
import re
import secrets
import struct
import threading
import time
import zlib
from urllib.parse import parse_qs, unquote, urlsplit

from inkvault_agent.link import LinkError, wire

# entry field tags
T_TITLE, T_USER, T_PASSWORD, T_URL, T_NOTES = 1, 2, 3, 4, 5
T_TOTP_SECRET, T_TOTP_DIGITS, T_TOTP_PERIOD, T_TOTP_ALGO = 7, 8, 9, 10
T_GENERATE = 0x80
T_EXPIRES = getattr(wire, "TAG_EXPIRES", 13)    # expiry date: u32 LE unix UTC, public, 4 bytes (as in the firmware)
T_PINNED = getattr(wire, "TAG_PINNED", 14)      # pinned to the top of the device list: b"\x01", b"" unpins
T_CHANGED = getattr(wire, "TAG_CHANGED", 15)    # when the password was last set: u32 LE unix UTC, read-only
EXPIRES_MIN, EXPIRES_MAX = 1577836800, 4102444800      # 2020-01-01 .. 2100-01-01 (device: 2000..2100)
ALGOS = {"SHA1": 0, "SHA256": 1, "SHA512": 2}
ALGO_NAMES = {v: k for k, v in ALGOS.items()}
# Payment card (link wire format, fw >= 0.13.0): the number goes to the device only and is never returned by
# GET; the app shows only the device-made last 4 digits. Expiry is ASCII "MM/YY". No CVV anywhere.
ENTRY_CARD = getattr(wire, "ENTRY_CARD", 6)
CARD_TAGS = dict({"holder": 44, "number": 45, "expiry": 46, "last4": 47}, **getattr(wire, "CARD_TAGS", {}))
T_CARD_HOLDER, T_CARD_NUMBER, T_CARD_EXPIRY, T_CARD_LAST4 = (CARD_TAGS[k] for k in ("holder", "number", "expiry", "last4"))
TYPE_NAMES = {wire.ENTRY_PASSWORD: "password", wire.ENTRY_TOTP: "totp", wire.ENTRY_NOTE: "note",
              wire.ENTRY_KEY: "key", wire.ENTRY_IDENTITY: "identity", ENTRY_CARD: "card",
              getattr(wire, "ENTRY_PASSKEY", 7): "passkey"}
TYPE_CODES = {v: k for k, v in TYPE_NAMES.items()}
IDENTITY_TEXT = ("given_name", "family_name", "full_name", "street", "city", "postal_code", "country",
                 "phone", "email")                       # readable by GET (birth_date / id_number are not)
IDENTITY_SECRET = ("birth_date", "id_number")
PROFILE_KINDS = {"personal": 1, "work": 2}
PROFILE_NAMES = {v: k for k, v in PROFILE_KINDS.items()}
TEXT_TAGS = {T_TITLE: "title", T_USER: "user", T_URL: "url"}
TEXT_TAGS.update({wire.IDENTITY_TAGS[k]: k for k in IDENTITY_TEXT})
TEXT_TAGS[T_CARD_HOLDER] = "holder"
FLAG_PASSWORD, FLAG_TOTP, FLAG_USER, FLAG_URL, FLAG_NOTES = 1, 2, 4, 8, 16
MAX_TEXT = 64
MAX_NOTE = 160          # bytes of a note written by the app (with a title it fits one PUT of 256 bytes)

HOST_RE = re.compile(r"^(\*\.)?[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9](?:[a-z0-9-]{0,62}))*$")
APP_RE = re.compile(r"^app:[a-z0-9][a-z0-9._:-]{0,95}$")     # e.g. app:openvpn, app:ssh:build-01.example.org


class VaultError(ValueError):
    """Bad input from the UI (shown to the user as is)."""


# -- payment card --------------------------------------------------------------------------------
CVV_KEYS = ("cvv", "cvc", "cvv2", "security_code", "csc")
EXPIRY_RE = re.compile(r"^\s*(\d{1,2})\s*/\s*(\d{2}|\d{4})\s*$")


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def card_number(value):
    """'4111 1111-1111 1111' -> b'4111111111111111' (12-19 digits, Luhn). The value is never logged."""
    if not isinstance(value, str):
        raise VaultError("card number: digits only")
    digits = re.sub(r"[\s-]", "", value)
    if not digits.isdigit() or not 12 <= len(digits) <= 19:
        raise VaultError("card number: 12 to 19 digits")
    if not luhn_ok(digits):
        raise VaultError("card number: check the digits (it does not pass the card check)")
    return digits.encode()


def card_expiry(value):
    """'MM/YY' (or M/YY, MM/YYYY) -> b"MM/YY" (the device's 5-byte ASCII form)."""
    m = EXPIRY_RE.match(value) if isinstance(value, str) else None
    if not m or not 1 <= int(m.group(1)) <= 12:
        raise VaultError("card expiry: MM/YY")
    year = int(m.group(2)) % 100 if len(m.group(2)) == 2 or 2000 <= int(m.group(2)) <= 2099 else -1
    if year < 0:
        raise VaultError("card expiry: MM/YY")
    return ("%02d/%02d" % (int(m.group(1)), year)).encode()


def card_expiry_text(val):
    t = val.decode("ascii", "replace") if isinstance(val, (bytes, bytearray)) else ""
    return t if len(t) == 5 and t[2] == "/" and t[:2].isdigit() and t[3:].isdigit() and 1 <= int(t[:2]) <= 12 else None


# -- site binding (exact host, or an explicit *.base wildcard, or app:<id>) ---------------------

def site_to_url(site):
    """UI 'site' -> the URL field stored on the device. Raises VaultError."""
    s = (site or "").strip().lower()
    if not s:
        return ""
    if s.startswith("app:"):
        if not APP_RE.match(s):
            raise VaultError("app binding: app:<name> with letters, digits, . _ - :")
        return s
    if "://" in s or "/" in s or "@" in s or ":" in s:
        raise VaultError("site: only the host name, e.g. northwind-bank.localhost (no https://, path or port)")
    if not HOST_RE.match(s) or len(s) > 100:
        raise VaultError("site: not a valid host name")
    if s.startswith("*.") and s.count(".") < 2:
        raise VaultError("site: a wildcard needs a base with a dot, e.g. *.example.com")
    return "https://" + s


def url_to_site(url):
    from inkvault_agent.link import policy
    return policy.host_of_url(url) if url else ""


# -- otpauth:// ------------------------------------------------------------------------------

def parse_otpauth(uri):
    """otpauth://totp/Label?secret=…&digits=&period=&algorithm=&issuer= -> (fields, label).
    The secret stays in the returned bytes only; raises VaultError without echoing the URI."""
    try:
        u = urlsplit((uri or "").strip())
    except ValueError:
        raise VaultError("not an otpauth:// URI")
    if u.scheme.lower() != "otpauth" or u.netloc.lower() != "totp":
        raise VaultError("only otpauth://totp/… URIs are supported")
    q = parse_qs(u.query)
    one = lambda k, d=None: (q.get(k) or [d])[0]
    sec = (one("secret") or "").replace(" ", "").upper()
    try:
        raw = base64.b32decode(sec + "=" * (-len(sec) % 8))
    except (ValueError, TypeError):
        raise VaultError("the secret in the URI is not valid base32")
    if not 10 <= len(raw) <= 64:
        raise VaultError("the secret must be 10–64 bytes (16–103 base32 characters)")
    try:
        digits, period = int(one("digits", "6")), int(one("period", "30"))
    except ValueError:
        raise VaultError("digits / period must be numbers")
    algo = (one("algorithm", "SHA1") or "SHA1").upper()
    if not 6 <= digits <= 8 or not 10 <= period <= 300 or algo not in ALGOS:
        raise VaultError("unsupported digits / period / algorithm")
    label = unquote(u.path.lstrip("/"))
    issuer = one("issuer") or (label.split(":", 1)[0] if ":" in label else "")
    account = label.split(":", 1)[1].strip() if ":" in label else label
    fields = [(T_TOTP_SECRET, raw), (T_TOTP_DIGITS, bytes([digits])),
              (T_TOTP_PERIOD, struct.pack("<H", period)), (T_TOTP_ALGO, bytes([ALGOS[algo]]))]
    return fields, {"issuer": issuer[:MAX_TEXT], "account": account[:MAX_TEXT]}


# -- request bodies from the UI -> PUT fields ----------------------------------------------------

def _text(body, key, required=False):
    v = body.get(key)
    if v is None:
        if required:
            raise VaultError("%s is required" % key.replace("_", " "))
        return None
    if not isinstance(v, str):
        raise VaultError("%s must be text" % key)
    v = v.strip()
    if required and not v:
        raise VaultError("%s is required" % key.replace("_", " "))
    if len(v.encode("utf-8")) > MAX_TEXT:
        raise VaultError("%s: at most %d bytes" % (key.replace("_", " "), MAX_TEXT))
    if any(ord(c) < 32 for c in v):
        raise VaultError("%s: no control characters" % key)
    return v


def put_request(body):
    """UI body -> (entry id, entry type code, [(tag, bytes)]). Never accepts a password value."""
    if "password" in body or "secret" in body or "pin" in body:
        raise VaultError("the app never takes a password or secret: generate it on the device")
    if any(k in body for k in CVV_KEYS):
        raise VaultError("the security code (CVV) is never stored: you type it yourself at checkout")
    try:
        eid = int(body.get("id") or 0)
    except (TypeError, ValueError):
        raise VaultError("bad id")
    if not 0 <= eid <= 0xFFFF:
        raise VaultError("bad id")
    kind = body.get("type") or ("password" if eid == 0 else None)
    if kind not in (None, "password", "note", "identity", "card"):
        raise VaultError("type must be password, note, identity or card")
    if "card_number" in body and kind != "card" and not (kind is None and body.get("card") is True):
        raise VaultError("a card number belongs to a card entry")
    etype = TYPE_CODES[kind] if kind else 0
    fields = []
    title = _text(body, "title", required=(eid == 0))
    if title is not None:
        fields.append((T_TITLE, title.encode("utf-8")))
    if kind == "card" or (kind is None and body.get("card") is True):
        holder = _text(body, "holder")
        if holder is not None:
            fields.append((T_CARD_HOLDER, holder.encode("utf-8")))
        num = body.get("card_number")
        if num not in (None, ""):
            fields.append((T_CARD_NUMBER, card_number(num)))
        elif eid == 0:
            raise VaultError("card number is required")
        exp = body.get("card_expiry")
        if exp not in (None, ""):
            fields.append((T_CARD_EXPIRY, card_expiry(exp)))
        elif eid == 0:
            raise VaultError("card expiry is required (MM/YY)")     # the device refuses a new card without it
        if body.get("expires") not in (None, 0):
            raise VaultError("a card keeps its own expiry (MM/YY)")
        body = {k: v for k, v in body.items() if k != "expires"}     # a card has no expiry-date tag
    elif kind == "identity":
        prof = body.get("profile")
        if prof is not None:
            if prof not in PROFILE_KINDS:
                raise VaultError("profile must be personal or work")
            fields.append((wire.IDENTITY_TAGS["profile"], bytes([PROFILE_KINDS[prof]])))
        elif eid == 0:
            raise VaultError("profile is required")
        for k in IDENTITY_TEXT:
            v = _text(body, k)
            if v is not None:
                fields.append((wire.IDENTITY_TAGS[k], v.encode("utf-8")))
    elif kind == "note":                                    # a note entry: title and its text
        if eid == 0 and not (isinstance(body.get("note"), str) and body["note"].strip()):
            raise VaultError("a note entry needs its text")
    else:
        user = _text(body, "user")
        if user is not None:
            fields.append((T_USER, user.encode("utf-8")))
        site = body.get("site")
        if site is not None:
            fields.append((T_URL, site_to_url(site if isinstance(site, str) else "").encode()))
        if body.get("generate_password"):
            fields.append((T_GENERATE, b""))
        if body.get("remove_totp") and eid:
            fields.append((T_TOTP_SECRET, b""))
    if "expires" in body:                                   # expiry: unix seconds, or 0 / null = no expiry date
        exp = body["expires"]
        if exp in (None, 0):
            if eid:
                fields.append((T_EXPIRES, b""))
        elif isinstance(exp, int) and not isinstance(exp, bool) and EXPIRES_MIN <= exp < EXPIRES_MAX:
            fields.append((T_EXPIRES, struct.pack("<I", exp)))
        else:
            raise VaultError("expiry date: a date between 2020 and 2099")
    note = body.get("note")                                 # write-only: the app never reads a note back
    if note is not None:
        if not isinstance(note, str):
            raise VaultError("note must be text")
        note = note.strip().replace("\r\n", "\n")
        if len(note.encode("utf-8")) > MAX_NOTE:
            raise VaultError("note: at most %d bytes" % MAX_NOTE)
        if note:
            fields.append((T_NOTES, note.encode("utf-8")))
    if body.get("remove_note") is True and eid:
        if note:
            raise VaultError("a new note and remove note at once")
        fields.append((T_NOTES, b""))
    if "pinned" in body:                                    # pinned to the top of the device's list
        if not isinstance(body["pinned"], bool):
            raise VaultError("pinned: true or false")
        if body["pinned"]:
            fields.append((T_PINNED, b"\x01"))
        elif eid:
            fields.append((T_PINNED, b""))
    if eid and not fields:
        raise VaultError("nothing to change")
    return eid, etype, fields


# -- the device side -----------------------------------------------------------------------------

def parse_get(data):
    """GET answer -> public dict (never a secret: the device does not send them)."""
    eid, etype, flags = struct.unpack("<HBB", data[:4])
    fields, i = [], 4
    while i + 2 <= len(data):
        tag, ln = data[i], data[i + 1]
        fields.append((tag, data[i + 2:i + 2 + ln]))
        i += 2 + ln
    return public_entry(eid, etype, flags, fields)


def public_entry(eid, etype, flags, fields):
    """(id, type, flags, [(tag, bytes)]) -> the app's public dict."""
    out = {"id": eid, "type": TYPE_NAMES.get(etype, str(etype)), "flags": flags}
    for tag, val in fields:
        if tag in TEXT_TAGS:
            out[TEXT_TAGS[tag]] = val.decode("utf-8", "replace")
        elif tag == T_TOTP_DIGITS and val:
            out.setdefault("totp", {})["digits"] = val[0]
        elif tag == T_TOTP_PERIOD and len(val) >= 2:
            out.setdefault("totp", {})["period"] = struct.unpack("<H", val[:2])[0]
        elif tag == T_TOTP_ALGO and val:
            out.setdefault("totp", {})["algorithm"] = ALGO_NAMES.get(val[0], "?")
        elif tag == wire.IDENTITY_TAGS["profile"] and val:
            out["profile"] = PROFILE_NAMES.get(val[0], "?")
        elif tag == T_EXPIRES and len(val) >= 4:
            out["expires"] = struct.unpack("<I", val[:4])[0]
        elif tag == T_PINNED and val == b"\x01":
            out["pinned"] = True
        elif tag == T_CHANGED and len(val) == 4:
            out["changed"] = struct.unpack("<I", val)[0]
        elif tag == T_CARD_EXPIRY and card_expiry_text(val):
            out["card_expiry"] = card_expiry_text(val)
        elif tag == T_CARD_LAST4 and len(val) == 4 and val.isdigit():
            out["last4"] = val.decode()
        elif tag == T_CARD_NUMBER and val.isdigit() and len(val) >= 4:
            out["last4"] = val[-4:].decode()             # a device must not send it; keep only the last 4 anyway
    return out


# -- backup files (format 1): encrypted by the device -----------------

BK_MAGIC, BK_HDR, REC_LAST = b"IVB1", 60, 0x01


def backup_split(blob):
    """(header, [records]) of a backup file, checking only the framing. Raises VaultError."""
    if len(blob) < BK_HDR or blob[:4] != BK_MAGIC or blob[4] != 1:
        raise VaultError("not a InkVault backup file")
    hdr, recs, i = blob[:BK_HDR], [], BK_HDR
    while i < len(blob):
        if i + 2 > len(blob):
            raise VaultError("the backup file is cut short")
        end = i + 2 + blob[i + 1] + 16
        if end > len(blob) or blob[i] & ~REC_LAST:
            raise VaultError("the backup file is damaged")
        recs.append(blob[i:end])
        i = end
        if recs[-1][0] & REC_LAST:
            break
    if not recs or not recs[-1][0] & REC_LAST or i != len(blob):
        raise VaultError("the backup file is cut short or has trailing data")
    return hdr, recs


def backup_info(hdr):
    created, entries, fmaj, fmin = struct.unpack("<IHBB", hdr[36:44])
    return {"created": created or None, "entries": entries, "firmware": "%d.%d" % (fmaj, fmin)}


class link:
    """Calls on an open Device / mock connection. Public library methods first."""

    @staticmethod
    def backup(dev, on_pending=None):
        """-> (header, [records]) after the owner allowed it on the device."""
        if hasattr(dev, "backup"):
            return dev.backup(on_pending=on_pending)
        hdr = dev._confirmed(wire.CMD_BACKUP, on_pending=on_pending)
        records, index = [], 0
        while True:
            rec = _retry(lambda: dev._request(wire.CMD_BACKUP_READ, struct.pack("<I", index)))
            records.append(rec)
            index += 1
            if rec[0] & REC_LAST or index > 4096:
                return hdr, records

    @staticmethod
    def restore(dev, hdr, records, on_pending=None, progress=None, merge=False):
        """Check pass, then write pass. Replace: the device replaces all entries; -> entries on the device.
        Merge (link protocol 10): it adds the entries it has no identical copy of; -> entries added."""
        if hasattr(dev, "restore"):
            return dev.restore(hdr, records, on_pending=on_pending, progress=progress, merge=merge)
        if merge and dev.info()["protocol"] < 10:
            raise VaultError("the device firmware is too old to merge a backup (1.8.0 or later)")
        dev._confirmed(wire.CMD_RESTORE, hdr + (b"\x01" if merge else b""), on_pending=on_pending)
        count = 0
        for p in (0, 1):
            done = 0
            for i, rec in enumerate(records):
                d = _retry(lambda: dev._request(wire.CMD_RESTORE_WRITE, struct.pack("<BI", p, i) + rec))
                done, count = struct.unpack("<BH", d[:3])
                if progress:
                    progress(p, i + 1, len(records))
            if not done:
                raise LinkError("the device did not see the end of the backup")
        return count

    @staticmethod
    def session(dev, on_pending=None):
        dev.session(on_pending=on_pending)

    @staticmethod
    def entries(dev):
        return dev.entries()

    @staticmethod
    def get(dev, eid):
        if hasattr(dev, "get"):
            r = dev.get(eid)
            if isinstance(r, dict):                     # MockVault already answers in the app's shape
                return r
            etype, flags, fields = r                    # Device.get: (type, flags, {tag: bytes})
            return public_entry(eid, etype, flags, sorted(fields.items()))
        return parse_get(dev._request(wire.CMD_GET, struct.pack("<H", eid)))

    @staticmethod
    def put(dev, eid, etype, fields, on_pending=None):
        return dev.put(eid, etype, fields, on_pending=on_pending)

    @staticmethod
    def delete(dev, eid, on_pending=None):
        if hasattr(dev, "delete"):
            return dev.delete(eid, on_pending=on_pending)
        dev._confirmed(wire.CMD_DELETE, struct.pack("<H", eid), on_pending=on_pending)
        return eid

    @staticmethod
    def lock(dev):
        if hasattr(dev, "lock"):
            return dev.lock()
        dev._request(wire.CMD_LOCK)


def _retry(fn, tries=3):
    for i in range(tries):
        try:
            return fn()
        except LinkError as e:
            if str(e) != "timeout" or i == tries - 1:
                raise


# -- mock ----------------------------------------------------------------------------------------

class MockVault:
    """Vault commands for the mock board with the device's rules: session first, every PUT /
    DELETE / pairing confirmed with the emulated buttons. Keeps public fields and only *flags* for
    secrets (a generated or imported secret is dropped right away)."""

    def __init__(self, demo_entries, confirm, screen):
        self.confirm, self.screen = confirm, screen
        self.unlocked, self.session_open, self.paired = True, False, False
        self.pair_known = False           # the device keeps this computer's pair key (v5)
        self.import_left = 0              # IMPORT grant: new entries without a question each
        self.fresh = 0                    # the entry added last: APPEND may grow its notes (link v6)
        self._notes_len = {}              # length of the notes appended so far (the text is not kept)
        self._mu = threading.Lock()
        self._next = 1
        self._items = {}
        for e in demo_entries:
            self._add(self._from_demo(e))

    def _add(self, item):
        item["id"] = self._next
        self._items[self._next] = item
        self._next += 1
        return item["id"]

    @staticmethod
    def _from_demo(e):
        etype = TYPE_CODES.get(e.get("type", "password"), wire.ENTRY_PASSWORD)
        it = {"type": etype, "title": e.get("title", ""), "flags": 0}
        if etype == ENTRY_CARD:                         # demo card: the number is not kept, last 4 only
            if e.get("holder"):
                it["holder"] = e["holder"]
            if e.get("expiry"):
                it["card_expiry"] = e["expiry"]
            if e.get("number"):
                it["last4"] = str(e["number"]).replace(" ", "")[-4:]
        elif etype == wire.ENTRY_IDENTITY:
            it["profile"] = e.get("profile")
            for k in IDENTITY_TEXT:
                if e.get(k):
                    it[k] = e[k]
        else:
            for k in ("user", "url"):
                if e.get(k):
                    it[k] = e[k]
            it["flags"] = (FLAG_PASSWORD if e.get("password") else 0) | (FLAG_USER if e.get("user") else 0) \
                | (FLAG_URL if e.get("url") else 0)
            if e.get("password"):                        # a made-up age (0-599 days), the same on every start
                it["changed"] = int(time.time()) - (zlib.crc32(it["title"].encode()) % 600) * 86400
            if e.get("totp"):
                it["flags"] |= FLAG_TOTP
                t = e["totp"]
                it["totp"] = {"digits": t.get("digits", 6), "period": t.get("period", 30),
                              "algorithm": t.get("algorithm", "SHA1")}
        return it

    def _need(self, session=True):
        if not self.unlocked:
            raise LinkError(wire.STATUS[8], 8)
        if session and not self.session_open:
            raise LinkError(wire.STATUS[9], 9)

    def _ask(self, lines, on_pending):
        self.screen(lines + ["hold B4: allow   B1: deny"])
        if on_pending:
            on_pending()
        if not self.confirm(lines):
            raise LinkError(wire.STATUS[wire.DENIED], wire.DENIED)

    def session(self, on_pending=None):
        self._need(session=False)
        if not self.session_open:
            self._ask(["ALLOW HOST?", "the computer wants to", "see titles and change", "entries"], on_pending)
            self.session_open = True

    def entries(self):
        self._need()
        return [(i, it["type"], it["flags"], it["title"]) for i, it in sorted(self._items.items())]

    def get(self, eid):
        self._need()
        it = self._items.get(eid)
        if not it:
            raise LinkError(wire.STATUS[10], 10)
        out = {"id": eid, "type": TYPE_NAMES[it["type"]], "flags": it["flags"]}
        for k, v in it.items():
            if k not in ("type", "flags", "id"):
                out[k] = dict(v) if isinstance(v, dict) else v
        return out

    def import_begin(self, count, on_pending=None):
        """Like Device.import_begin: one question for `count` new entries."""
        self._need()
        if not 1 <= count <= wire.IMPORT_MAX:
            raise LinkError(wire.STATUS[5], 5)
        self._ask(["IMPORT?", "%d new entries" % count, "only additions:", "nothing changed or deleted"],
                  on_pending)
        self.import_left = count
        return True

    def put(self, eid, etype, fields, on_pending=None):
        self._need()
        f = dict(fields)
        if len(f) != len(fields) or len(f.get(T_EXPIRES, b"")) not in (0, 4) \
                or f.get(T_PINNED, b"") not in (b"", b"\x01") \
                or T_CHANGED in f:          # like the device: 4 bytes or remove; pin 1 or remove; the date is its own
            raise LinkError(wire.STATUS[5], 5)
        if eid and eid not in self._items:
            raise LinkError(wire.STATUS[10], 10)
        old = self._items.get(eid, {})
        t = etype or old.get("type")
        title = f.get(T_TITLE, old.get("title", "").encode()).decode()
        if not eid and (not title or t not in TYPE_NAMES):
            raise LinkError(wire.STATUS[5], 5)
        if eid and etype and (etype == ENTRY_CARD) != (old.get("type") == ENTRY_CARD):
            raise LinkError(wire.STATUS[5], 5)               # an entry never changes to or from a card
        if t == ENTRY_CARD:                                  # like the device
            num = f.get(T_CARD_NUMBER)
            if (not eid and (not num or T_CARD_EXPIRY not in f)) or (num is not None and (
                    not num.isdigit() or not 12 <= len(num) <= 19 or not luhn_ok(num.decode()))) \
                    or (T_CARD_EXPIRY in f and not card_expiry_text(f[T_CARD_EXPIRY])) \
                    or T_CARD_LAST4 in f or any(tag not in (T_TITLE, T_NOTES, T_CARD_HOLDER, T_CARD_NUMBER,
                                                            T_CARD_EXPIRY, T_PINNED) for tag in f):
                raise LinkError(wire.STATUS[5], 5)
        elif any(tag in (T_CARD_NUMBER, T_CARD_EXPIRY, T_CARD_LAST4) for tag in f):
            raise LinkError(wire.STATUS[5], 5)
        what = [k for k in ("title", "user", "site", "new password", "2FA", "profile", "expiry", "pin", "note",
                            "holder", "card number", "card expiry")
                if {"title": T_TITLE, "user": T_USER, "site": T_URL, "new password": T_GENERATE, "note": T_NOTES,
                    "2FA": T_TOTP_SECRET, "profile": wire.IDENTITY_TAGS["profile"], "expiry": T_EXPIRES, "pin": T_PINNED,
                    "holder": T_CARD_HOLDER, "card number": T_CARD_NUMBER, "card expiry": T_CARD_EXPIRY}[k] in f]
        if not eid and self.import_left > 0:
            self.import_left -= 1                            # under an IMPORT grant: no question
        else:
            self._ask(["NEW ENTRY" if not eid else "CHANGE ENTRY", title[:26], TYPE_NAMES[t],
                       "set: " + (", ".join(what) or "fields")], on_pending)
        with self._mu:
            it = dict(old) if eid else {"type": t, "flags": 0}
            it["type"] = t
            for tag, val in fields:
                if tag in TEXT_TAGS:
                    if val:
                        it[TEXT_TAGS[tag]] = val.decode()
                    else:
                        it.pop(TEXT_TAGS[tag], None)
                elif tag == T_PASSWORD and not val:          # removed, and its date with it
                    it["flags"] &= ~FLAG_PASSWORD
                    it.pop("changed", None)
                elif tag in (T_GENERATE, T_PASSWORD):        # the value itself is not kept
                    it["flags"] |= FLAG_PASSWORD
                    it["changed"] = int(time.time())         # stamped like the device (its clock is set)
                elif tag == T_TOTP_SECRET:
                    if val:
                        it["flags"] |= FLAG_TOTP
                        it.setdefault("totp", {"digits": 6, "period": 30, "algorithm": "SHA1"})
                    else:
                        it["flags"] &= ~FLAG_TOTP
                        it.pop("totp", None)
                elif tag == T_TOTP_DIGITS and "totp" in it:
                    it["totp"]["digits"] = val[0]
                elif tag == T_TOTP_PERIOD and "totp" in it:
                    it["totp"]["period"] = struct.unpack("<H", val)[0]
                elif tag == T_TOTP_ALGO and "totp" in it:
                    it["totp"]["algorithm"] = ALGO_NAMES[val[0]]
                elif tag == wire.IDENTITY_TAGS["profile"]:
                    it["profile"] = PROFILE_NAMES.get(val[0])
                elif tag == T_CARD_NUMBER:                   # the number itself is not kept: last 4 only
                    it["last4"] = val[-4:].decode()
                elif tag == T_CARD_EXPIRY:
                    it["card_expiry"] = card_expiry_text(val)
                elif tag == T_EXPIRES:
                    if val:
                        it["expires"] = struct.unpack("<I", val)[0]   # length checked before the device asks
                    else:
                        it.pop("expires", None)
                elif tag == T_PINNED:
                    if val:
                        it["pinned"] = True
                    else:
                        it.pop("pinned", None)
                elif tag == T_NOTES:                         # the text itself is not kept (never read back)
                    it["flags"] = (it["flags"] | FLAG_NOTES) if val else (it["flags"] & ~FLAG_NOTES)
                    self._notes_len[eid or self._next] = len(val)
            it["flags"] = (it["flags"] & ~(FLAG_USER | FLAG_URL)) | (FLAG_USER if it.get("user") else 0) \
                | (FLAG_URL if it.get("url") else 0)
            if eid:
                self._items[eid] = it
                self.fresh = 0 if eid == self.fresh else self.fresh
                return eid
            self.fresh = self._add(it)
            return self.fresh

    def long_notes(self):
        return True

    def append(self, eid, tag, data):
        """Like Device.append: only the entry added last, only its notes, at most wire.NOTES_MAX bytes."""
        self._need()
        if not eid or eid != self.fresh or eid not in self._items:
            raise LinkError(wire.STATUS[4], 4)
        if tag != T_NOTES or not data:
            raise LinkError(wire.STATUS[5], 5)
        with self._mu:
            have = self._notes_len.get(eid, 0) + len(data)
            if have > wire.NOTES_MAX:
                raise LinkError(wire.STATUS[5], 5)
            self._notes_len[eid] = have
            self._items[eid]["flags"] |= FLAG_NOTES

    def delete(self, eid, on_pending=None):
        self._need()
        it = self._items.get(eid)
        if not it:
            raise LinkError(wire.STATUS[10], 10)
        self._ask(["DELETE ENTRY?", it["title"][:26], "this cannot be undone"], on_pending)
        del self._items[eid]
        return eid

    def lock(self):
        self.unlocked = False
        self.session_open = False
        self.import_left = 0
        self.paired = False               # the encrypted session ends with the lock; the pair key stays
        self.screen(["LOCKED", "enter the PIN to unlock"])

    def backup(self, on_pending=None):
        """Same framing as the device; the 'ciphertext' is the mock's public view (it has no secrets)."""
        self._need()
        self._ask(["EXPORT BACKUP?", "%d entries" % len(self._items)], on_pending)
        hdr = bytearray(BK_HDR)
        hdr[0:6] = BK_MAGIC + bytes([1, 1])
        hdr[28:36] = secrets.token_bytes(8)
        import time as _t
        struct.pack_into("<IHBB", hdr, 36, int(_t.time()), len(self._items), 0, 0)
        data = json.dumps([dict(v, id=k) for k, v in sorted(self._items.items())]).encode()
        chunks = [data[i:i + 192] for i in range(0, len(data), 192)] or [b""]
        recs = [bytes([REC_LAST if i == len(chunks) - 1 else 0, len(c)]) + c + bytes(16)
                for i, c in enumerate(chunks)]
        return bytes(hdr), recs

    def restore(self, hdr, records, on_pending=None, progress=None, merge=False):
        self._need()
        info = backup_info(hdr)
        if merge:
            self._ask(["MERGE BACKUP?", "%d entries in the backup" % info["entries"],
                       "keeps all %d here" % len(self._items), "adds what is new"], on_pending)
        else:
            self._ask(["RESTORE ALL?", "%d entries in the backup" % info["entries"],
                       "replaces %d entries" % len(self._items)], on_pending)
        try:
            items = json.loads(b"".join(r[2:2 + r[1]] for r in records))
        except ValueError:
            raise LinkError(wire.STATUS[15], 15)
        for p in (0, 1):
            for i in range(len(records)):
                if progress:
                    progress(p, i + 1, len(records))
        with self._mu:
            if merge:
                added = 0
                for it in items:
                    it.pop("id", None)
                    if it not in self._items.values():
                        self._items[self._next] = it
                        self._next += 1
                        added += 1
                return added
            self._items = {it.pop("id"): it for it in items}
            self._next = max(self._items or [0]) + 1
        return len(self._items)

    def pair(self, show_sas=print):
        self._need(session=False)
        sas = "%06d" % secrets.randbelow(10 ** 6)
        show_sas(sas)
        self._ask(["PAIR", "compare the code", "with its screen:", "  %s %s" % (sas[:3], sas[3:])], None)
        self.paired = self.pair_known = True
        return True

    def resume(self):
        """Like Device.resume: the stored pair key reopens the encrypted link without a code."""
        if self.paired:
            return True
        if not self.pair_known:
            return False
        if not self.unlocked:
            raise LinkError(wire.STATUS[8], 8)
        self.paired = True
        return True
