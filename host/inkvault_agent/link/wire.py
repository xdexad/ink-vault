"""Link protocol v4 constants and the fill plan -> FILL_BEGIN conversion.

One table for the schema names <-> wire codes.
The firmware keeps the same numbers in app/link/link.h and app/link/link_fill.c.
"""
import json
import os
import struct

PROTO = 10

# commands
CMD_PING, CMD_GET_INFO, CMD_GET_TIME, CMD_SET_TIME, CMD_ENTER_DFU = 0x01, 0x02, 0x03, 0x04, 0x05
CMD_LOCK, CMD_POLL, CMD_CANCEL = 0x06, 0x07, 0x08
CMD_SESSION, CMD_LIST, CMD_GET, CMD_PUT, CMD_DELETE = 0x10, 0x11, 0x12, 0x13, 0x14
CMD_BACKUP, CMD_BACKUP_READ, CMD_RESTORE, CMD_RESTORE_WRITE = 0x15, 0x16, 0x17, 0x18
CMD_IMPORT = 0x19           # count u16: one confirmation for that many new entries (firmware 0.14)
IMPORT_MAX = 250
CMD_APPEND = 0x1A           # v6: id u16, tag u8, bytes: grow the notes of the entry this session added last
TAG_NOTES = 5
NOTES_MAX = 3900            # long notes (v6): the device keeps at most this many bytes of notes
APPEND_CHUNK = 232          # bytes per APPEND (the encrypted link adds 21, the request 3)
CMD_FILL_BEGIN, CMD_FILL_FIELD, CMD_FILL_END = 0x20, 0x21, 0x22
SUBMIT_INDEX = 0xFF        # FILL_FIELD index: the submit key (Enter) alone, once, after all fields
CMD_FILL_CONTINUE = 0x25   # next guarded chunk of a secret field: fill_id, index, chunk
CHUNK = 2                  # characters per guarded chunk (decided by the device; here for the mock)
CMD_SETTINGS_GET, CMD_SETTINGS_SET = 0x26, 0x27
CMD_FILL_STEP = 0x28       # next page of a flow grant
CMD_HOST_STATUS = 0x29     # CPU/RAM + notice codes for the idle screen
HOST_CODES = {"fill_done": 1, "fill_blocked": 2, "clock_synced": 3, "entry_expires": 4, "backup_due": 5}
CMD_HOST_PAGE = 0x36       # v9: the computer's status page with its own words (SECURE only)
PAGE_GAUGES, PAGE_LABEL, PAGE_TEXT, PAGE_NOTE = 6, 8, 8, 96


def _page_text(s, lo, hi, what):
    s = "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in str(s))[:hi]
    if len(s) < lo:
        raise PlanError("%s: %d..%d printable ASCII characters" % (what, lo, hi))
    return s.encode("ascii")


def encode_host_page(gauges=(), note=None, clear_note=False):
    """HOST_PAGE payload. gauges: [(label, percent or None, text)], at most 6; labels and texts are cut to 8
    characters, the note to 96, anything outside printable ASCII becomes '?'. note=None keeps the note the
    device shows, clear_note=True removes it."""
    gauges = list(gauges)
    if len(gauges) > PAGE_GAUGES:
        raise PlanError("at most %d gauges" % PAGE_GAUGES)
    if note is not None and clear_note:
        raise PlanError("a note or clear_note, not both")
    flags = (1 if note is not None else 0) | (2 if clear_note else 0)
    out = bytes([1, flags, len(gauges)])
    for label, pct, text in gauges:
        if pct is None:
            p = 255
        else:
            p = int(round(pct))
            if not 0 <= p <= 100:
                raise PlanError("percent 0..100 (None = no bar)")
        lab = _page_text(label, 1, PAGE_LABEL, "label")
        txt = _page_text(text or "", 0, PAGE_TEXT, "text")
        out += bytes([p, len(lab)]) + lab + bytes([len(txt)]) + txt
    if note is not None:
        n = _page_text(note, 1, PAGE_NOTE, "note")
        out += bytes([len(n)]) + n
    return out


def encode_host_status(cpu_pct, ram_pct, codes=()):
    """HOST_STATUS payload (PlanError for anything the device would refuse)."""
    def pct(v):
        if v is None:
            return 255
        v = int(round(v))
        if not 0 <= v <= 100:
            raise PlanError("percent 0..100 (None = unknown)")
        return v
    codes = list(codes)
    if len(codes) > 4:
        raise PlanError("at most 4 notice codes per packet")
    out = bytes([1, pct(cpu_pct), pct(ram_pct), len(codes)])
    for code, arg in codes:
        code = HOST_CODES.get(code, code)
        if not isinstance(code, int) or not 1 <= code <= 5:
            raise PlanError("notice code 1..5")
        out += bytes([code]) + struct.pack("<H", max(0, min(int(arg), 0xFFFF)))
    return out

# SETTINGS_SET fields: name -> (field id, encoder, allowed values or None)
FULL_REFRESH = ("rare", "normal", "off")
AUTOLOCK_S = (30, 60, 120, 300, 600)      # 0 (off) only on the device
SLEEP_S = (0, 60, 120, 300, 600)
IDLE_S = (0, 60, 120, 300, 600)           # idle screen timeout (0 = off)
SETTING_FIELDS = {"mode": 1, "autolock_s": 2, "sleep_s": 3, "tz_min": 4, "full_refresh": 5, "leds": 6, "idle_s": 7,
                  "usb_lock": 8, "host_info": 9, "list_order": 10, "theme": 11}
LIST_ORDER = ("added", "az")
THEME = ("light", "dark")


def encode_setting(name, value):
    """SETTINGS_SET payload for one setting (PlanError for anything the device would refuse)."""
    if name not in SETTING_FIELDS:
        raise PlanError("unknown setting %r (PIN, wipe and autolock off are device-only)" % name)
    f = SETTING_FIELDS[name]
    if name == "mode":
        if value not in ("strict", "geek"):
            raise PlanError("mode: strict | geek")
        return bytes([f, 1 if value == "geek" else 0])
    if name == "full_refresh":
        if value not in FULL_REFRESH:
            raise PlanError("full_refresh: rare | normal | off")
        return bytes([f, FULL_REFRESH.index(value)])
    if name == "list_order":
        if value not in LIST_ORDER:
            raise PlanError("list_order: added | az")
        return bytes([f, LIST_ORDER.index(value)])
    if name == "theme":
        if value not in THEME:
            raise PlanError("theme: light | dark")
        return bytes([f, THEME.index(value)])
    if name in ("leds", "host_info"):
        return bytes([f, 1 if value else 0])
    if name == "usb_lock":
        if value is not True:
            raise PlanError("usb_lock: only True over the link (off is device-only)")
        return bytes([f, 1])
    if name == "autolock_s" and value not in AUTOLOCK_S:
        raise PlanError("autolock_s: one of %s (off only on the device)" % (AUTOLOCK_S,))
    if name == "sleep_s" and value not in SLEEP_S:
        raise PlanError("sleep_s: one of %s" % (SLEEP_S,))
    if name == "idle_s" and value not in IDLE_S:
        raise PlanError("idle_s: one of %s" % (IDLE_S,))
    if name == "tz_min" and (not -720 <= value <= 840 or value % 15):
        raise PlanError("tz_min: -720..840, a multiple of 15")
    return bytes([f]) + struct.pack("<h" if name == "tz_min" else "<H", value)


def decode_settings(d):
    if len(d) < 10 or d[0] != 1:
        raise ValueError("unknown settings format")
    mode, autolock, sleep, tz, full, leds = struct.unpack("<BHHhBB", d[1:10])
    idle = struct.unpack("<H", d[10:12])[0] if len(d) >= 12 else None    # None = older firmware
    usb_lock = bool(d[12]) if len(d) >= 14 else None                       # USB lock
    host_info = bool(d[13]) if len(d) >= 14 else None                      # host status on the idle screen
    list_order = (LIST_ORDER[d[14]] if d[14] < 2 else "?") if len(d) >= 16 else None   # entry list order
    theme = (THEME[d[15]] if d[15] < 2 else "?") if len(d) >= 16 else None             # light / dark
    host_text = bool(d[16]) if len(d) >= 17 else None                      # v9: the computer's own words (device-only)
    return {"host_text": host_text, "mode": "geek" if mode else "strict", "autolock_s": autolock, "sleep_s": sleep, "tz_min": tz,
            "full_refresh": FULL_REFRESH[full] if full < 3 else "?", "leds": bool(leds), "idle_s": idle,
            "usb_lock": usb_lock, "host_info": host_info, "list_order": list_order, "theme": theme}
CMD_AUDIT_READ, CMD_POINTER_CLICK = 0x23, 0x24
CMD_PAIR_COMMIT, CMD_SECURE, CMD_PAIR_REVEAL, CMD_PAIR_RESUME = 0x30, 0x31, 0x32, 0x33
CMD_DEVICE_PROOF = 0x34          # v7: challenge (32) -> proof key (65) + r (32) + s (32); works locked;
                                 # v10: challenge + 0x01 -> the same + the fingerprint (5)
CMD_BOOT_UPDATE = 0x35           # v8: bootloader self-update: sub 0 begin, 1 write (off u32, bytes), 2 check, 3 install
BOOT_UPDATE_STATUS = ("ok", "nothing staged", "bad offset", "flash error", "firmware too large to stage",
                      "not a bootloader file", "signed with a key the installed bootloader does not trust",
                      "bad signature", "hash differs", "not a bootloader image",
                      "not newer than the installed bootloader", "development bootloader for a release device",
                      "not confirmed on the device", "supply voltage low", "bootloader pages write-protected")
PROOF_DOMAIN = b"InkVault device proof v1"


FP_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"   # no I, L, O, U (app/ui/fp_art.c)


def fp_code(fp):
    """The device fingerprint (5 bytes, DEVICE_PROOF v10) as the device writes it: "7K3Q-9XAB"."""
    if len(fp) != 5:
        raise ValueError("fingerprint: 5 bytes")
    v = int.from_bytes(bytes(fp), "big")
    c = "".join(FP_ALPHABET[(v >> (35 - 5 * i)) & 31] for i in range(8))
    return c[:4] + "-" + c[4:]


def verify_device_proof(challenge, answer):
    """The device's answer to DEVICE_PROOF -> (key bytes, signature valid). Raises ValueError on a bad length."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    if len(challenge) != 32 or len(answer) != 129:
        raise ValueError("device proof: bad length")
    key, r, s = bytes(answer[:65]), int.from_bytes(answer[65:97], "big"), int.from_bytes(answer[97:129], "big")
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key)
        pub.verify(encode_dss_signature(r, s), PROOF_DOMAIN + bytes(challenge), ec.ECDSA(hashes.SHA256()))
        return key, True
    except (ValueError, InvalidSignature):
        return key, False

# status byte
OK, FRAME, DENIED, VALUE, BUSY, PENDING, LOCKED, NO_SESSION, NOT_FOUND = 0, 3, 4, 5, 6, 7, 8, 9, 10
NO_FILL, NOT_PAIRED = 16, 17
BAD_LENGTH = 2
UNKNOWN = 1                 # unknown command (older firmware)
STATUS = {0: "OK", 1: "unknown command", 2: "bad length", 3: "bad frame", 4: "denied",
          5: "bad value", 6: "busy (another request or the device screen is busy)", 7: "pending",
          8: "vault locked: unlock it on the device", 9: "no session", 10: "no such entry",
          11: "vault full", 12: "no request", 13: "device error",
          14: "no backup words on the device", 15: "the backup does not match",
          16: "no active fill (ended or expired)", 17: "this device is paired with a computer: pair this one too (6-digit code on both screens)"}

# FILL_BEGIN refusal reasons (status 4 + reason)
REASON_USER, REASON_PHISHING, REASON_NO_ENTRY, REASON_TIMEOUT, REASON_CANCELLED = 1, 2, 3, 4, 5
REASON_NEW_CONFIRM = 6     # the flow grant does not cover this step (moved host, field again, TTL, steps)
REASON_SHOP_TOO_LONG = 7   # the shop host does not fit the card screen in full
REASONS = {1: "refused on the device", 2: "blocked: the page looks like another site",
           3: "no entry on the device for this site", 4: "no answer on the device (timeout)",
           5: "cancelled (vault locked, cancel or USB reset)",
           6: "the sign-in needs a new confirmation on the device",
           7: "the shop's address is too long to show on the device"}

KINDS = {"login": 1, "totp": 2, "change_password": 3, "identity_form": 4, "card_form": 5}
RISKS = {"low": 0, "medium": 1, "high": 2}
PROFILES = {None: 0, "personal": 1, "work": 2}
AFTER = {None: 0, "none": 0, "tab": 1, "enter": 2}

FIELD_TYPES = {
    "other": 0, "username": 1, "email": 2, "password": 3, "current_password": 4,
    "new_password": 5, "totp": 6,
    "given_name": 16, "family_name": 17, "full_name": 18, "street": 19, "city": 20,
    "postal_code": 21, "country": 22, "phone": 23, "birth_date": 24, "id_number": 25,
    # payment card (no CVV type: the owner types the security code)
    "cc_name": 26, "cc_number": 27, "cc_exp": 28, "cc_exp_month": 29, "cc_exp_year": 30, "cc_exp_year4": 31,
}
FIELD_NAMES = {v: k for k, v in FIELD_TYPES.items()}
IDENTITY_TYPES = frozenset(range(16, 26))
CARD_TYPES = frozenset(range(26, 32))
# typed in guarded chunks by the device
SECRET_TYPES = frozenset({3, 4, 5, 6, 24, 25, 27})   # passwords, totp, birth_date, id_number, cc_number

# which field types a plan kind may contain (besides "other")
ALLOWED = {
    1: {1, 2, 3, 4, 6},                          # login
    2: {6},                                      # totp
    3: {1, 2, 4, 5},                             # change_password
    4: set(IDENTITY_TYPES) | {2},                # identity_form
    5: set(CARD_TYPES),                          # card_form
}

# entry types and identity field tags (firmware app/vault/entries.h)
ENTRY_PASSWORD, ENTRY_TOTP, ENTRY_NOTE, ENTRY_KEY, ENTRY_IDENTITY = 1, 2, 3, 4, 5
ENTRY_CARD = 6              # payment card
ENTRY_PASSKEY = 7           # FIDO2 passkey (fw FIDO builds): site, user, credential id; never changed over the link
CARD_TAGS = {"holder": 44, "number": 45, "expiry": 46, "last4": 47}   # last4: GET only (computed, never PUT)
TAG_CARD_LAST4 = CARD_TAGS["last4"]


def card_number_ok(number):
    """12..19 digits with a valid Luhn check digit (the device refuses anything else)."""
    if not isinstance(number, str) or not number.isdigit() or not 12 <= len(number) <= 19:
        return False
    total = 0
    for i, c in enumerate(reversed(number)):
        v = int(c) * (2 if i % 2 else 1)
        total += v - 9 if v > 9 else v
    return total % 10 == 0


def card_expiry_ok(expiry):
    """"MM/YY" with month 01..12."""
    return (isinstance(expiry, str) and len(expiry) == 5 and expiry[2] == "/" and expiry[:2].isdigit()
            and expiry[3:].isdigit() and 1 <= int(expiry[:2]) <= 12)


def wrap_domain(d, width, max_lines):
    """The device's card-screen host wrapping (fill_policy.c fill_wrap_domain): labels keep their dot,
    packed into lines of <= width; a longer label is cut after its last '-' within width, else at width.
    Returns the lines, or None when more than max_lines are needed."""
    lines, cur, i = [], None, 0
    while i < len(d):
        e = d.find(".", i)
        e = len(d) if e < 0 else e + 1
        while i < e:
            piece = d[i:e]
            if cur is not None and len(lines[-1]) + len(piece) <= width:
                lines[-1] += piece
                i = e
                break
            if len(lines) >= max_lines:
                return None
            take = len(piece)
            if take > width:
                cut = d.rfind("-", i, i + width)
                take = cut - i + 1 if cut >= i else width
            lines.append(d[i:i + take])
            cur = None if take < len(piece) else True
            i += take
    return lines


def card_screen_fits(domain):
    """The device shows the shop host in full (2 lines of 15 or 4 lines of 20) or refuses (reason 7)."""
    return wrap_domain(domain, 15, 2) is not None or wrap_domain(domain, 20, 4) is not None


def card_fields(holder, number, expiry):
    """PUT fields [(tag, bytes)] for a card (PlanError for what the device would refuse)."""
    number = (number or "").replace(" ", "")
    if not card_number_ok(number):
        raise PlanError("card number: 12..19 digits with a valid check digit")
    if not card_expiry_ok(expiry):
        raise PlanError("card expiry: MM/YY")
    f = [(CARD_TAGS["number"], number.encode()), (CARD_TAGS["expiry"], expiry.encode())]
    if holder and any(ord(c) < 0x20 or ord(c) == 0x7F for c in holder):
        raise PlanError("card holder: no control characters")
    if holder:
        f.insert(0, (CARD_TAGS["holder"], holder.encode("utf-8")[:64]))
    return f
IDENTITY_TAGS = {"given_name": 32, "family_name": 33, "full_name": 34, "street": 35, "city": 36,
                 "postal_code": 37, "country": 38, "phone": 39, "email": 40, "birth_date": 41,
                 "id_number": 42, "profile": 43}

TAG_EXPIRES = 13            # u32 LE unix UTC seconds, 2000..2100 (public; length 0 removes)
TAG_PINNED = 14             # u8 1: at the top of the device's entry list (public; length 0 unpins; firmware 0.15)
TAG_CHANGED = 15            # u32 LE unix UTC: when the password was last set (public, read-only: the device stamps it;
                            # a PUT with it is refused; firmware 1.0)
T_EXPIRES = TAG_EXPIRES     # alias (app)
EXPIRES_MIN, EXPIRES_MAX = 946684800, 4102444800
EXPIRY_SOON_DAYS = 7        # the device's "!" marker below this many days
EXP_NONE = 0x7FFF           # FILL_OK exp_days: no date or the device clock is not valid

MAX_DOMAIN, MAX_LOOKS_LIKE, MAX_FIELDS = 100, 40, 16


def encode_expires(unix_s):
    """Expiry date PUT field value (tag 13); None -> b"" (remove the date)."""
    if unix_s is None:
        return b""
    if isinstance(unix_s, str):                     # "YYYY-MM-DD" (demo vault): that day, 00:00 UTC
        import calendar
        import time as _t
        unix_s = calendar.timegm(_t.strptime(unix_s, "%Y-%m-%d"))
    unix_s = int(unix_s)
    if not EXPIRES_MIN <= unix_s <= EXPIRES_MAX:
        raise PlanError("expires: unix seconds 2000..2100")
    return struct.pack("<I", unix_s)


def expiry_days(expires, now):
    """Days left like the device (rounded up; expired: -1 - whole days since)."""
    if expires > now:
        return int((expires - now + 86399) // 86400)
    return -1 - int((now - expires) // 86400)


class PlanError(ValueError):
    """The plan cannot be sent as a FILL request (malformed, or kind 'unknown')."""


SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "schema", "fill_plan.schema.json")
_validator = None


def _schema_errors(plan):
    """First JSON-schema error of the plan, or None (also None if jsonschema is not installed)."""
    global _validator
    if _validator is None:
        try:
            import jsonschema
            with open(SCHEMA_PATH, encoding="utf-8") as f:
                _validator = jsonschema.Draft202012Validator(json.load(f))
        except ImportError:
            _validator = False
    if not _validator:
        return None
    err = next(iter(_validator.iter_errors(plan)), None)
    return None if err is None else "%s: %s" % ("/".join(str(p) for p in err.absolute_path) or "plan", err.message)


def plan_domain(plan):
    """Domain sent to the device: the page host for browsers, app:<id> for native apps."""
    app = plan.get("app") or {}
    dom = app.get("domain")
    if dom and app.get("url"):                    # the two must agree
        from .policy import host_of_url
        if host_of_url(app["url"]) != dom.strip().lower().rstrip("."):
            raise PlanError("app.url host %r differs from app.domain %r" % (host_of_url(app["url"]), dom))
    if not dom and app.get("kind") in ("native", "terminal") and app.get("name"):
        name = app["name"].strip().lower()
        dom = "app:" + "".join(c if (c.isascii() and c.isalnum()) or c in ":._-" else "-" for c in name)
    if not dom:
        raise PlanError("plan has no domain (app.domain) and no native app name")
    dom = dom.strip().lower().rstrip(".")
    if dom.startswith("app:"):
        ok = len(dom) > 4 and all((c.isascii() and c.isalnum() and not c.isupper()) or c in ":._-" for c in dom)
    else:
        ok = all(c.isalnum() and c.isascii() or c in "-." for c in dom) and ":" not in dom
    if not ok or not 1 <= len(dom) <= MAX_DOMAIN:
        raise PlanError("domain %r is not a lower-case host name (1..%d ASCII)" % (dom, MAX_DOMAIN))
    return dom


def check_bind(bind):
    """Binding for an entry: a lower-case host name or app:<id> with [a-z0-9:._-]."""
    b = (bind or "").strip().lower().rstrip(".")
    if b.startswith("app:"):
        ok = len(b) > 4 and all((c.isascii() and c.isalnum()) or c in ":._-" for c in b)
    else:
        ok = bool(b) and all((c.isascii() and c.isalnum()) or c in "-." for c in b)
    if not ok or len(b) > MAX_DOMAIN:
        raise PlanError("binding %r is not a host name or app:<id>" % bind)
    return b


def plan_to_request(plan):
    """Fill plan v1 (dict) -> dict of wire values. Raises PlanError for anything that is not a
    valid, fillable plan: JSON schema (when jsonschema is installed), then the wire rules."""
    if not isinstance(plan, dict):
        raise PlanError("plan is not a JSON object")
    err = _schema_errors(plan)
    if err:
        raise PlanError("plan does not match fill_plan.schema.json: " + err)
    try:
        return _plan_to_request(plan)
    except PlanError:
        raise
    except (TypeError, AttributeError, KeyError, ValueError, UnicodeError) as e:
        raise PlanError("malformed plan: %s" % e)


def _plan_to_request(plan):
    if plan.get("v") != 1:
        raise PlanError("unsupported plan version %r" % plan.get("v"))
    page = plan.get("page") or {}
    kind = KINDS.get(page.get("kind"))
    if kind is None:
        raise PlanError("page kind %r cannot be filled" % page.get("kind"))
    risk = RISKS.get((page.get("phishing") or {}).get("risk"))
    if risk is None:
        raise PlanError("phishing.risk missing or invalid")
    if plan.get("profile") not in PROFILES:
        raise PlanError("profile %r invalid" % plan.get("profile"))
    profile = PROFILES[plan.get("profile")]
    looks = (page.get("looks_like") or "").encode("utf-8")[:MAX_LOOKS_LIKE]
    fields = plan.get("fields") or []
    if not 1 <= len(fields) <= MAX_FIELDS:
        raise PlanError("plan needs 1..%d fields" % MAX_FIELDS)
    types = []
    for f in fields:
        t = FIELD_TYPES.get(f.get("type"))
        if t is None:
            raise PlanError("unknown field type %r" % f.get("type"))
        if t and t not in ALLOWED[kind]:
            raise PlanError("field type %r not allowed in a %s plan" % (f["type"], page["kind"]))
        if f.get("after", "none") not in AFTER:
            raise PlanError("field after %r invalid" % f.get("after"))
        types.append(t)
    if not any(types):
        raise PlanError("plan has only 'other' fields")
    if kind == KINDS["card_form"]:            # https / demo host, full shop host (the device refuses the same)
        dom = plan_domain(plan)
        if dom.startswith("app:") or all(c.isdigit() or c == "." for c in dom):
            raise PlanError("a card is only for a shop's web host (no app id, no IP address)")
        if types.count(FIELD_TYPES["cc_number"]) > 1:
            raise PlanError("a card plan has at most one card-number field")
        if any(f.get("after", "none") != "none" for f in fields) or plan.get("submit", "none") != "none":
            raise PlanError("card fields are typed with after = none and never submitted")
    return {"kind": kind, "risk": risk, "profile": profile, "domain": plan_domain(plan),
            "looks_like": looks.decode("utf-8", "ignore"), "types": types,
            "after": [AFTER[f.get("after", "none")] for f in fields]}


FLOW_DEFAULT = {"max_steps": 3, "ttl_s": 120}


def check_flow(flow, req):
    """Flow grant parameters -> (max_steps, ttl_s); only for login / 2FA plans."""
    f = dict(FLOW_DEFAULT, **(flow if isinstance(flow, dict) else {}))
    if req["kind"] not in (KINDS["login"], KINDS["totp"]):
        raise PlanError("a flow grant is only for sign-in (login / totp) plans")
    if not 1 <= f["max_steps"] <= 5 or not 1 <= f["ttl_s"] <= 180:
        raise PlanError("flow: max_steps 1..5, ttl_s 1..180")
    return f["max_steps"], f["ttl_s"]


def encode_fill_begin(req, flow=None):
    d = req["domain"].encode("ascii")
    b = req["looks_like"].encode("utf-8")
    p = (struct.pack("<BBB", req["kind"], req["risk"], req["profile"]) + bytes([len(d)]) + d
         + bytes([len(b)]) + b + bytes([len(req["types"])]) + bytes(req["types"]))
    if flow:
        steps, ttl = check_flow(flow, req)
        p += bytes([1, steps, ttl])
    return p


def encode_fill_step(fill_id, domain, kind, indices):
    d = domain.strip().lower().rstrip(".").encode("ascii")
    k = KINDS[kind] if isinstance(kind, str) else kind
    return bytes([fill_id, len(d)]) + d + bytes([k, len(indices)]) + bytes(indices)


def decode_fill_begin(p):
    """Inverse of encode_fill_begin, for tests only (raises ValueError on short input)."""
    if len(p) < 6:
        raise ValueError("FILL_BEGIN too short")
    kind, risk, profile, dl = p[0], p[1], p[2], p[3]
    i = 4 + dl
    if len(p) < i + 2:
        raise ValueError("bad FILL_BEGIN length")
    domain = p[4:i].decode("ascii")
    bl = p[i]
    if len(p) < i + 2 + bl:
        raise ValueError("bad FILL_BEGIN length")
    looks = p[i + 1:i + 1 + bl].decode("utf-8")
    i += 1 + bl
    n = p[i]
    types = list(p[i + 1:i + 1 + n])
    if len(p) != i + 1 + n:
        raise ValueError("bad FILL_BEGIN length")
    return {"kind": kind, "risk": risk, "profile": profile, "domain": domain,
            "looks_like": looks, "types": types}


def decode_fill_ok(data):
    """POLL answer of an allowed FILL_BEGIN -> (fill_id, n, title)."""
    fill_id, n, tl = data[0], data[1], data[2]
    return fill_id, n, data[3:3 + tl].decode("utf-8", "replace")


def decode_fill_ok_expiry(data):
    """The optional exp_days i16 after the title -> int days (< 0 expired) or None."""
    tl = data[2]
    if len(data) < 5 + tl:
        return None
    (d,) = struct.unpack("<h", data[3 + tl:5 + tl])
    return None if d == EXP_NONE else d


# GET_INFO flags bits 9..12: what this firmware build can do (CMake options)
CAPS = {"secure_link": 1 << 9, "flow_grant": 1 << 10, "new_password": 1 << 11, "audit": 1 << 12,
        "expiry": 1 << 14, "host_status": 1 << 15}
PIN_OFF = 1 << 13          # development build: the console can unlock the vault (app "debug: PIN off")


def decode_caps(flags):
    """GET_INFO flags -> {"secure_link", "flow_grant", "new_password", "audit", "expiry": bool}. Firmware before
    0.13 build info reports none of them (all False): probe or fall back per page."""
    return {k: bool(flags & bit) for k, bit in CAPS.items()}


# -- audit log (AUDIT_READ 0x23) -----------------------------------------------------------------
AUDIT_RESULTS = {1: "typed", 2: "partial", 3: "nothing", 4: "refused", 5: "blocked", 6: "no_entry",
                 7: "timeout", 8: "step", 9: "moved", 10: "manual", 11: "pw_saved", 12: "pw_kept",
                 13: "import"}
KIND_NAMES = {v: k for k, v in KINDS.items()}


def decode_audit_record(b):
    """One audit record (firmware vault/audit.h) -> dict; never contains a secret."""
    no, t, flags, result, reason, kind, step, n = struct.unpack_from("<IIBBBBBB", b, 0)
    i = 14
    types = list(b[i:i + n])
    i += n
    (done,) = struct.unpack_from("<H", b, i)
    i += 2
    strs = []
    for _ in range(3):
        ln = b[i]
        strs.append(bytes(b[i + 1:i + 1 + ln]).decode("utf-8", "replace"))
        i += 1 + ln
    return {"no": no, "time": t if flags & 1 else None, "result": AUDIT_RESULTS.get(result, "?"),
            "reason": reason or None, "kind": KIND_NAMES.get(kind), "step": step,
            "types": [FIELD_NAMES.get(x, "other") for x in types],
            "done": [FIELD_NAMES.get(types[k], "other") for k in range(n) if done >> k & 1],
            "domain": strs[0], "title": strs[1], "note": strs[2]}


def decode_audit_read(d):
    """AUDIT_READ response -> (newest number, [records])."""
    (last,) = struct.unpack_from("<I", d, 0)
    out, i = [], 4
    while i < len(d):
        ln = d[i]
        out.append(decode_audit_record(d[i + 1:i + 1 + ln]))
        i += 1 + ln
    return last, out
