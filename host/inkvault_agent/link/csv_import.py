"""Import passwords exported as CSV by a browser or another password manager.

Formats (recognised by the header line):

- Chrome / Edge / Brave / Opera / Vivaldi: name, url, username, password[, note]
- Firefox: url, username, password, httpRealm, formActionOrigin, guid, ...
- Safari / macOS Passwords: Title, URL, Username, Password, Notes, OTPAuth
- Bitwarden: folder, favorite, type, name, notes, fields, reprompt, login_uri, login_username,
  login_password, login_totp (rows of type "login"; type "note" becomes a note entry)
- KeePassXC: Group, Title, Username, Password, URL, Notes, TOTP, ...
- 1Password 8: Title, Url, Username, Password, OTPAuth, Favorite, Archived, Tags, Notes (archived rows
  are skipped)
- Proton Pass: type, name, url, email, username, password, note, totp, ... (rows of type "login", type
  "note" becomes a note entry; the e-mail address is the user name when the user name is empty)
- Dashlane: username, username2, username3, title, password, note, url, category, otpSecret
- LastPass: url, username, password, totp, extra, name, grouping, fav (secure notes, url "http://sn",
  become note entries)
- any other file with a header naming at least a password column and a title, name or URL column

Each row becomes a password entry in the demo vault format (vault_loader.entry_fields): title, user,
password, url, notes and an optional TOTP; a secure note becomes a note entry (title and text, read on the
device by holding SHOW). A favourite (Bitwarden, 1Password, LastPass) is pinned to the top of the device's
list on firmware 0.15 and later. The device types passwords with a US keyboard layout, so a
user name or password outside printable ASCII is reported and skipped, never changed. Notes longer than one
PUT request follow it with APPEND (link v6, up to 3900 bytes); older firmware gets them cut to one request. The file is read in memory only; nothing is written to disk.

import_entries() adds the new rows with one confirmation on the device per 250 entries (IMPORT, firmware
0.14); on older firmware every entry is confirmed on its own. A row whose title is already on the device is
skipped, so running the same import again adds nothing twice.
"""
import base64
import csv
import io
from urllib.parse import parse_qs, urlsplit

from . import LinkError, framing, wire
from .vault_loader import entry_fields

TITLE_MAX = 64
NOTES_TAG = 5
FORMATS = {
    "chrome": {"title": "name", "url": "url", "user": "username", "password": "password", "notes": "note"},
    "firefox": {"url": "url", "user": "username", "password": "password"},
    "safari": {"title": "title", "url": "url", "user": "username", "password": "password", "notes": "notes",
               "totp": "otpauth"},
    "bitwarden": {"title": "name", "url": "login_uri", "user": "login_username", "password": "login_password",
                  "notes": "notes", "totp": "login_totp", "kind": "type", "fav": "favorite"},
    "keepassxc": {"title": "title", "url": "url", "user": "username", "password": "password", "notes": "notes",
                  "totp": "totp", "group": "group"},
    "1password": {"title": "title", "url": "url", "user": "username", "password": "password", "notes": "notes",
                  "totp": "otpauth", "archived": "archived", "fav": "favorite"},
    "protonpass": {"title": "name", "url": "url", "user": "username", "email": "email", "password": "password",
                   "notes": "note", "totp": "totp", "kind": "type"},
    "dashlane": {"title": "title", "url": "url", "user": "username", "email": "username2", "password": "password",
                 "notes": "note", "totp": "otpsecret"},
    "lastpass": {"title": "name", "url": "url", "user": "username", "password": "password", "notes": "extra",
                 "totp": "totp", "group": "grouping", "fav": "fav"},
}
GENERIC = {"title": ("title", "name", "entry", "account"), "url": ("url", "uri", "website", "login_uri", "site"),
           "user": ("username", "user", "login", "login_username", "email"),
           "password": ("password", "pass", "login_password"), "notes": ("notes", "note", "comments", "extra"),
           "totp": ("totp", "otp", "otpauth", "login_totp", "otpsecret")}


class ImportError_(Exception):
    """The file cannot be imported at all (not a CSV, no password column)."""


def detect(header):
    """Lower-case column names -> format name ("generic" if only the columns can be matched)."""
    h = [c.strip().lower() for c in header]
    s = set(h)
    if {"login_uri", "login_username", "login_password"} <= s:
        return "bitwarden"
    if {"httprealm", "formactionorigin"} <= s:
        return "firefox"
    if {"group", "title", "username", "password"} <= s:
        return "keepassxc"
    if {"otpauth", "archived", "title", "username", "password"} <= s:
        return "1password"
    if {"type", "name", "email", "username", "password", "vault"} <= s:
        return "protonpass"
    if {"username2", "title", "password", "otpsecret"} <= s:
        return "dashlane"
    if {"extra", "grouping", "name", "username", "password"} <= s:
        return "lastpass"
    if {"otpauth", "title", "url", "username", "password"} <= s:
        return "safari"
    if {"name", "url", "username", "password"} <= s:
        return "chrome"
    if any(c in s for c in GENERIC["password"]) and (any(c in s for c in GENERIC["title"]) or
                                                     any(c in s for c in GENERIC["url"])):
        return "generic"
    raise ImportError_("not a password export: the header needs a password column and a title, name or URL")


def _columns(fmt, header):
    h = [c.strip().lower() for c in header]
    if fmt == "generic":
        cols = {}
        for key, names in GENERIC.items():
            for n in names:
                if n in h:
                    cols[key] = n
                    break
        return cols
    return dict(FORMATS[fmt])


def _host(url):
    try:
        host = urlsplit(url if "://" in url else "https://" + url).hostname or ""
    except ValueError:
        return ""
    return host[4:] if host.startswith("www.") else host


def _totp(value):
    """otpauth://totp/... URI or a bare base32 secret -> demo vault totp dict, or None."""
    v = (value or "").strip()
    if not v:
        return None
    if v.lower().startswith("otpauth://"):
        u = urlsplit(v)
        if u.netloc.lower() != "totp":
            raise ValueError("only TOTP (not HOTP) codes are supported")
        q = {k.lower(): vals[0] for k, vals in parse_qs(u.query).items()}
        secret = q.get("secret", "")
        t = {"secret": secret, "digits": int(q.get("digits", 6)), "period": int(q.get("period", 30)),
             "algorithm": q.get("algorithm", "SHA1").upper()}
    else:
        t = {"secret": v, "digits": 6, "period": 30, "algorithm": "SHA1"}
    sec = t["secret"].replace(" ", "").upper()
    raw = base64.b32decode(sec + "=" * (-len(sec) % 8))     # ValueError (binascii.Error) if not base32
    if not 10 <= len(raw) <= 64:
        raise ValueError("TOTP secret of %d bytes (10..64 supported)" % len(raw))
    if t["digits"] not in (6, 7, 8) or not 10 <= t["period"] <= 300 or t["algorithm"] not in ("SHA1", "SHA256",
                                                                                              "SHA512"):
        raise ValueError("TOTP parameters not supported")
    t["secret"] = sec
    return t


def _printable(s):
    return all(0x20 <= ord(c) <= 0x7E for c in s)


def _cut_utf8(s, n):
    b = s.encode("utf-8")[:n]
    return b.decode("utf-8", "ignore")


def parse(text):
    """CSV text -> (format, entries, skipped). entries: demo vault dicts (type "password");
    skipped: [(row number, title, reason)]."""
    if text.startswith("﻿"):
        text = text[1:]
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        raise ImportError_("empty file")
    fmt = detect(rows[0])
    cols = _columns(fmt, rows[0])
    index = {c.strip().lower(): i for i, c in enumerate(rows[0])}

    def get(row, key):
        name = cols.get(key)
        i = index.get(name) if name else None
        return row[i].strip() if i is not None and i < len(row) else ""

    entries, skipped = [], []
    for n, row in enumerate(rows[1:], start=2):
        if not any(c.strip() for c in row):
            continue
        kind = get(row, "kind").lower()
        fav = get(row, "fav").lower() in ("1", "true", "yes")
        secure_note = (fmt in ("bitwarden", "protonpass") and kind == "note") or \
            (fmt == "lastpass" and get(row, "url").lower() == "http://sn")
        if secure_note:                          # a secure note: a note entry, readable on the device (hold SHOW)
            title, notes = get(row, "title"), _lines(get(row, "notes"))
            if not title or not notes:
                skipped.append((n, title, "empty secure note"))
                continue
            e = {"type": "note", "title": _cut_utf8(title, TITLE_MAX), "notes": notes}
            if fav:
                e["pinned"] = True
            entries.append(e)
            continue
        if fmt in ("bitwarden", "protonpass") and kind not in ("", "login"):
            skipped.append((n, get(row, "title"), "not a login (%s)" % kind))
            continue
        url, user, password = get(row, "url"), get(row, "user") or get(row, "email"), get(row, "password")
        title = get(row, "title") or _host(url) or url
        if get(row, "archived").lower() in ("true", "1", "yes"):
            skipped.append((n, title, "archived"))
            continue
        if fmt == "keepassxc" and get(row, "group").lower().endswith("recycle bin"):
            skipped.append((n, title, "in the recycle bin"))
            continue
        if not title:
            skipped.append((n, "", "no title and no URL"))
            continue
        if not password:
            skipped.append((n, title, "no password"))
            continue
        if not _printable(password) or not _printable(user):
            skipped.append((n, title, "user name or password outside printable ASCII (the device types a US layout)"))
            continue
        try:
            totp = _totp(get(row, "totp"))
        except (ValueError, TypeError) as e:
            skipped.append((n, title, "TOTP: %s" % e))
            continue
        e = {"type": "password", "title": _cut_utf8(title, TITLE_MAX), "user": user, "password": password,
             "url": url}
        if totp:
            e["totp"] = totp
        notes = _lines(get(row, "notes"))
        if notes:
            e["notes"] = notes
        if fav:
            e["pinned"] = True                  # a favourite: pinned to the top of the device's list (firmware 0.15)
        entries.append(e)
    return fmt, entries, skipped


def _lines(text):
    """Line breaks as on the device ("\n"): a CSV field keeps "\r\n", which the e-paper would show as '?'."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return parse(f.read())


def unique_titles(entries, taken):
    """Rename entries whose title repeats (in the file or on the device) to "title (user)"; an entry that
    still repeats is dropped. Returns (kept, dropped titles). `taken`: titles already on the device."""
    seen, kept, dropped = set(taken), [], []
    count = {}
    for e in entries:
        count[e["title"]] = count.get(e["title"], 0) + 1
    for e in entries:
        t = e["title"]
        if count[t] > 1 and e.get("user"):
            t = _cut_utf8("%s (%s)" % (t, e["user"]), TITLE_MAX)
        if t in seen:
            dropped.append(t)
            continue
        seen.add(t)
        kept.append(dict(e, title=t))
    return kept, dropped


LINK_OVERHEAD = 21        # bytes the encrypted link adds to a request (device.py refuses longer plain requests)


def _cut_bytes(b, n):
    """The first n bytes of UTF-8 text, never half a character."""
    return b[:n].decode("utf-8", "ignore").encode("utf-8")


def entry_spec(e, pin=True, long_notes=False):
    """(entry type, fields, rest) for PUT: the notes that fit the request go with it, the rest (long notes,
    firmware with APPEND) follows with Device.append; without long notes they are cut to one request.
    None = the other fields alone are too big. pin: carry a favourite as pinned (tag 14; firmware before
    0.15 refuses the tag)."""
    etype, fields = entry_fields(e)
    if pin and e.get("pinned"):
        fields.append((wire.TAG_PINNED, b"\x01"))
    size = 3 + sum(2 + len(v) for _, v in fields)
    limit = framing.MAX_PAYLOAD - LINK_OVERHEAD             # also fits the encrypted link
    if any(len(v) > 255 for _, v in fields) or size > limit:
        return None
    notes = (e.get("notes") or "").encode("utf-8")
    if long_notes:
        notes = _cut_bytes(notes, wire.NOTES_MAX)
    room = min(255, limit - size - 2)
    rest = b""
    if notes and room > 0:
        first = _cut_bytes(notes, room)
        fields.append((NOTES_TAG, first))
        if long_notes:
            rest = notes[len(first):]
    return etype, fields, rest


def put_spec(e, pin=True):
    """(entry type, fields) for PUT, notes cut so that the request fits one frame (None = too big)."""
    spec = entry_spec(e, pin)
    return spec and spec[:2]


def long_notes_supported(dev):
    """The device keeps notes longer than one request (link v6 APPEND; the mocks say so themselves)."""
    try:
        return bool(dev.long_notes())
    except (AttributeError, LinkError):
        return False


def put_entry(dev, etype, fields, rest=b"", on_pending=None):
    """PUT a new entry, then APPEND the rest of its notes. Returns the new id."""
    eid = dev.put(0, etype, fields, on_pending=on_pending)
    if rest:
        dev.append(eid, NOTES_TAG, rest)
    return eid


def pins_supported(dev):
    """Firmware 0.15 or later (or the mock) keeps pinned entries (tag 14)."""
    try:
        fw = dev.info().get("firmware", "")
    except (LinkError, AttributeError):
        return False
    if fw == "mock":
        return True
    try:
        return tuple(int(x) for x in fw.split(".")[:2]) >= (0, 15)
    except ValueError:
        return False


def import_entries(dev, entries, out=print, on_pending=None, dry_run=False):
    """Add the entries that are not on the device yet. Returns (added, skipped titles)."""
    dev.session(on_pending=on_pending)
    pin = pins_supported(dev)
    longn = long_notes_supported(dev)
    have = {title for _, _, _, title in dev.entries()}
    todo, dup = unique_titles(entries, have)
    for t in dup:
        out("skip   %s (already on the device)" % t)
    specs = []
    for e in todo:
        spec = entry_spec(e, pin, longn)
        if spec is None:
            out("skip   %s (too long for one entry)" % e["title"])
            dup.append(e["title"])
            continue
        specs.append((e["title"], spec))
    if dry_run:
        for t, _ in specs:
            out("new    %s" % t)
        return 0, dup
    added = 0
    for start in range(0, len(specs), wire.IMPORT_MAX):
        chunk = specs[start:start + wire.IMPORT_MAX]
        grant = len(chunk) > 1 and dev.import_begin(len(chunk), on_pending=on_pending)
        if len(chunk) > 1 and not grant:
            out("note   this firmware confirms every entry on its own (IMPORT needs firmware 0.14)")
        for title, (etype, fields, rest) in chunk:
            try:
                eid = put_entry(dev, etype, fields, rest, on_pending=on_pending)
            except LinkError as ex:
                out("FAILED %s: %s" % (title, ex))
                if ex.status == wire.LOCKED:
                    return added, dup
                continue
            out("added  %s (id %d)" % (title, eid))
            added += 1
    return added, dup
