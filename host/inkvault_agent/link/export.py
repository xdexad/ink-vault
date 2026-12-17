"""Export decrypted vault entries (backupfile.decrypt) for a browser or another password manager.

Formats:

- browser: CSV with the columns name, url, username, password, note. Chrome, Edge, Brave, Opera, Vivaldi,
  Firefox and Safari import it (Passwords -> Import). Only logins with a web address (http / https).
- bitwarden: Bitwarden's CSV (logins with their 2FA as an otpauth URI, secure notes); Proton Pass and
  1Password import it too.
- keepassxc: CSV with Group, Title, Username, Password, URL, Notes, TOTP (KeePassXC: Database -> Import
  -> CSV; KeePass 2 maps the same columns).
- txt: one readable block per entry, everything included (print it for a safe, then destroy the file).
- json: the vault JSON format of host/demo_vault.json, which `load-vault` reads back into a device.
- totp-qr: an HTML page with one QR code per 2FA secret (otpauth URI), to scan with an authenticator app on a
  phone. Open it in a browser, scan, close and delete it. Nothing in it loads from the network.

Every format holds secrets in clear text. Files are created with mode 0600 and never overwritten unless
asked; delete them when done.
"""
import csv
import io
import json
import os
import time
from urllib.parse import quote, urlencode

FORMATS = ("browser", "bitwarden", "keepassxc", "txt", "json", "totp-qr")
IDENTITY_KEYS = ("given_name", "family_name", "full_name", "street", "city", "postal_code", "country",
                 "phone", "email", "birth_date", "id_number")


def otpauth_uri(e):
    """otpauth://totp/... for an entry's 2FA secret, or ''."""
    t = e.get("totp")
    if not t:
        return ""
    label = e.get("title", "")
    if e.get("user"):
        label += ":" + e["user"]
    q = {"secret": t["secret"], "issuer": e.get("title", "")}
    if t.get("digits", 6) != 6:
        q["digits"] = t["digits"]
    if t.get("period", 30) != 30:
        q["period"] = t["period"]
    if t.get("algorithm", "SHA1") != "SHA1":
        q["algorithm"] = t["algorithm"]
    return "otpauth://totp/%s?%s" % (quote(label, safe=":@"), urlencode(q))


def is_web(url):
    return (url or "").lower().startswith(("https://", "http://"))


def _csv(header, rows):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


def to_browser(entries):
    """(text, skipped titles): logins with a web address."""
    rows, skipped = [], []
    for e in entries:
        if e["type"] != "password" or not e.get("password") or not is_web(e.get("url")):
            skipped.append(e.get("title", "?"))
            continue
        rows.append([e.get("title", ""), e["url"], e.get("user", ""), e["password"], e.get("notes", "")])
    return _csv(["name", "url", "username", "password", "note"], rows), skipped


def to_bitwarden(entries):
    rows, skipped = [], []
    for e in entries:
        fav = "1" if e.get("pinned") else ""
        if e["type"] in ("password", "totp"):
            rows.append(["", fav, "login", e.get("title", ""), e.get("notes", ""), "", "0", e.get("url", ""),
                         e.get("user", ""), e.get("password", ""), otpauth_uri(e)])
        elif e["type"] == "note":
            rows.append(["", fav, "note", e.get("title", ""), e.get("notes", ""), "", "0", "", "", "", ""])
        else:
            skipped.append(e.get("title", "?"))
    return _csv(["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username",
                 "login_password", "login_totp"], rows), skipped


def to_keepassxc(entries):
    rows, skipped = [], []
    for e in entries:
        if e["type"] in ("password", "totp", "note"):
            group = {"note": "Notes", "totp": "2FA"}.get(e["type"], "InkVault")
            rows.append([group, e.get("title", ""), e.get("user", ""), e.get("password", ""), e.get("url", ""),
                         e.get("notes", ""), otpauth_uri(e)])
        else:
            skipped.append(e.get("title", "?"))
    return _csv(["Group", "Title", "Username", "Password", "URL", "Notes", "TOTP"], rows), skipped


def to_txt(entries, info=None):
    out = ["InkVault export%s - %d entries - CLEAR TEXT, destroy after use" % (
        (", backup of " + time.strftime("%Y-%m-%d", time.gmtime(info["created"]))) if info and info.get("created")
        else "", len(entries)), ""]
    for e in entries:
        out.append("== %s (%s)%s" % (e.get("title", "?"), e["type"], "  [pinned]" if e.get("pinned") else ""))
        for k in ("user", "password", "url"):
            if e.get(k):
                out.append("   %-10s %s" % (k, e[k]))
        if e.get("totp"):
            t = e["totp"]
            out.append("   %-10s %s (%d digits, %d s, %s)" % ("2fa", t["secret"], t["digits"], t["period"],
                                                             t["algorithm"]))
        for k in IDENTITY_KEYS + ("profile", "holder", "number", "expiry"):
            if e.get(k):
                out.append("   %-10s %s" % (k.replace("_", " "), e[k]))
        if e.get("expires"):
            out.append("   %-10s %s" % ("expires", time.strftime("%Y-%m-%d", time.gmtime(e["expires"]))))
        if e.get("notes"):
            out.append("   notes:")
            out += ["      " + ln for ln in e["notes"].splitlines()]
        out.append("")
    return "\n".join(out), []


def to_json(entries, info=None):
    keep = [{k: v for k, v in e.items() if k not in ("id", "password_set")} for e in entries]
    doc = {"note": "InkVault export: CLEAR TEXT secrets. Load back with: python3 -m inkvault_agent.link "
                   "load-vault FILE", "entries": keep}
    if info:
        doc["backup"] = info
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n", []


def to_totp_qr(entries, info=None):
    """A self-contained HTML page: a QR code and the account name for each entry with a 2FA secret."""
    from html import escape
    from . import qr
    cards, skipped = [], []
    for e in entries:
        uri = otpauth_uri(e)
        if not uri:
            skipped.append(e.get("title", "?"))
            continue
        name = e.get("title", "?") + ((" · " + e["user"]) if e.get("user") else "")
        t = e["totp"]
        extra = "" if (t.get("digits", 6), t.get("period", 30), t.get("algorithm", "SHA1")) == (6, 30, "SHA1") else \
            "<small>%d digits · %d s · %s</small>" % (t.get("digits", 6), t.get("period", 30), escape(t.get("algorithm", "SHA1")))
        cards.append('<figure>%s<figcaption>%s%s</figcaption></figure>' % (
            qr.to_svg(qr.encode(uri), scale=4, title=name), escape(name), extra))
    when = time.strftime("%Y-%m-%d", time.gmtime(info["created"])) if info and info.get("created") else ""
    page = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>InkVault 2FA codes - CLEAR TEXT</title>
<style>body{font:15px system-ui,sans-serif;margin:2em;color:#111;background:#fff}
.warn{border:2px solid #b00;padding:.6em 1em;max-width:46em}main{display:flex;flex-wrap:wrap;gap:1.5em;margin-top:1.5em}
figure{margin:0;text-align:center;width:min-content}figcaption{margin-top:.3em;word-break:break-word}
small{display:block;color:#555}@media print{.warn{border-color:#000}}</style></head><body>
<h1>2FA secrets%s</h1>
<p class="warn"><b>Clear text.</b> Each code below is a 2FA secret. Scan the ones you need with the authenticator
app on your phone (add account, scan QR code), then close this page and delete the file. Do not print or share it.</p>
<main>%s</main>
</body></html>
""" % ((" from the backup of " + when) if when else "", "\n".join(cards) or "<p>No 2FA secrets in this backup.</p>")
    return page, skipped


def render(entries, fmt, info=None):
    """(text, skipped titles) of the entries in one of FORMATS."""
    if fmt == "browser":
        return to_browser(entries)
    if fmt == "bitwarden":
        return to_bitwarden(entries)
    if fmt == "keepassxc":
        return to_keepassxc(entries)
    if fmt == "txt":
        return to_txt(entries, info)
    if fmt == "json":
        return to_json(entries, info)
    if fmt == "totp-qr":
        return to_totp_qr(entries, info)
    raise ValueError("unknown export format %r (one of %s)" % (fmt, ", ".join(FORMATS)))


def write_private(path, data, force=False):
    """Create a file only its owner can read (0600); an existing file is kept unless force."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | (0 if force else os.O_EXCL)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)
