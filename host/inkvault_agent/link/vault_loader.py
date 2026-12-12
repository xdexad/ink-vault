"""Load the synthetic demo vault (host/demo_vault.json), or any vault JSON such as an `export --format json`,
into the device over the link (notes too, long ones with APPEND on link v6).

The new entries are confirmed once on the device (IMPORT, firmware 0.14; before that every new
entry is confirmed on its own, hold B4). Entries whose title already exists
are skipped, so the loader can be run again. Identity profiles need firmware with entry
type 5; on older firmware they are skipped with a note.
"""
import base64
import struct

from . import wire
from .mock import DEFAULT_VAULT, load_vault

T_TITLE, T_USER, T_PASSWORD, T_URL = 1, 2, 3, 4
T_TOTP_SECRET, T_TOTP_DIGITS, T_TOTP_PERIOD, T_TOTP_ALGO = 7, 8, 9, 10
ALGOS = {"SHA1": 0, "SHA256": 1, "SHA512": 2}


def entry_fields(e):
    """(entry type, [(tag, bytes)]) for one demo vault entry, or None if not loadable yet."""
    f = [(T_TITLE, e["title"].encode("utf-8"))]
    if e.get("type") in ("password", "totp"):          # "totp": a 2FA-only entry (as a backup export has it)
        for key, tag in (("user", T_USER), ("password", T_PASSWORD), ("url", T_URL)):
            if e.get(key):
                f.append((tag, e[key].encode("utf-8")))
        t = e.get("totp")
        if t:
            sec = t["secret"].replace(" ", "").upper()
            f += [(T_TOTP_SECRET, base64.b32decode(sec + "=" * (-len(sec) % 8))),
                  (T_TOTP_DIGITS, bytes([t.get("digits", 6)])),
                  (T_TOTP_PERIOD, struct.pack("<H", t.get("period", 30))),
                  (T_TOTP_ALGO, bytes([ALGOS[t.get("algorithm", "SHA1").upper()]]))]
        if e.get("expires"):
            f.append((wire.TAG_EXPIRES, wire.encode_expires(e["expires"])))
        return (wire.ENTRY_TOTP if e["type"] == "totp" else wire.ENTRY_PASSWORD), f
    if e.get("type") == "note":                       # a secure note: the text is added by the caller (csv_import)
        return wire.ENTRY_NOTE, f
    if e.get("type") == "card":                       # holder / number (Luhn) / expiry, never a CVV
        return wire.ENTRY_CARD, f + wire.card_fields(e.get("holder"), e.get("number"), e.get("expiry"))
    if e.get("type") == "identity":
        for key, tag in wire.IDENTITY_TAGS.items():
            if key == "profile":
                f.append((tag, bytes([{"personal": 1, "work": 2}[e["profile"]]])))
            elif e.get(key):
                f.append((tag, e[key].encode("utf-8")))
        return wire.ENTRY_IDENTITY, f
    return None


def load(dev, path=None, identities=None, out=print, on_pending=None, base=None):
    """identities: None = only if the device speaks protocol >= 4 with identity profiles (try and report).
    base: demo domain for the *.localhost URLs (None = $INKVAULT_DEMO_BASE or localhost)."""
    from .csv_import import entry_spec, long_notes_supported, pins_supported, put_entry
    vault = load_vault(path or DEFAULT_VAULT, base)
    dev.session(on_pending=on_pending)
    pin, longn = pins_supported(dev), long_notes_supported(dev)
    have = {title for _, _, _, title in dev.entries()}
    added = 0
    todo = []
    for e in vault:
        if e["title"] in have:
            out("skip   %-16s (already on the device)" % e["title"])
            continue
        spec = entry_spec(e, pin, longn) if e.get("type") in ("password", "totp", "note") else entry_fields(e)
        if spec is None or (e.get("type") == "identity" and identities is False):
            out("skip   %-16s (type %s not supported)" % (e["title"], e.get("type")))
            continue
        todo.append((e, spec))
    if len(todo) > 1 and hasattr(dev, "import_begin"):
        dev.import_begin(min(len(todo), wire.IMPORT_MAX), on_pending=on_pending)   # False on older firmware
    for e, spec in todo:
        try:
            eid = put_entry(dev, spec[0], spec[1], spec[2] if len(spec) > 2 else b"", on_pending=on_pending)
        except Exception as ex:                                   # noqa: BLE001 - report and go on
            out("FAILED %-16s %s" % (e["title"], ex))
            continue
        out("added  %-16s id %d" % (e["title"], eid))
        added += 1
    return added
