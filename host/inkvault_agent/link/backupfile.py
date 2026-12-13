"""InkVault encrypted backup files (firmware/BACKUP_FORMAT.md), read on this computer.

A backup is made on the device and is useless without the six backup words. `decrypt` opens it here
with the words, for moving to another password manager or back into a browser: the result holds every
secret in clear text, so it is kept in memory and written only where the owner asks (export.py).

Entries come out in the vault JSON format of host/demo_vault.json ("type", "title", "user", "password",
"url", "notes", "totp", identity and card keys), so an export can be loaded into a device again
(`python3 -m inkvault_agent.link load-vault FILE`).
"""
import base64
import hashlib
import struct

from . import LinkError, wire

MAGIC, HDR_LEN, AAD_LEN, REC_LAST = b"IVB1", 60, 44, 0x01
TYPES = {1: "password", 2: "totp", 3: "note", 4: "key", 5: "identity", 6: "card", 7: "passkey"}
TEXT = {1: "title", 2: "user", 3: "password", 4: "url", 5: "notes"}
ALGOS = {0: "SHA1", 1: "SHA256", 2: "SHA512"}
PROFILES = {1: "personal", 2: "work"}


def split(blob):
    """(header, [records]) of a backup file, checking only the framing."""
    if len(blob) < HDR_LEN or blob[:4] != MAGIC or blob[4] != 1:
        raise LinkError("not an InkVault backup file")
    hdr, recs, i = blob[:HDR_LEN], [], HDR_LEN
    while i < len(blob):
        if i + 2 > len(blob):
            raise LinkError("backup file is cut short")
        end = i + 2 + blob[i + 1] + 16
        if end > len(blob) or blob[i] & ~REC_LAST:
            raise LinkError("backup file is damaged")
        recs.append(blob[i:end])
        i = end
        if recs[-1][0] & REC_LAST:
            break
    if not recs or not recs[-1][0] & REC_LAST or i != len(blob):
        raise LinkError("backup file is cut short or has trailing data")
    return hdr, recs


def header(hdr):
    iters, = struct.unpack("<I", hdr[8:12])
    created, entries, fmaj, fmin = struct.unpack("<IHBB", hdr[36:44])
    return {"iterations": iters, "created": created, "entries": entries, "firmware": "%d.%d" % (fmaj, fmin)}


def normalize_words(words):
    """The passphrase as the device derives it: six words, lower case, single spaces."""
    got = words.lower().split() if isinstance(words, str) else [w.lower() for w in words]
    if len(got) != 6 or not all(w.replace("-", "").isalpha() and w.isascii() for w in got):
        raise LinkError("the six backup words are needed")
    return " ".join(got)


def _stream(blob, phrase):
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise LinkError("decrypting a backup needs the Python package 'cryptography'")
    hdr, recs = split(blob)
    info = header(hdr)
    if not 1 <= info["iterations"] <= 10_000_000:
        raise LinkError("backup file is damaged")
    key = hashlib.pbkdf2_hmac("sha256", normalize_words(phrase).encode("ascii"), hdr[12:28], info["iterations"], 32)
    gcm, prefix = AESGCM(key), hdr[28:36]
    if gcm.encrypt(prefix + b"\xff" * 4, b"", hdr[:AAD_LEN]) != hdr[44:60]:
        raise LinkError("these words do not open this backup")
    out = bytearray()
    for i, rec in enumerate(recs):
        aad = hdr[:AAD_LEN] + struct.pack("<IBB", i, rec[0], rec[1])
        try:
            out += gcm.decrypt(prefix + struct.pack(">I", i), rec[2:], aad)
        except InvalidTag:
            raise LinkError("record %d of the backup is damaged" % i)
    return info, bytes(out)


def _fields(body):
    f, j = [], 0
    while j + 3 <= len(body):
        tag, n = body[j], struct.unpack("<H", body[j + 1:j + 3])[0]
        if j + 3 + n > len(body):
            raise LinkError("backup entry is damaged")
        f.append((tag, body[j + 3:j + 3 + n]))
        j += 3 + n
    return f


def to_vault_entry(eid, etype, fields):
    """One decrypted entry in the vault JSON format."""
    e = {"id": eid, "type": TYPES.get(etype, "type %d" % etype)}
    totp = {}
    names = {v: k for k, v in wire.IDENTITY_TAGS.items()}
    for tag, v in fields:
        if tag in TEXT:
            e[TEXT[tag]] = v.decode("utf-8", "replace")
        elif tag == 7:
            totp["secret"] = base64.b32encode(v).decode().rstrip("=")
        elif tag == 8 and v:
            totp["digits"] = v[0]
        elif tag == 9 and len(v) == 2:
            totp["period"] = struct.unpack("<H", v)[0]
        elif tag == 10 and v:
            totp["algorithm"] = ALGOS.get(v[0], "SHA1")
        elif tag == wire.TAG_EXPIRES and len(v) == 4:
            e["expires"] = struct.unpack("<I", v)[0]
        elif tag == wire.TAG_PINNED and v:
            e["pinned"] = True
        elif tag == wire.TAG_CHANGED and len(v) == 4:
            e["password_set"] = struct.unpack("<I", v)[0]
        elif tag == wire.IDENTITY_TAGS["profile"] and v:
            e["profile"] = PROFILES.get(v[0], "personal")
        elif tag in names:
            e[names[tag]] = v.decode("utf-8", "replace")
        elif tag == wire.CARD_TAGS["holder"]:
            e["holder"] = v.decode("utf-8", "replace")
        elif tag == wire.CARD_TAGS["number"]:
            e["number"] = v.decode("ascii", "replace")
        elif tag == wire.CARD_TAGS["expiry"]:
            e["expiry"] = v.decode("ascii", "replace")
    if totp.get("secret"):
        totp.setdefault("digits", 6)
        totp.setdefault("period", 30)
        totp.setdefault("algorithm", "SHA1")
        e["totp"] = totp
    return e


def decrypt(blob, words):
    """(header info, [entries]) of a backup file, opened with the six backup words."""
    info, stream = _stream(blob, words)
    out, i = [], 0
    while i < len(stream):
        if i + 5 > len(stream):
            raise LinkError("backup stream is damaged")
        eid, etype, n = struct.unpack("<HBH", stream[i:i + 5])
        body = stream[i + 5:i + 5 + n]
        if len(body) != n:
            raise LinkError("backup stream is damaged")
        i += 5 + n
        if etype != wire.ENTRY_KEY:                 # smart-card keys never leave the device
            out.append(to_vault_entry(eid, etype, _fields(body)))
    return info, out
