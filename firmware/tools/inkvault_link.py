#!/usr/bin/env python3
"""InkVault companion: host side of the link protocol (v4).

Command-line companion for the device and a test client for the protocol.

  inkvault_link.py info               device information
  inkvault_link.py ping [--count N]   round trips with random payloads, timing
  inkvault_link.py time [sync]        device clock vs host clock / set it from the host (UTC)
  inkvault_link.py dfu                reboot into the ROM USB DFU bootloader (confirm on the device)
  inkvault_link.py lock               lock the vault

Vault (the device must be unlocked; the first command asks for access on the device):

  inkvault_link.py list                       entries: id, type, fields, title
  inkvault_link.py show ID                    public fields (never passwords, seeds, notes)
  inkvault_link.py add TITLE [--user U] [--url URL] [--generate | --no-password | --password-stdin]
                                              new login; the password is asked here (hidden)
                                              or made on the device (--generate)
  inkvault_link.py note TITLE                 new note, text from stdin
  inkvault_link.py edit ID [--title T] [--user U] [--url URL] [--password | --generate]
                           [--clear user|url|password|notes|totp ...]
  inkvault_link.py totp [-] [--id ID]         import an otpauth://totp/ URI (asked hidden,
                                              '-' = from stdin); --id adds it to an entry
  inkvault_link.py import FILE                otpauth:// URIs, one per line
  inkvault_link.py del ID                     delete an entry
  inkvault_link.py identity add --profile personal|work [--title T] [--given G] [--family F] ...
                                              new identity profile for address forms

Backup (set up the six backup words first: device menu -> backup words):

  inkvault_link.py backup FILE [--force]      encrypted backup of all entries into FILE
  inkvault_link.py restore FILE               replace all entries with the backup; the device asks
                                              for its six words unless it made the backup itself
  inkvault_link.py backup-info FILE           what the file header says (no words needed)
  inkvault_link.py decrypt FILE -o OUT.json   emergency: decrypt on this computer with the words
                                              (typed here, hidden). OUT.json holds every secret
                                              in clear text: use it only to move to another vault

Every change is shown on the device: hold B4 to allow it, B1 refuses. Secrets are never
taken from the command line (shell history) and the device never sends them back.
The port is found by VID:PID 1209:0001 and USB interface 1 ("InkVault Companion").
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import struct
import sys
import time
from urllib.parse import parse_qs, unquote, urlparse

import serial
from serial.tools import list_ports

VID, PID = 0x1209, 0x0001
LINK_INTERFACE = 1

CMD_PING, CMD_GET_INFO, CMD_GET_TIME, CMD_SET_TIME, CMD_ENTER_DFU = 0x01, 0x02, 0x03, 0x04, 0x05
CMD_LOCK, CMD_POLL, CMD_CANCEL = 0x06, 0x07, 0x08
CMD_SESSION, CMD_LIST, CMD_GET, CMD_PUT, CMD_DELETE = 0x10, 0x11, 0x12, 0x13, 0x14
CMD_BACKUP, CMD_BACKUP_READ, CMD_RESTORE, CMD_RESTORE_WRITE = 0x15, 0x16, 0x17, 0x18

OK, PENDING = 0, 7
STATUS = {0: "OK", 1: "unknown command", 2: "bad length", 3: "bad frame", 4: "denied",
          5: "bad value", 6: "busy (another request or the device screen is busy)", 7: "pending",
          8: "vault locked: unlock it on the device", 9: "no session", 10: "no such entry",
          11: "vault full", 12: "no request", 13: "device error",
          14: "no backup words on the device: set them up first (device menu -> backup words)",
          15: "the backup does not match (wrong words or a damaged file)"}

# entry types and field tags (firmware app/vault/entries.h)
TYPES = {1: "password", 2: "totp", 3: "note", 4: "key", 5: "identity", 6: "card"}
F_TITLE, F_USER, F_PASSWORD, F_URL, F_NOTES = 1, 2, 3, 4, 5
F_TOTP_SECRET, F_TOTP_DIGITS, F_TOTP_PERIOD, F_TOTP_ALGO = 7, 8, 9, 10
F_GEN_PASSWORD = 0x80
FIELD_NAMES = {F_TITLE: "title", F_USER: "user", F_URL: "url", F_TOTP_DIGITS: "digits",
               F_TOTP_PERIOD: "period", F_TOTP_ALGO: "algorithm"}
ALGOS = {"SHA1": 0, "SHA256": 1, "SHA512": 2}
# identity profile fields (entry type 5, link v4); birth_date / id_number are never returned by GET
ID_FIELDS = [("given", 32), ("family", 33), ("full", 34), ("street", 35), ("city", 36), ("postal", 37),
             ("country", 38), ("phone", 39), ("email", 40), ("birth", 41), ("id_number", 42)]
F_ID_PROFILE = 43
FIELD_NAMES.update({tag: name for name, tag in ID_FIELDS})
FIELD_NAMES[F_ID_PROFILE] = "profile"
EF = [(0x01, "pass"), (0x02, "otp"), (0x04, "user"), (0x08, "url"), (0x10, "note")]
CLEAR = {"user": [F_USER], "url": [F_URL], "password": [F_PASSWORD], "notes": [F_NOTES],
         "totp": [F_TOTP_SECRET, F_TOTP_DIGITS, F_TOTP_PERIOD, F_TOTP_ALGO]}
MAX_PAYLOAD = 256


# Framing (COBS + CRC) lives in one place, shared with the host agent's link library.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "host"))
from inkvault_agent.link.framing import cobs_decode, cobs_encode, crc16_ccitt  # noqa: E402


class LinkError(Exception):
    def __init__(self, msg, status=None):
        super().__init__(msg)
        self.status = status


class Link:
    def __init__(self, port=None, timeout=1.0):
        self.port = port or find_port()
        self.ser = serial.Serial(self.port, 115200, timeout=timeout)
        self.ser.reset_input_buffer()
        self.seq = 0

    def close(self):
        self.ser.close()

    def exchange(self, cmd, payload=b""):
        """One request; returns (status, data)."""
        if len(payload) > MAX_PAYLOAD:
            raise LinkError("request too long (%d bytes, max %d)" % (len(payload), MAX_PAYLOAD))
        self.seq = (self.seq + 1) & 0xFF
        frame = struct.pack("<BBH", cmd, self.seq, len(payload)) + payload
        frame += struct.pack("<H", crc16_ccitt(frame))
        self.ser.write(cobs_encode(frame) + b"\x00")
        while True:
            raw = self.ser.read_until(b"\x00")
            if not raw.endswith(b"\x00"):
                raise LinkError("timeout")
            f = cobs_decode(raw[:-1])
            if len(f) < 7:
                raise LinkError("short response")
            rcmd, rseq, plen = struct.unpack("<BBH", f[:4])
            if len(f) != 4 + plen + 2 or crc16_ccitt(f[:-2]) != struct.unpack("<H", f[-2:])[0]:
                raise LinkError("bad response frame")
            if rseq != self.seq and rcmd != 0xFF:
                continue                     # late answer to an earlier request that timed out
            break
        status, data = f[4], f[5:4 + plen]
        if rcmd == 0xFF:
            raise LinkError("device rejected the frame: %s" % STATUS.get(status, status), status)
        if rcmd != cmd | 0x80:
            raise LinkError("unexpected response %02X/%d" % (rcmd, rseq))
        return status, data

    def request(self, cmd, payload=b""):
        status, data = self.exchange(cmd, payload)
        if status != OK:
            raise LinkError(STATUS.get(status, "status %d" % status), status)
        return data

    def confirmed(self, cmd, payload=b"", what="the request"):
        """A request the owner confirms on the device: wait for the outcome."""
        status, data = self.exchange(cmd, payload)
        if status == PENDING:
            print("  -> confirm %s on the InkVault: hold B4 (B1 refuses)" % what, flush=True)
            try:
                misses = 0
                while status == PENDING:
                    time.sleep(0.3)
                    try:
                        status, data = self.exchange(CMD_POLL)
                    except LinkError as e:
                        misses += 1          # e.g. the device was busy for a moment
                        if str(e) != "timeout" or misses > 5:
                            raise
            except KeyboardInterrupt:
                self.exchange(CMD_CANCEL)
                raise LinkError("cancelled")
        if status == 4:
            raise LinkError("refused on the device (or timed out)", status)
        if status != OK:
            raise LinkError(STATUS.get(status, "status %d" % status), status)
        return data

    # -- device ----------------------------------------------------------

    def info(self):
        d = self.request(CMD_GET_INFO)
        proto, major, minor, patch, flags = struct.unpack("<BBBBH", d[:6])
        uid = struct.unpack("<III", d[6:18])
        return {
            "protocol": proto,
            "firmware": "%d.%d.%d" % (major, minor, patch),
            "name": d[18:].decode("ascii", "replace"),
            "uid": "%08X-%08X-%08X" % (uid[2], uid[1], uid[0]),
            "rtc_set": bool(flags & 1),
            "vault": bool(flags & 2),
            "unlocked": bool(flags & 4),
            "drive_present": bool(flags & 8),
            "drive_writable": bool(flags & 16),
            "session": bool(flags & 32),
        }

    def get_time(self):
        valid, t, ms = struct.unpack("<BIH", self.request(CMD_GET_TIME))
        return (t + ms / 1000.0) if valid else None

    def set_time(self, unix_s):
        self.request(CMD_SET_TIME, struct.pack("<I", unix_s))

    def sync_time(self):
        """Set the clock at a whole second (the RTC restarts its sub-second
        counter). A large change is confirmed on the device first, then sent
        again within the grant time."""
        status, _ = self.exchange(CMD_SET_TIME, struct.pack("<I", int(time.time())))
        if status == PENDING:
            self.confirmed(CMD_POLL, what="the clock change")
        elif status != OK:
            raise LinkError(STATUS.get(status, "status %d" % status), status)
        now = time.time()
        time.sleep(1.0 - (now % 1.0))
        self.set_time(int(round(time.time())))

    # -- vault -----------------------------------------------------------

    def session(self):
        self.confirmed(CMD_SESSION, what="access for this computer")

    def entries(self):
        out, after = [], 0
        while True:
            d = self.request(CMD_LIST, struct.pack("<H", after))
            if not d:
                return out
            i = 0
            while i < len(d):
                eid, etype, flags, tl = struct.unpack("<HBBB", d[i:i + 5])
                out.append((eid, etype, flags, d[i + 5:i + 5 + tl].decode("utf-8", "replace")))
                i += 5 + tl
                after = eid

    def get(self, eid):
        d = self.request(CMD_GET, struct.pack("<H", eid))
        _, etype, flags = struct.unpack("<HBB", d[:4])
        fields, i = {}, 4
        while i + 2 <= len(d):
            tag, ln = d[i], d[i + 1]
            fields[tag] = d[i + 2:i + 2 + ln]
            i += 2 + ln
        return etype, flags, fields

    def put(self, eid, etype, fields, what):
        """fields: list of (tag, bytes); empty bytes removes the field."""
        payload = struct.pack("<HB", eid, etype)
        for tag, val in fields:
            if len(val) > 255:
                raise LinkError("field %d longer than 255 bytes" % tag)
            payload += bytes([tag, len(val)]) + val
        if len(payload) > MAX_PAYLOAD:
            raise LinkError("entry too large for one request (%d bytes, max %d)" % (len(payload), MAX_PAYLOAD))
        d = self.confirmed(CMD_PUT, payload, what)
        return struct.unpack("<H", d[:2])[0]

    def delete(self, eid):
        self.confirmed(CMD_DELETE, struct.pack("<H", eid), "the deletion")

    def retried(self, cmd, payload=b"", tries=4):
        """A request the device answers idempotently: repeat it after a timeout."""
        for i in range(tries):
            try:
                return self.request(cmd, payload)
            except LinkError as e:
                if str(e) != "timeout" or i == tries - 1:
                    raise

    def backup(self):
        """Header + records of an encrypted backup (confirmed on the device)."""
        hdr = self.confirmed(CMD_BACKUP, what="the backup")
        records, index = [], 0
        while True:
            rec = self.retried(CMD_BACKUP_READ, struct.pack("<I", index))
            records.append(rec)
            index += 1
            if rec[0] & REC_LAST:
                return hdr, records

    def restore(self, hdr, records, progress=None):
        print("  (if the device asks for the six backup words, enter them there: pick the range\n"
              "   that holds each word with B1-B4, hold B1 to go back)")
        self.confirmed(CMD_RESTORE, hdr, "the restore")
        count = 0
        for p in (0, 1):
            for i, rec in enumerate(records):
                d = self.retried(CMD_RESTORE_WRITE, struct.pack("<BI", p, i) + rec)
                done, count = struct.unpack("<BH", d[:3])
                if progress:
                    progress(p, i + 1, len(records))
            if not done:
                raise LinkError("the device did not see the end of the backup")
        return count


# -- backup files ---------------------------------

BK_MAGIC, BK_HDR, BK_AAD, REC_LAST = b"IVB1", 60, 44, 0x01
WORDLIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "eff_large_wordlist.txt")


def backup_split(blob):
    """(header, [records]) of a backup file, checking only the framing."""
    if len(blob) < BK_HDR or blob[:4] != BK_MAGIC or blob[4] != 1:
        raise LinkError("not an InkVault backup file")
    hdr, recs, i = blob[:BK_HDR], [], BK_HDR
    while i < len(blob):
        if i + 2 > len(blob):
            raise LinkError("backup file is cut short")
        n = blob[i + 1]
        end = i + 2 + n + 16
        if end > len(blob) or blob[i] & ~REC_LAST:
            raise LinkError("backup file is damaged")
        recs.append(blob[i:end])
        i = end
        if recs[-1][0] & REC_LAST:
            break
    if not recs or not recs[-1][0] & REC_LAST or i != len(blob):
        raise LinkError("backup file is cut short or has trailing data")
    return hdr, recs


def backup_header(hdr):
    iters, = struct.unpack("<I", hdr[8:12])
    created, entries, fmaj, fmin = struct.unpack("<IHBB", hdr[36:44])
    return {"iterations": iters, "created": created, "entries": entries, "firmware": "%d.%d" % (fmaj, fmin)}


def ask_words():
    words = [w.split("\t")[1].strip() for w in open(WORDLIST, encoding="ascii") if "\t" in w]
    known = set(words)
    got = getpass.getpass("the six backup words (hidden, separated by spaces): ").lower().split()
    if len(got) != 6 or any(w not in known for w in got):
        raise LinkError("six words of the EFF list are needed")
    return " ".join(got)


def backup_decrypt(blob, phrase):
    """Every entry of a backup file, decrypted on the host."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
    except ImportError:
        raise LinkError("decrypt needs the Python package 'cryptography'")
    hdr, recs = backup_split(blob)
    info = backup_header(hdr)
    key = hashlib.pbkdf2_hmac("sha256", phrase.encode("ascii"), hdr[12:28], info["iterations"], 32)
    gcm, prefix = AESGCM(key), hdr[28:36]
    if gcm.encrypt(prefix + b"\xff" * 4, b"", hdr[:BK_AAD]) != hdr[44:60]:
        raise LinkError("these words do not open this backup")
    stream = b""
    for i, rec in enumerate(recs):
        flags, n = rec[0], rec[1]
        aad = hdr[:BK_AAD] + struct.pack("<IBB", i, flags, n)
        try:
            stream += gcm.decrypt(prefix + struct.pack(">I", i), rec[2:], aad)
        except InvalidTag:
            raise LinkError("record %d is damaged" % i)
    out, i = [], 0
    while i < len(stream):
        eid, etype, ln = struct.unpack("<HBH", stream[i:i + 5])
        body, i, fields, j = stream[i + 5:i + 5 + ln], i + 5 + ln, {}, 0
        while j + 3 <= len(body):
            tag, fl = body[j], struct.unpack("<H", body[j + 1:j + 3])[0]
            v = body[j + 3:j + 3 + fl]
            j += 3 + fl
            if tag == F_TOTP_SECRET:
                fields["totp_secret"] = base64.b32encode(v).decode().rstrip("=")
            elif tag == F_TOTP_DIGITS:
                fields["totp_digits"] = v[0]
            elif tag == F_TOTP_PERIOD:
                fields["totp_period"] = struct.unpack("<H", v)[0]
            elif tag == F_TOTP_ALGO:
                fields["totp_algorithm"] = {0: "SHA1", 1: "SHA256", 2: "SHA512"}.get(v[0], v[0])
            else:
                name = {F_TITLE: "title", F_USER: "user", F_PASSWORD: "password", F_URL: "url",
                        F_NOTES: "notes", 6: "autotype"}.get(tag, "field_%d" % tag)
                fields[name] = v.decode("utf-8", "replace")
        out.append({"id": eid, "type": TYPES.get(etype, etype), "fields": fields})
    return info, out


def write_private(path, data, force=False):
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | (0 if force else os.O_EXCL)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise LinkError("%s exists (use --force to overwrite)" % path)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def find_port():
    for p in list_ports.comports():
        if p.vid == VID and p.pid == PID:
            loc = p.location or ""
            if loc.endswith(":1.%d" % LINK_INTERFACE) or (p.interface or "").startswith("InkVault Companion"):
                return p.device
    raise SystemExit("InkVault companion port not found (VID:PID 1209:0001, interface 1)")


# -- otpauth:// ----------------------------------------------------------

def parse_otpauth(uri):
    """otpauth://totp/Issuer:account?secret=...&issuer=&digits=&period=&algorithm=
    -> (title, user, [(tag, bytes)])"""
    u = urlparse(uri.strip())
    if u.scheme != "otpauth" or u.netloc.lower() != "totp":
        raise ValueError("not an otpauth://totp/ URI (HOTP is not supported)")
    q = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
    label = unquote(u.path.lstrip("/"))
    issuer, _, account = label.partition(":") if ":" in label else ("", "", label)
    issuer = q.get("issuer", issuer).strip()
    account = account.strip()
    secret = q.get("secret", "").replace(" ", "").upper().rstrip("=")
    try:
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except Exception:
        raise ValueError("secret is not valid base32")
    if not 10 <= len(key) <= 64:
        raise ValueError("secret must be 10..64 bytes (got %d)" % len(key))
    digits, period = int(q.get("digits", 6)), int(q.get("period", 30))
    algo = q.get("algorithm", "SHA1").upper()
    if digits not in (6, 7, 8) or not 10 <= period <= 300 or algo not in ALGOS:
        raise ValueError("unsupported digits/period/algorithm (%s/%s/%s)" % (digits, period, algo))
    title = (issuer or account or "totp")[:64]
    fields = [(F_TOTP_SECRET, key), (F_TOTP_DIGITS, bytes([digits])),
              (F_TOTP_PERIOD, struct.pack("<H", period)), (F_TOTP_ALGO, bytes([ALGOS[algo]]))]
    return title, account, fields


def flags_text(flags):
    return " ".join(n for bit, n in EF if flags & bit) or "-"


def ask_password(from_stdin=False):
    if from_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
        if not pw:
            raise LinkError("no password on stdin")
        return pw.encode("utf-8")
    pw = getpass.getpass("password (hidden): ")
    if not pw or pw != getpass.getpass("again: "):
        raise LinkError("passwords empty or different")
    return pw.encode("utf-8")


# -- commands --------------------------------------------------------------

def vault_ready(link):
    info = link.info()
    if not info["vault"]:
        raise LinkError("no vault on the device: create one on the device first")
    if not info["unlocked"]:
        raise LinkError("vault locked: unlock it on the device")
    if not info["session"]:
        link.session()


def do_list(link):
    rows = link.entries()
    if not rows:
        print("no entries")
    for eid, etype, flags, title in rows:
        print("%4d  %-8s  %-18s  %s" % (eid, TYPES.get(etype, "?"), flags_text(flags & 0x3F), title))


def do_show(link, eid):
    etype, flags, fields = link.get(eid)
    print("id        %d" % eid)
    print("type      %s" % TYPES.get(etype, "?"))
    for tag, val in fields.items():
        if tag == F_TOTP_DIGITS:
            text = str(val[0])
        elif tag == F_TOTP_PERIOD:
            text = "%d s" % struct.unpack("<H", val)[0]
        elif tag == F_TOTP_ALGO:
            text = {v: k for k, v in ALGOS.items()}.get(val[0], "?")
        elif tag == F_ID_PROFILE:
            text = {1: "personal", 2: "work"}.get(val[0], "?")
        else:
            text = val.decode("utf-8", "replace")
        print("%-9s %s" % (FIELD_NAMES.get(tag, "field %d" % tag), text))
    secret = [n for bit, n in EF if flags & bit and n in ("pass", "otp", "note")]
    print("secrets   %s (stay on the device)" % (" ".join(secret) or "-"))
    if flags & 0x40:
        print("(some fields too long to show)")


def do_identity_add(link, a):
    """New identity profile (link v4); confirmed on the device."""
    fields = [(F_TITLE, (a.title or a.profile.capitalize()).encode("utf-8")),
              (F_ID_PROFILE, bytes([{"personal": 1, "work": 2}[a.profile]]))]
    for name, tag in ID_FIELDS:
        v = getattr(a, name)
        if v:
            fields.append((tag, v.encode("utf-8")))
    eid = link.put(0, 5, fields, "the new identity profile")
    print("identity profile %d added" % eid)


def text_field(tag, value):
    return (tag, value.encode("utf-8"))


def do_add(link, a):
    fields = [text_field(F_TITLE, a.title)]
    if a.user:
        fields.append(text_field(F_USER, a.user))
    if a.url:
        fields.append(text_field(F_URL, a.url))
    if a.generate:
        fields.append((F_GEN_PASSWORD, b""))
    elif not a.no_password:
        fields.append((F_PASSWORD, ask_password(a.password_stdin)))
    eid = link.put(0, 1, fields, "the new entry")
    print("added entry %d" % eid)


def do_note(link, a):
    text = sys.stdin.read().rstrip("\n").encode("utf-8")
    eid = link.put(0, 3, [text_field(F_TITLE, a.title), (F_NOTES, text)], "the new note")
    print("added note %d" % eid)


def do_edit(link, a):
    fields = []
    if a.title:
        fields.append(text_field(F_TITLE, a.title))
    if a.user is not None:
        fields.append(text_field(F_USER, a.user))
    if a.url is not None:
        fields.append(text_field(F_URL, a.url))
    if a.generate:
        fields.append((F_GEN_PASSWORD, b""))
    elif a.password or a.password_stdin:
        fields.append((F_PASSWORD, ask_password(a.password_stdin)))
    for name in a.clear or []:
        fields += [(tag, b"") for tag in CLEAR[name]]
    if not fields:
        raise LinkError("nothing to change")
    link.put(a.id, 0, fields, "the change")
    print("entry %d changed" % a.id)


def do_totp(link, uri, to_id=None):
    title, account, fields = parse_otpauth(uri)
    if to_id:
        link.put(to_id, 0, fields, "adding 2FA to entry %d" % to_id)
        print("2FA added to entry %d" % to_id)
        return
    extra = [text_field(F_USER, account)] if account else []
    eid = link.put(0, 2, [text_field(F_TITLE, title)] + extra + fields, "the 2FA entry '%s'" % title)
    print("added 2FA entry %d (%s)" % (eid, title))


def do_import(link, path):
    with open(path) as f:
        uris = [ln.strip() for ln in f if ln.strip().startswith("otpauth://")]
    print("%d otpauth URIs in %s" % (len(uris), path))
    done = 0
    for n, uri in enumerate(uris, 1):
        try:
            title, _, _ = parse_otpauth(uri)
            print("[%d/%d] %s" % (n, len(uris), title))
            do_totp(link, uri)
            done += 1
        except (ValueError, LinkError) as e:
            print("  skipped: %s" % e)
            if isinstance(e, LinkError) and e.status in (8, 9) or str(e) == "cancelled":
                break
    print("%d of %d imported" % (done, len(uris)))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    p = sub.add_parser("ping")
    p.add_argument("--count", type=int, default=20)
    p = sub.add_parser("time")
    p.add_argument("action", nargs="?", choices=["sync"])
    sub.add_parser("dfu")
    sub.add_parser("lock")
    sub.add_parser("list")
    p = sub.add_parser("show")
    p.add_argument("id", type=int)
    p = sub.add_parser("add")
    p.add_argument("title")
    p.add_argument("--user")
    p.add_argument("--url")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--generate", action="store_true", help="password made by the device")
    g.add_argument("--no-password", action="store_true")
    g.add_argument("--password-stdin", action="store_true", help="read the password from stdin (scripts)")
    p = sub.add_parser("note")
    p.add_argument("title")
    p = sub.add_parser("edit")
    p.add_argument("id", type=int)
    p.add_argument("--title")
    p.add_argument("--user")
    p.add_argument("--url")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--password", action="store_true", help="ask for a new password (hidden)")
    g.add_argument("--generate", action="store_true", help="new password made by the device")
    g.add_argument("--password-stdin", action="store_true", help="read the new password from stdin (scripts)")
    p.add_argument("--clear", nargs="+", choices=sorted(CLEAR))
    p = sub.add_parser("totp")
    p.add_argument("uri", nargs="?", choices=["-"], help="'-': read the URI from stdin")
    p.add_argument("--id", type=int, help="add the 2FA secret to this entry")
    p = sub.add_parser("import")
    p.add_argument("file")
    p = sub.add_parser("del")
    p.add_argument("id", type=int)
    p = sub.add_parser("identity", help="identity profiles (link v4): identity add --profile personal --given ...")
    p.add_argument("action", choices=["add"])
    p.add_argument("--profile", choices=["personal", "work"], required=True)
    p.add_argument("--title")
    for name, _ in ID_FIELDS:
        p.add_argument("--" + name.replace("_", "-"), dest=name)
    p = sub.add_parser("backup")
    p.add_argument("file")
    p.add_argument("--force", action="store_true", help="overwrite FILE")
    p = sub.add_parser("restore")
    p.add_argument("file")
    p = sub.add_parser("backup-info")
    p.add_argument("file")
    p = sub.add_parser("decrypt")
    p.add_argument("file")
    p.add_argument("-o", "--output", required=True, help="JSON file for the decrypted entries (created 0600)")
    p.add_argument("--force", action="store_true", help="overwrite OUTPUT")
    a = ap.parse_args()

    if a.cmd in ("backup-info", "decrypt"):              # files only, no device
        try:
            blob = open(a.file, "rb").read()
            if a.cmd == "backup-info":
                hdr, recs = backup_split(blob)
                h = backup_header(hdr)
                made = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(h["created"])) if h["created"] else "unknown"
                print("InkVault backup, made %s by firmware %s" % (made, h["firmware"]))
                print("%d entries, %d records, PBKDF2-HMAC-SHA256 x %d, AES-256-GCM" %
                      (h["entries"], len(recs), h["iterations"]))
            else:
                info, entries = backup_decrypt(blob, ask_words())
                write_private(a.output, (json.dumps({"backup": info, "entries": entries}, indent=2,
                                                    ensure_ascii=False) + "\n").encode("utf-8"), a.force)
                print("%d entries decrypted into %s (clear text: delete it when done)" % (len(entries), a.output))
        except (LinkError, OSError) as e:
            print("error: %s" % e)
            return 1
        return 0

    link = Link(a.port)
    try:
        if a.cmd == "info":
            print("port      %s" % link.port)
            for k, v in link.info().items():
                print("%-9s %s" % (k, v))
        elif a.cmd == "ping":
            sizes = [0, 1, 63, 64, 128, 200, 255, 256]
            t0 = time.time()
            for i in range(a.count):
                payload = os.urandom(sizes[i % len(sizes)])
                if link.request(CMD_PING, payload) != payload:
                    raise LinkError("ping payload mismatch")
            dt = time.time() - t0
            print("%d pings OK, %.2f ms per round trip" % (a.count, 1000.0 * dt / a.count))
        elif a.cmd == "dfu":
            # link v4: confirmed on the device ("UPDATE FIRMWARE?", hold B4), then it reboots
            link.confirmed(CMD_ENTER_DFU, what="the firmware update mode")
            print("device reboots into the ROM DFU bootloader (USB 0483:df11)")
        elif a.cmd == "time":
            if a.action == "sync":
                link.sync_time()
            dev = link.get_time()
            host = time.time()
            if dev is None:
                print("device clock not set (use: time sync)")
            else:
                print("device %s UTC, host - device = %+.3f s" %
                      (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(dev)), host - dev))
        elif a.cmd == "lock":
            link.request(CMD_LOCK)
            print("locked")
        else:
            vault_ready(link)
            if a.cmd == "list":
                do_list(link)
            elif a.cmd == "show":
                do_show(link, a.id)
            elif a.cmd == "add":
                do_add(link, a)
            elif a.cmd == "note":
                do_note(link, a)
            elif a.cmd == "edit":
                do_edit(link, a)
            elif a.cmd == "totp":
                if a.uri == "-":
                    uri = sys.stdin.readline()
                else:
                    uri = getpass.getpass("otpauth URI (hidden): ")
                do_totp(link, uri, a.id)
            elif a.cmd == "import":
                do_import(link, a.file)
            elif a.cmd == "del":
                link.delete(a.id)
                print("entry %d deleted" % a.id)
            elif a.cmd == "identity":
                do_identity_add(link, a)
            elif a.cmd in ("backup", "restore"):
                if link.info()["protocol"] < 3:
                    raise LinkError("the firmware is too old for backups (protocol 3 needed)")
                if a.cmd == "backup":
                    if os.path.exists(a.file) and not a.force:
                        raise LinkError("%s exists (use --force to overwrite)" % a.file)
                    hdr, records = link.backup()
                    write_private(a.file, hdr + b"".join(records), a.force)
                    h = backup_header(hdr)
                    print("backup of %d entries written to %s (%d records)" % (h["entries"], a.file, len(records)))
                else:
                    hdr, records = backup_split(open(a.file, "rb").read())
                    h = backup_header(hdr)
                    print("backup with %d entries; the device will replace all its entries" % h["entries"])

                    def progress(p, i, n):
                        print("\r  %s %d/%d" % ("checking" if p == 0 else "writing ", i, n), end="", flush=True)
                    n = link.restore(hdr, records, progress)
                    print("\nrestored %d entries" % n)
    except (LinkError, ValueError) as e:
        print("error: %s" % e)
        return 1
    finally:
        link.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
