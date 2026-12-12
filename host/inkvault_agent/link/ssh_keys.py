"""SSH key files <-> InkVault notes.

Import: the private keys in a directory (default ~/.ssh) become note entries "ssh <file name>", whose
notes hold the key file exactly as it is (an OpenSSH or PEM private key, passphrase-protected or not)
followed by its public key line when there is room (an RSA 4096 key leaves none: export rebuilds the line
from the key itself). A key file is 0.4 KB (Ed25519) to 3.4 KB (RSA 4096), longer than one
request: the device must keep long notes (APPEND, link v6, firmware 1.3). The key is stored, not used:
the device never signs with it (its own smart-card key does that, CCID=ON).

Export: from a decrypted backup (backupfile.decrypt), every such note is written back as a key file
(mode 0600) and its .pub (0644), into a directory created 0700. Existing files are never overwritten
unless asked.
"""
import base64
import hashlib
import os
import re
import socket
import struct

from . import LinkError
from .csv_import import import_entries, long_notes_supported

MAX_FILE = 3900             # the notes of one entry (wire.NOTES_MAX)
PREFIX = "ssh "
SKIP = {"known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "config", "environment"}
BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----")
PUB_START = ("ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-")


def _str(b, i):
    n, = struct.unpack(">I", b[i:i + 4])
    return b[i + 4:i + 4 + n], i + 4 + n


def parse_openssh(text):
    """(key type, encrypted, public blob, comment) of an "OPENSSH PRIVATE KEY" file; comment None when
    encrypted. Raises ValueError."""
    body = "".join(ln.strip() for ln in text.splitlines() if ln and not ln.startswith("-----"))
    b = base64.b64decode(body)
    if not b.startswith(b"openssh-key-v1\0"):
        raise ValueError("not an OpenSSH key")
    i = 15
    cipher, i = _str(b, i)
    _kdf, i = _str(b, i)
    _kdfopt, i = _str(b, i)
    nkeys, = struct.unpack(">I", b[i:i + 4])
    i += 4
    if nkeys != 1:
        raise ValueError("%d keys in one file" % nkeys)
    pub, i = _str(b, i)
    ktype, _ = _str(pub, 0)
    comment = None
    if cipher == b"none":
        priv, _ = _str(b, i)
        j = 8                                   # two check words
        ptype, j = _str(priv, j)
        fields = {b"ssh-ed25519": 2, b"ssh-rsa": 6, b"ssh-dss": 5, b"sk-ssh-ed25519@openssh.com": 4,
                  b"sk-ecdsa-sha2-nistp256@openssh.com": 5}.get(ptype, 3 if ptype.startswith(b"ecdsa-") else None)
        if fields is not None:
            for _ in range(fields):
                _, j = _str(priv, j)
            comment = _str(priv, j)[0].decode("utf-8", "replace")
    return ktype.decode("ascii", "replace"), cipher != b"none", pub, comment


def fingerprint(pub_blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(pub_blob).digest()).decode().rstrip("=")


def read_key(path):
    """A dict for one private key file, or None if the file is not one (or is too big)."""
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, "r", encoding="ascii") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return None
    m = BEGIN.search(text)
    if not m or not text.lstrip().startswith("-----BEGIN"):
        return None
    text = text.replace("\r\n", "\n").strip("\n") + "\n"
    key = {"file": os.path.basename(path), "text": text, "kind": (m.group(1).strip().lower() or "pkcs8"),
           "encrypted": "ENCRYPTED" in text, "pub": "", "comment": "", "fingerprint": ""}
    pub_blob = None
    if m.group(1) == "OPENSSH ":
        try:
            ktype, enc, pub_blob, comment = parse_openssh(text)
            key.update(kind=ktype, encrypted=enc, comment=comment or "")
        except (ValueError, struct.error, base64.binascii.Error):
            return None
    try:
        with open(path + ".pub", "r", encoding="ascii") as f:
            line = f.readline().strip()
        if line.startswith(PUB_START):
            parts = line.split(None, 2)
            key["pub"] = line
            if len(parts) > 2:
                key["comment"] = parts[2]
            pub_blob = pub_blob or base64.b64decode(parts[1])
    except (OSError, UnicodeDecodeError, IndexError, base64.binascii.Error):
        pass
    if pub_blob and not key["pub"]:
        ktype = _str(pub_blob, 0)[0].decode("ascii", "replace")
        key["pub"] = ("%s %s %s" % (ktype, base64.b64encode(pub_blob).decode(), key["comment"])).strip()
    if pub_blob:
        key["fingerprint"] = fingerprint(pub_blob)
    if len(key["text"]) + len(key["pub"]) + 1 > MAX_FILE:
        key["pub"] = ""                          # rebuilt on export
    return key


def scan(directory=None):
    """The private keys in a directory (default ~/.ssh), sorted by file name."""
    d = os.path.expanduser(directory or "~/.ssh")
    out = []
    for name in sorted(os.listdir(d)):
        if name in SKIP or name.endswith((".pub", ".old", ".bak")) or name.startswith("."):
            continue
        k = read_key(os.path.join(d, name))
        if k:
            out.append(k)
    return out


def note_text(key):
    return key["text"] + (key["pub"] + "\n" if key["pub"] else "")


def to_entries(keys, host=None):
    """Note entries for csv_import.import_entries: title "ssh <file>" (and the computer's name when two
    computers have keys of the same name, the import keeps titles unique)."""
    host = host or socket.gethostname().split(".")[0]
    out = []
    for k in keys:
        title = PREFIX + k["file"]
        out.append({"type": "note", "title": title[:64], "notes": note_text(k), "user": host})
    return out


def import_keys(dev, keys, out=print, on_pending=None, dry_run=False):
    """Add the keys that are not on the device yet (one confirmation). Returns (added, skipped titles)."""
    if not dry_run and not long_notes_supported(dev):
        raise LinkError("this firmware cannot store key files (long notes need firmware 1.3, link v6)")
    return import_entries(dev, to_entries(keys), out=out, on_pending=on_pending, dry_run=dry_run)


def rebuild_pub(priv, path=None):
    """The public key line of a private key: from an OpenSSH file's header, else with ssh-keygen -y (a PEM
    key without a passphrase). '' when neither works."""
    try:
        ktype, _enc, blob, comment = parse_openssh(priv)
        return ("%s %s %s" % (ktype, base64.b64encode(blob).decode(), comment or "")).strip()
    except (ValueError, struct.error, base64.binascii.Error):
        pass
    if path:
        import subprocess
        try:
            r = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", path], capture_output=True, text=True,
                               timeout=10, stdin=subprocess.DEVNULL)
            if r.returncode == 0 and r.stdout.startswith(PUB_START):
                return r.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return ""


def split_note(notes):
    """(private key text, public key line) of a note made by import, or None."""
    m = BEGIN.search(notes or "")
    if not m or m.start() != 0:
        return None
    end = re.search(r"-----END [A-Z0-9 ]*PRIVATE KEY-----\n?", notes)
    if not end:
        return None
    priv = notes[:end.end()].rstrip("\n") + "\n"
    pub = ""
    for ln in notes[end.end():].splitlines():
        if ln.startswith(PUB_START):
            pub = ln.strip()
            break
    return priv, pub


def safe_name(title):
    name = title[len(PREFIX):] if title.startswith(PREFIX) else title
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".") or "key"
    return name[:64]


def export_keys(entries, directory, force=False, out=print):
    """Write every SSH key note of the decrypted entries into directory. Returns the paths written."""
    d = os.path.expanduser(directory)
    os.makedirs(d, mode=0o700, exist_ok=True)
    written = []
    for e in entries:
        if e.get("type") != "note":
            continue
        parts = split_note(e.get("notes"))
        if not parts:
            continue
        priv, pub = parts
        path = os.path.join(d, safe_name(e.get("title", "key")))
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | (0 if force else os.O_EXCL)
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            out("skip   %s (exists; --force overwrites)" % path)
            continue
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(priv)
        os.chmod(path, 0o600)
        written.append(path)
        pub = pub or rebuild_pub(priv, path)
        if pub:
            pfd = os.open(path + ".pub", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            with os.fdopen(pfd, "w", encoding="ascii") as f:
                f.write(pub + "\n")
        out("wrote  %s%s" % (path, " (+ .pub)" if pub else ""))
    return written
