"""Pair keys of this computer (link v5), one per device.

After the owner confirmed a pairing on the device (6-digit code + B4), both sides keep a 32-byte
pair key. With it this computer resumes the encrypted link after every unlock without a new code
(PAIR_RESUME). The keys live in one JSON file readable by this user only (mode 0600):

    $INKVAULT_PAIR_STORE, else $XDG_CONFIG_HOME/inkvault/pairs.json (~/.config/inkvault/pairs.json)

    {"version": 1, "devices": {"<device uid>": {"key": "<64 hex>", "created": <unix>,
                                                 "proof": "<130 hex>", "proof_since": <unix>,
                                                 "fp": "<10 hex>"}}}

"proof" is the device's proof key (link v7, DEVICE_PROOF): public, learned at pairing (or at the first resume
of an older pairing). With it this computer checks, even while the device is locked, that it talks to the
same chip before the owner types the PIN. "fp" (link v10) is the fingerprint the device shows on its own screen,
learned with the proof key; the app shows it as a reminder of the code to look for before the PIN.

Anyone who can read this file can open an encrypted session while the device is unlocked, as this
computer can. "Forget computers" on the device makes every stored key useless.
"""
import hashlib
import json
import os
import tempfile
import time

KEY_LEN, ID_LEN = 32, 8


def default_path():
    p = os.environ.get("INKVAULT_PAIR_STORE")
    if p:
        return p
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "inkvault", "pairs.json")


def pair_id(key):
    """The 8-byte id the device looks the key up by (sent in plain)."""
    return hashlib.sha256(b"IV-PAIR-ID" + bytes(key)).digest()[:ID_LEN]


class PairStore:
    def __init__(self, path=None):
        self.path = path or default_path()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            return {}                      # unreadable: behave as "not paired" (pair again)
        devs = d.get("devices") if isinstance(d, dict) else None
        return devs if isinstance(devs, dict) else {}

    def _save(self, devs):
        folder = os.path.dirname(self.path) or "."
        os.makedirs(folder, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".pairs.", dir=folder)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "devices": devs}, f, indent=1, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def get(self, uid):
        """The pair key (bytes) for this device uid, or None."""
        e = self._load().get(str(uid))
        try:
            key = bytes.fromhex(e["key"]) if isinstance(e, dict) else None
        except (KeyError, TypeError, ValueError):
            return None
        return key if key is not None and len(key) == KEY_LEN else None

    def put(self, uid, key):
        if len(key) != KEY_LEN:
            raise ValueError("pair key must be %d bytes" % KEY_LEN)
        devs = self._load()
        devs[str(uid)] = {"key": bytes(key).hex(), "created": int(time.time())}
        self._save(devs)

    def get_proof(self, uid):
        """The stored device proof key (65 bytes) for this uid, or None."""
        e = self._load().get(str(uid))
        try:
            key = bytes.fromhex(e["proof"]) if isinstance(e, dict) and e.get("proof") else None
        except (TypeError, ValueError):
            return None
        return key if key is not None and len(key) == 65 and key[0] == 4 else None

    def get_fp(self, uid):
        """The stored device fingerprint (5 bytes) for this uid, or None."""
        e = self._load().get(str(uid))
        try:
            fp = bytes.fromhex(e["fp"]) if isinstance(e, dict) and e.get("fp") else None
        except (TypeError, ValueError):
            return None
        return fp if fp is not None and len(fp) == 5 else None

    def set_proof(self, uid, key, fp=None):
        """Remember the device proof key (and its fingerprint); only for a device that has a stored pair key."""
        if len(key) != 65 or key[0] != 4:
            raise ValueError("proof key must be a 65-byte P-256 point")
        if fp is not None and len(fp) != 5:
            raise ValueError("fingerprint: 5 bytes")
        devs = self._load()
        e = devs.get(str(uid))
        if not isinstance(e, dict):
            raise KeyError("no pairing stored for %s" % uid)
        if e.get("proof") != bytes(key).hex():
            e["proof"], e["proof_since"] = bytes(key).hex(), int(time.time())
        if fp is not None:
            e["fp"] = bytes(fp).hex()
        self._save(devs)

    def forget(self, uid):
        devs = self._load()
        if devs.pop(str(uid), None) is not None:
            self._save(devs)

    def devices(self):
        return sorted(self._load())
