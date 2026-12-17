"""InkVault device over the USB link (link protocol v7).

    dev = Device.open()                 # finds the "InkVault Companion" port
    fs = dev.fill_begin(plan)           # blocks until the owner decides; raises Refused
    fs.type_field(0)                    # blocks until the device typed field 0
    fs.end()
"""
import hashlib
import struct
import time

from . import framing, otpauth, wire
from .pairstore import PairStore, pair_id

VID, PID = 0x1209, 0x0001
LINK_INTERFACE = 1
SYNC_THRESHOLD_S = 2.0      # leave the device clock alone when it is this close
MAX_PAGES, MAX_RECORDS = 600, 1024   # LIST / AUDIT_READ: a device can never pin the host in a loop


def _aligned_second():
    """Wait for the next whole second of the host clock and return it (SET_TIME has 1 s resolution)."""
    now = time.time()
    time.sleep(1.0 - (now % 1.0))
    return int(round(time.time()))


class LinkError(Exception):
    def __init__(self, msg, status=None):
        super().__init__(msg)
        self.status = status


class Refused(LinkError):
    """The device did not allow the fill. reason: wire.REASON_* (1 user, 2 phishing, 3 no entry,
    4 timeout, 5 cancelled)."""

    def __init__(self, reason):
        super().__init__(wire.REASONS.get(reason, "refused (reason %d)" % reason), wire.DENIED)
        self.reason = reason


def find_port():
    from serial.tools import list_ports
    for p in list_ports.comports():
        if p.vid == VID and p.pid == PID:
            loc = p.location or ""
            if loc.endswith(":1.%d" % LINK_INTERFACE) or (p.interface or "").startswith("InkVault Companion"):
                return p.device
    raise LinkError("InkVault companion port not found (VID:PID 1209:0001, interface 1)")


class FillSession:
    """An allowed fill: type its fields one by one (the host focuses each field first)."""

    def __init__(self, dev, fill_id, n, entry_title, req, plan):
        self.dev, self.fill_id, self.n, self.entry_title = dev, fill_id, n, entry_title
        self.types = req["types"]
        self._after = req["after"]
        self._ids = [f.get("id") for f in plan.get("fields", [])]
        self.typed = set()
        self.ended = False
        self.expires_days = None     # days until the entry expires (< 0 = expired), None = no date / no clock

    def index_of(self, field_id):
        return self._ids.index(field_id)

    def type_field(self, index, after=None, watch=None):
        """Type field `index` (plan order); after: 'none' | 'tab' | 'enter' | None = the plan's.

        Secret fields are typed by the device in chunks of 2 characters; this call drives them with
        FILL_CONTINUE. watch(): called between POLLs (about every 30 ms) and before each next chunk;
        returning False ends the fill at once (FILL_END, the device drops its keyboard queue) and
        raises LinkError("aborted"). Returns True if typed, False if the device has no value."""
        if isinstance(index, str):
            index = self.index_of(index)
        a = self._after[index] if after is None else wire.AFTER[after]
        d = self._step(wire.CMD_FILL_FIELD, bytes([self.fill_id, index, a]), watch)
        typed, more, chunk = bool(d and d[0]), len(d) > 1 and bool(d[1]), 1
        while more:
            if watch is not None and not watch():
                self._abort()
            d = self._step(wire.CMD_FILL_CONTINUE, bytes([self.fill_id, index, chunk & 0xFF]), watch)
            more, chunk = len(d) > 1 and bool(d[1]), chunk + 1
        self.typed.add(index)
        return typed

    def _abort(self):
        self.end()                       # a transport error from END propagates as it is
        raise LinkError("aborted")

    def _step(self, cmd, payload, watch):
        """One FILL_FIELD / FILL_CONTINUE: POLL until typed, asking watch() between POLLs."""
        status, data = self.dev.exchange(cmd, payload)
        misses = 0
        while status == wire.PENDING:
            if watch is not None and not watch():
                self._abort()
            time.sleep(0.03)
            try:
                status, data = self.dev.exchange(wire.CMD_POLL)
            except LinkError as e:
                misses += 1
                if str(e) != "timeout" or misses > 5:
                    raise
        if status != wire.OK:
            raise LinkError(wire.STATUS.get(status, "status %d" % status), status)
        return data

    def step(self, domain, kind, fields):
        """Flow grant: announce the next page of a flow grant (every page, the first one too): its domain
        (must be the granted host), page kind ("login" / "totp") and the fields on it (indices or
        field ids). Raises Refused(6) when the grant does not cover it — the fill has then ended."""
        idx = [self.index_of(f) if isinstance(f, str) else f for f in fields]
        st, d = self.dev.exchange(wire.CMD_FILL_STEP, wire.encode_fill_step(self.fill_id, domain, kind, idx))
        if st == wire.DENIED:
            self.ended = True
            raise Refused(d[0] if d else wire.REASON_NEW_CONFIRM)
        if st != wire.OK:
            raise LinkError(wire.STATUS.get(st, "status %d" % st), st)
        return True

    def submit(self):
        """Press Enter alone (FILL_FIELD index 0xFF): only once, after every field was typed.
        Type the last value with after="none", check the focus, then submit."""
        self.dev._confirmed(wire.CMD_FILL_FIELD, bytes([self.fill_id, wire.SUBMIT_INDEX, wire.AFTER["enter"]]),
                            interval=0.1)
        return True

    def end(self):
        """End the fill. After a change-password fill that typed new_password, the device now asks
        its owner whether the site accepted it (hold B4 = save, B1 = keep the old one);
        self.new_password_pending is then True and new FILL_BEGINs answer BUSY until it is answered."""
        if not self.ended:
            try:
                d = self.dev._request(wire.CMD_FILL_END, bytes([self.fill_id]))
            except LinkError as e:
                if e.status != wire.NO_FILL:      # still open on the device: stay "not ended", end() may retry
                    raise
                d = b""                           # the device already ended it (timeout, lock, new fill)
            self.ended = True                     # only after a successful END
            self.new_password_pending = bool(d and d[0])
        return getattr(self, "new_password_pending", False)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        try:
            self.end()
        except LinkError:
            pass


class Device:
    def __init__(self, ser, pairs=None, auto_resume=True):
        self.ser = ser
        self.seq = 0
        self._sec = None              # SECURE session after pair() / resume(): keys + counters (never logged)
        self.pairs = pairs if pairs is not None else PairStore()
        self.auto_resume = auto_resume   # a refused plain request (17) resumes with the stored pair key
        self._uid = None
        self._proto = 0               # link protocol of the last GET_INFO

    @property
    def paired(self):
        return self._sec is not None

    @classmethod
    def open(cls, port=None, timeout=1.0, pairs=None, auto_resume=True):
        import serial
        ser = serial.Serial(port or find_port(), 115200, timeout=timeout)
        ser.reset_input_buffer()
        return cls(ser, pairs=pairs, auto_resume=auto_resume)

    def close(self):
        self._sec = None              # the device ends the session when the port closes, too
        self.ser.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- transport ---------------------------------------------------------

    _PLAIN = (wire.CMD_PAIR_COMMIT, wire.CMD_PAIR_REVEAL, wire.CMD_PAIR_RESUME, wire.CMD_SECURE)

    def exchange(self, cmd, payload=b""):
        """One request -> (status, data). After pair() / resume() every request goes inside SECURE.
        A plain request the device refuses with 17 (a computer is paired), or a SECURE frame without a
        session (9), resumes with this computer's stored pair key and is sent again: the device did not
        execute it. Without a key the status comes back; vault locked comes back as 8."""
        if cmd in self._PLAIN:
            return self._raw_exchange(cmd, payload)
        if self._sec is None:
            st, data = self._raw_exchange(cmd, payload)
            if st != wire.NOT_PAIRED or not self.auto_resume:
                return st, data
            rs = self._resume_status()
            if rs == wire.LOCKED:
                return wire.LOCKED, b""
            if rs != wire.OK:
                return st, data
        try:
            return self._secure_exchange(cmd, payload)
        except LinkError as e:
            if e.status != wire.NO_SESSION or not self.auto_resume or self._resume_status() != wire.OK:
                raise
        return self._secure_exchange(cmd, payload)

    def _secure_exchange(self, cmd, payload):
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if len(payload) > framing.MAX_PAYLOAD - 21:
            raise LinkError("request too long for the encrypted link")
        s = self._sec
        s["tx"] += 1
        ctr = s["tx"]
        seq = (self.seq + 1) & 0xFF
        nonce = b"\x00" + bytes(7) + ctr.to_bytes(4, "big")
        ct = AESGCM(s["k_hd"]).encrypt(nonce, bytes([cmd]) + bytes(payload), bytes([wire.CMD_SECURE, seq]))
        st, data = self._raw_exchange(wire.CMD_SECURE, ctr.to_bytes(4, "little") + ct, seq=seq)
        if st == wire.NO_SESSION:
            self._sec = None
            raise LinkError("encrypted session ended (device locked, replugged or port closed)", st)
        if st != wire.OK:
            raise LinkError("encrypted request refused: %s" % wire.STATUS.get(st, st), st)
        rctr = int.from_bytes(data[:4], "little")
        if rctr <= s["rx"]:
            raise LinkError("replayed or reordered response")
        nonce = b"\x01" + bytes(7) + rctr.to_bytes(4, "big")
        aad = bytes([wire.CMD_SECURE | 0x80, seq]) + ctr.to_bytes(4, "little")
        try:
            inner = AESGCM(s["k_dh"]).decrypt(nonce, data[4:], aad)
        except InvalidTag:
            raise LinkError("response does not authenticate")
        s["rx"] = rctr
        return inner[0], inner[1:]

    def _raw_exchange(self, cmd, payload=b"", seq=None):
        """One plain frame -> (status, data). Skips late answers to earlier requests."""
        self.seq = ((self.seq + 1) & 0xFF) if seq is None else seq
        self.ser.write(framing.encode_frame(cmd, self.seq, payload))
        while True:
            raw = self.ser.read_until(b"\x00")
            if not raw.endswith(b"\x00"):
                raise LinkError("timeout")
            try:
                rcmd, rseq, status, data = framing.decode_frame(raw[:-1])
            except ValueError as e:
                raise LinkError("bad response frame: %s" % e)
            if rseq != self.seq and rcmd != framing.RSP_BAD_FRAME:
                continue
            if rcmd == framing.RSP_BAD_FRAME:
                raise LinkError("device rejected the frame: %s" % wire.STATUS.get(status, status), status)
            if rcmd != cmd | 0x80:
                raise LinkError("unexpected response %02X" % rcmd)
            return status, data

    def _request(self, cmd, payload=b""):
        status, data = self.exchange(cmd, payload)
        if status != wire.OK:
            raise LinkError(wire.STATUS.get(status, "status %d" % status), status)
        return data

    def _confirmed(self, cmd, payload=b"", interval=0.3, on_pending=None):
        """Request answered 7 (pending): POLL until the outcome. Ctrl-C sends CANCEL."""
        status, data = self.exchange(cmd, payload)
        return self._await(cmd, status, data, interval, on_pending)

    def _await(self, cmd, status, data, interval=0.3, on_pending=None):
        """The outcome of a request already answered (status, data): POLL while it is pending."""
        if status == wire.PENDING:
            if on_pending:
                on_pending()
            try:
                misses = 0
                while status == wire.PENDING:
                    time.sleep(interval)
                    try:
                        status, data = self.exchange(wire.CMD_POLL)
                    except LinkError as e:
                        misses += 1
                        if str(e) != "timeout" or misses > 5:
                            raise
            except KeyboardInterrupt:
                self.exchange(wire.CMD_CANCEL)
                raise
        if status == wire.DENIED and cmd == wire.CMD_FILL_BEGIN:
            raise Refused(data[0] if data else wire.REASON_USER)
        if status != wire.OK:
            raise LinkError(wire.STATUS.get(status, "status %d" % status), status)
        return data

    # -- API -----------------------------------------------------------------

    def info(self):
        d = self._request(wire.CMD_GET_INFO)
        if len(d) < 18:                           # a short answer is a link error, not struct.error
            raise LinkError("short GET_INFO answer (%d bytes)" % len(d))
        proto, major, minor, patch, flags = struct.unpack("<BBBBH", d[:6])
        self._proto = proto
        uid = struct.unpack("<III", d[6:18])
        return {
            "protocol": proto, "firmware": "%d.%d.%d" % (major, minor, patch),
            "name": d[18:].decode("ascii", "replace"),
            "uid": "%08X-%08X-%08X" % (uid[2], uid[1], uid[0]),
            "rtc_set": bool(flags & 1), "vault": bool(flags & 2), "unlocked": bool(flags & 4),
            "drive_present": bool(flags & 8), "drive_writable": bool(flags & 16),
            "session": bool(flags & 32), "fill_active": bool(flags & 64), "paired": bool(flags & 128),
            "secure_required": bool(flags & 256),
            # development build: PIN not only on the device (development banner); None = firmware before 0.13 does not say
            "pin_off": bool(flags & wire.PIN_OFF) if (major, minor, patch) >= (0, 13, 0) else None,
            "caps": wire.decode_caps(flags),       # what this build can do: secure_link, flow_grant, new_password, audit
            "mock": False,
        }

    def enter_update(self, on_pending=None):
        """Restart into the bootloader's update mode (signed images only, fwupdate.py). The device asks the
        owner first (hold B4); then it locks the vault, erases RAM and restarts, so the answer may be lost."""
        try:
            self._confirmed(wire.CMD_ENTER_DFU, on_pending=on_pending)
        except LinkError as e:
            if getattr(e, "status", None) == wire.DENIED or "denied" in str(e).lower():
                raise
            # timeout or a closed port: the device restarted

    # -- host status -------------------------------------------------------------

    def host_status(self, cpu_pct, ram_pct, codes=()):
        """Show this computer's CPU / RAM load (percent, None = unknown) and up to 4 notice codes
        [(code, arg)] (1 fill done, 2 fill blocked, 3 clock synced, 4 entry expires (arg = entry id),
        5 backup due (arg = days)) on the device's idle screen. Not activity on the device. Raises
        LinkError: 8 locked, 4 switched off on the device, 6 sooner than 5 s after the last one, 5 bad value,
        1 older firmware (check info()["caps"]["host_status"])."""
        self._request(wire.CMD_HOST_STATUS, wire.encode_host_status(cpu_pct, ram_pct, codes))

    def host_page(self, gauges=(), note=None, clear_note=False):
        """Protocol 9: this computer's status page on the device's idle screen, in its own words, inside the
        "FROM COMPUTER" frame: up to 6 gauges [(label, percent or None, text)] and one note (None keeps the shown
        one). Only over the encrypted link of a paired computer, while unlocked, with "host info" and "pc text"
        on (the owner switches "pc text" on with a hold). Not activity. Raises LinkError: 17 not paired, 8 locked,
        4 switched off, 6 sooner than 2 s after the last one, 5 bad value, 1 older firmware."""
        self._request(wire.CMD_HOST_PAGE, wire.encode_host_page(gauges, note, clear_note))

    # -- clock --------------------------------------------------------------------

    def get_time(self):
        """Device clock as unix seconds (float, UTC), or None when it was never set."""
        valid, t, ms = struct.unpack("<BIH", self._request(wire.CMD_GET_TIME)[:7])
        return (t + ms / 1000.0) if valid else None

    def sync_time(self, on_pending=None, threshold_s=SYNC_THRESHOLD_S):
        """Set the device clock from this computer's clock (call it only when that clock is NTP-synced).

        Reads the device time; if it is unset or off by more than threshold_s, sends SET_TIME at a whole
        second (the RTC restarts its sub-second counter). A change the device wants confirmed (a large
        one, or when the free correction budget of 300 s since boot is used up) answers pending:
        on_pending() is called, the owner holds B4, and the exact time is sent again inside the 15 s
        grant. Returns {"offset_s": device - host before the sync (None if unset), "applied": bool,
        "confirmed": bool}. Raises LinkError (status 4) when the owner refused or it timed out."""
        dev_t = self.get_time()
        offset = None if dev_t is None else dev_t - time.time()
        if offset is not None and abs(offset) <= threshold_s:
            return {"offset_s": offset, "applied": False, "confirmed": False}
        confirmed = False
        st, d = self.exchange(wire.CMD_SET_TIME, struct.pack("<I", _aligned_second()))
        if st == wire.PENDING:
            self._await(wire.CMD_SET_TIME, st, d, on_pending=on_pending)
            confirmed = True
            self._request(wire.CMD_SET_TIME, struct.pack("<I", _aligned_second()))
        elif st != wire.OK:
            raise LinkError(wire.STATUS.get(st, "status %d" % st), st)
        return {"offset_s": offset, "applied": True, "confirmed": confirmed}

    def device_proof(self, challenge=None):
        """DEVICE_PROOF (link v7; plain, also while the vault is locked): a fresh challenge -> {"key": bytes,
        "valid": bool, "fp": bytes | None}. The signature is checked here; "key" is the device's proof key
        (crypto/devproof.h); "fp" (v10) the public fingerprint the device shows (not signed: kept only when
        learned at an authenticated pairing or resume)."""
        import os
        challenge = os.urandom(32) if challenge is None else bytes(challenge)
        st, data = self.exchange(wire.CMD_DEVICE_PROOF, challenge + b"\x01")   # v10: with the fingerprint
        if st == wire.BAD_LENGTH:                                               # firmware before v10
            st, data = self.exchange(wire.CMD_DEVICE_PROOF, challenge)
        if st != wire.OK:
            raise LinkError("device proof: %s" % wire.STATUS.get(st, st), st)
        fp = bytes(data[129:134]) if len(data) >= 134 else None
        try:
            key, ok = wire.verify_device_proof(challenge, data[:129])
        except ValueError as e:
            raise LinkError(str(e))
        return {"key": key, "valid": ok, "fp": fp}

    def boot_update(self, blob, on_pending=None, progress=None):
        """Bootloader self-update (link v8, firmware app/bootupd.h): stage the signed .ivbl file in the device's
        flash, let the device check it, then ask the owner ("NEW BOOTLOADER?", hold B4). Returns the check
        result {"version", "current", "size", "key", "dev_boot"}; raises LinkError with the device's reason."""
        import struct as _st
        if len(blob) < 2048 + 1024 or len(blob) % 16:
            raise LinkError("not a bootloader file (.ivbl)")

        def call(sub, payload=b""):
            d = self._request(wire.CMD_BOOT_UPDATE, bytes([sub]) + payload)
            if not d:
                raise LinkError("short answer")
            if d[0] != 0:
                raise LinkError("bootloader update: %s" % wire.BOOT_UPDATE_STATUS[d[0]]
                                if d[0] < len(wire.BOOT_UPDATE_STATUS) else "status %d" % d[0])
            return d

        self.session(on_pending=on_pending)
        call(0)
        chunk = 224
        for off in range(0, len(blob), chunk):
            call(1, _st.pack("<I", off) + blob[off:off + chunk])
            if progress:
                progress(min(off + chunk, len(blob)), len(blob))
        d = call(2)
        version, current, size = _st.unpack_from("<III", d, 1)
        info = {"version": version, "current": current, "size": size, "key": "release" if d[13] == 0 else
                "development", "dev_boot": bool(d[14]), "sha256": d[15:23].hex()}
        d = self._confirmed(wire.CMD_BOOT_UPDATE, b"\x03", on_pending=on_pending)
        if not d or d[0] != 0:
            code = d[0] if d else 255
            raise LinkError("bootloader update: %s" % (wire.BOOT_UPDATE_STATUS[code] if code < len(
                wire.BOOT_UPDATE_STATUS) else "status %d" % code))
        return info

    def check_device(self):
        """Is this the chip this computer paired with? Works while the device is locked (before the PIN).
        Returns {"state": s, ...}: "verified" (the stored proof key signed a fresh challenge), "different"
        (another key, or a bad signature: do not type the PIN), "unknown" (no proof key stored: not paired, or
        paired before firmware 1.5 and not resumed since), "unsupported" (firmware before link v7)."""
        info = self.info()
        if info["protocol"] < 7:
            return {"state": "unsupported", "firmware": info["firmware"]}
        want = self.pairs.get_proof(info["uid"])
        try:
            got = self.device_proof()
        except LinkError as e:
            return {"state": "different", "why": "no valid answer (%s)" % e}
        if want is None:
            return {"state": "unknown", "key": got["key"].hex() if got["valid"] else None}
        if not got["valid"]:
            return {"state": "different", "why": "the signature does not verify"}
        if got["key"] != want:
            return {"state": "different", "why": "another device key"}
        fp = self.pairs.get_fp(info["uid"]) if hasattr(self.pairs, "get_fp") else None
        return {"state": "verified", "code": wire.fp_code(fp) if fp else None}

    def _learn_proof(self, uid):
        """After an authenticated pairing or resume: store the proof key if none is stored (v7 firmware), and the
        device fingerprint the owner sees on its screen if none is stored (v10)."""
        try:
            have = self.pairs.get_proof(uid)
            if self._proto < 7 or (have is not None and (self._proto < 10 or self.pairs.get_fp(uid) is not None)):
                return                                       # the last GET_INFO tells
            got = self.device_proof()
            if not got["valid"] or (have is not None and got["key"] != have):
                return
            self.pairs.set_proof(uid, got["key"], got.get("fp"))
        except (LinkError, KeyError, ValueError, OSError):
            pass                                            # stays "unknown"; tried again at the next resume

    def uid(self):
        """The device uid (GET_INFO, works plain); cached for this connection."""
        if self._uid is None:
            self._uid = self.info()["uid"]
        return self._uid

    def _resume_status(self):
        """PAIR_RESUME with the stored key -> link status (OK: session open). An unknown computer (10:
        the owner forgot it on the device) drops the stored key; no key -> NOT_PAIRED."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        import os
        try:
            uid = self.uid()
        except LinkError as e:
            return e.status if e.status is not None else wire.NOT_PAIRED
        key = self.pairs.get(uid)
        if key is None:
            return wire.NOT_PAIRED
        nonce_h = os.urandom(16)
        st, nonce_d = self._raw_exchange(wire.CMD_PAIR_RESUME, pair_id(key) + nonce_h)
        if st == wire.NOT_FOUND:
            self.pairs.forget(uid)
            return wire.NOT_PAIRED
        if st != wire.OK or len(nonce_d) != 16:
            return st if st != wire.OK else wire.FRAME
        okm = HKDF(hashes.SHA256(), 64, salt=nonce_h + bytes(nonce_d), info=b"InkVault link v5 resume").derive(key)
        self._sec = {"k_hd": okm[:32], "k_dh": okm[32:], "tx": 0, "rx": 0}
        self._learn_proof(uid)                              # a pairing made before v7: learn the key now
        return wire.OK

    def resume(self):
        """Open the encrypted link with this computer's stored pair key (link v5), no confirmation on
        the device. True: encrypted from now on. False: no stored key for this device, or the device
        no longer knows this computer (pair() again). Raises LinkError: 8 vault locked, 6 a session
        of another computer is in use, 1 firmware before v5."""
        if self._sec is not None:
            return True
        st = self._resume_status()
        if st == wire.OK:
            return True
        if st == wire.NOT_PAIRED:
            return False
        raise LinkError("resume: %s" % wire.STATUS.get(st, st), st)

    def pair(self, show_sas=print, timeout=70.0, remember=True):
        """Pair with the device (link v4/v5): commit-then-reveal, the owner compares the 6-digit code
        that show_sas(code) prints with the one on the e-paper and holds B4. Afterwards every request
        travels inside SECURE (no API change). Returns False if the firmware has no encrypted link;
        raises LinkError if refused. The session ends on lock, re-plug or when the port closes; with
        remember (v5 firmware) the pair key is stored, so resume() reopens it after an unlock without
        a code. While a used session is active the device answers a new PAIR_COMMIT with 6 (busy): to
        pair again, close and reopen the port (that ends the session), then call pair()."""
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        self._sec = None
        info = self.info() if remember else None
        priv = ec.generate_private_key(ec.SECP256R1())
        host_pub = priv.public_key().public_bytes(serialization.Encoding.X962,
                                                  serialization.PublicFormat.UncompressedPoint)
        st, dev_pub = self._raw_exchange(wire.CMD_PAIR_COMMIT, hashlib.sha256(b"IV-COMMIT" + host_pub).digest())
        if st == 1:
            return False                                   # firmware built without the encrypted link
        if st != wire.OK or len(dev_pub) != 65:
            raise LinkError("pairing: %s" % wire.STATUS.get(st, st), st)
        try:                                               # an invalid device point fails before the reveal
            peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes(dev_pub))
        except ValueError:
            raise LinkError("pairing: the device key is not a valid P-256 point")
        code = int.from_bytes(hashlib.sha256(b"IV-SAS" + host_pub + dev_pub).digest()[:4], "big") % 1000000
        st, _ = self._raw_exchange(wire.CMD_PAIR_REVEAL, host_pub)
        if st != wire.PENDING:
            raise LinkError("pairing: %s" % wire.STATUS.get(st, st), st)
        show_sas("%06d" % code)
        end = time.time() + timeout
        misses = 0
        try:
            while st == wire.PENDING and time.time() < end:
                time.sleep(0.3)
                try:
                    st, _ = self._raw_exchange(wire.CMD_POLL)
                except LinkError as e:                     # the device was busy for a moment
                    misses += 1
                    if str(e) != "timeout" or misses > 5:
                        raise
        except KeyboardInterrupt:
            self._raw_exchange(wire.CMD_CANCEL)
            raise
        if st != wire.OK:
            raise LinkError("pairing refused on the device (or timed out)", st)
        secret = priv.exchange(ec.ECDH(), peer)
        salt = host_pub + bytes(dev_pub)
        okm = HKDF(hashes.SHA256(), 64, salt=salt, info=b"InkVault link v4").derive(secret)
        self._sec = {"k_hd": okm[:32], "k_dh": okm[32:], "tx": 0, "rx": 0}
        if remember and info["protocol"] >= 5:               # the device stored the same key on B4
            self._uid = info["uid"]
            self.pairs.put(info["uid"], HKDF(hashes.SHA256(), 32, salt=salt, info=b"InkVault pair key v5").derive(secret))
            self._learn_proof(info["uid"])                  # the owner just confirmed this device: keep its key
        return True

    def fill_begin(self, plan, on_pending=None, flow=None):
        """Send the plan; blocks until the owner allows (FillSession) or not (raises Refused).
        on_pending(): called once when the request is on the device screen.
        flow: True or {"max_steps": 3, "ttl_s": 120} asks for one confirmation for a whole
        multi-page sign-in; the plan's fields are the login kit, each page is then announced with
        FillSession.step() before its fields are typed."""
        req = wire.plan_to_request(plan)
        d = self._confirmed(wire.CMD_FILL_BEGIN, wire.encode_fill_begin(req, flow), on_pending=on_pending)
        fill_id, n, title = wire.decode_fill_ok(d)
        fs = FillSession(self, fill_id, n, title, req, plan)
        fs.expires_days = wire.decode_fill_ok_expiry(d)   # int (< 0 expired) or None
        return fs

    def cancel(self):
        self.exchange(wire.CMD_CANCEL)

    # -- vault (v2 commands; each change is confirmed on the device) ---------------

    def session(self, on_pending=None):
        """Ask the owner for access to the entry list (once until the vault locks)."""
        self._confirmed(wire.CMD_SESSION, on_pending=on_pending)

    def audit(self, after=0):
        """Audit records with a number above `after`, oldest first (needs session()).
        Each is a dict: no, time (unix or None), result (typed / partial / nothing / refused / blocked /
        no_entry / timeout / step / moved / manual), reason, kind, step, types, done, domain, title, note.
        The device keeps the newest 64; nothing is logged while it is locked. Never contains a secret."""
        out = []
        for _ in range(MAX_PAGES):                # bounded, and every page must move forward
            last, recs = wire.decode_audit_read(self._request(wire.CMD_AUDIT_READ, struct.pack("<I", after)))
            if not recs:
                return out
            if recs[0]["no"] <= after or any(b["no"] <= a["no"] for a, b in zip(recs, recs[1:])):
                raise LinkError("audit log: the device answered records out of order")
            out += recs
            after = recs[-1]["no"]
            if after >= last or len(out) >= MAX_RECORDS:
                return out
        raise LinkError("audit log: too many pages")

    def import_begin(self, count, on_pending=None):
        """Ask the owner once for `count` (1..250) new entries: the device shows "IMPORT?" and
        the owner holds B4. Until the count is used up, 60 s pass without a PUT, the vault locks or the
        port closes, put(0, ...) adds an entry without its own confirmation; changes and deletes are
        still confirmed one by one. Returns False on firmware without IMPORT (before 0.14)."""
        if not 1 <= count <= wire.IMPORT_MAX:
            raise LinkError("import: 1..%d entries per confirmation" % wire.IMPORT_MAX)
        st, d = self.exchange(wire.CMD_IMPORT, struct.pack("<H", count))
        if st == wire.UNKNOWN:
            return False
        self._await(wire.CMD_IMPORT, st, d, on_pending=on_pending)
        return True

    def long_notes(self):
        """The firmware keeps notes longer than one request (APPEND, link v6)."""
        try:
            return self.info()["protocol"] >= 6
        except (LinkError, KeyError):
            return False

    def append(self, eid, tag, data):
        """Grow the notes of the entry this session added last (link v6, no confirmation: the same as
        having added it whole). Any other entry is refused (status 4)."""
        for i in range(0, len(data), wire.APPEND_CHUNK):
            self._request(wire.CMD_APPEND, struct.pack("<HB", eid, tag) + data[i:i + wire.APPEND_CHUNK])

    def entries(self):
        """[(id, type, flags, title)] — titles only, never secrets."""
        out, after = [], 0
        for _ in range(MAX_PAGES):                # bounded, ids strictly increasing
            d = self._request(wire.CMD_LIST, struct.pack("<H", after))
            if not d:
                return out
            i = 0
            while i < len(d):
                if i + 5 > len(d):
                    raise LinkError("entry list: truncated record")
                eid, etype, flags, tl = struct.unpack("<HBBB", d[i:i + 5])
                if eid <= after or i + 5 + tl > len(d):
                    raise LinkError("entry list: the device answered ids out of order")
                out.append((eid, etype, flags, d[i + 5:i + 5 + tl].decode("utf-8", "replace")))
                i += 5 + tl
                after = eid
            if len(out) >= MAX_RECORDS:
                return out
        raise LinkError("entry list: too many pages")

    def settings(self):
        """Device settings (nothing secret): mode, autolock_s, sleep_s, tz_min, full_refresh, leds."""
        return wire.decode_settings(self._request(wire.CMD_SETTINGS_GET))

    def set_setting(self, name, value, on_pending=None):
        """Change one setting; the device shows old -> new and the owner holds B4. PIN, wipe and
        autolock off are device-only (PlanError before sending)."""
        self._confirmed(wire.CMD_SETTINGS_SET, wire.encode_setting(name, value), on_pending=on_pending)
        return self.settings()

    def get(self, eid):
        """Public fields of an entry -> (type, flags, {tag: bytes}): title, user, url, TOTP parameters,
        identity fields except birth date / ID number. Never passwords, TOTP secrets or notes."""
        d = self._request(wire.CMD_GET, struct.pack("<H", eid))
        _, etype, flags = struct.unpack("<HBB", d[:4])
        fields, i = {}, 4
        while i + 2 <= len(d):
            tag, ln = d[i], d[i + 1]
            fields[tag] = d[i + 2:i + 2 + ln]
            i += 2 + ln
        return etype, flags, fields

    def delete(self, eid, on_pending=None):
        """Delete an entry (confirmed on the device). Returns the id."""
        d = self._confirmed(wire.CMD_DELETE, struct.pack("<H", eid), on_pending=on_pending)
        return struct.unpack("<H", d[:2])[0]

    def lock(self):
        """Lock the vault now (no confirmation needed)."""
        self._request(wire.CMD_LOCK)

    def put(self, eid, etype, fields, on_pending=None):
        """Add (eid 0) or change an entry; fields: [(tag, bytes)]. Confirmed on the device -> id."""
        payload = struct.pack("<HB", eid, etype)
        for tag, val in fields:
            if len(val) > 255:
                raise LinkError("field %d longer than 255 bytes" % tag)
            payload += bytes([tag, len(val)]) + val
        if len(payload) > framing.MAX_PAYLOAD:
            raise LinkError("entry too large for one request")
        d = self._confirmed(wire.CMD_PUT, payload, on_pending=on_pending)
        return struct.unpack("<H", d[:2])[0]

    def add_totp(self, uri, bind, on_pending=None):
        """Add a TOTP entry from an otpauth:// URI, bound to a host name or app:<id> (the entry's
        URL). The device shows it and the owner confirms (session + PUT). The secret is never echoed.
        Returns the new entry id."""
        b = wire.check_bind(bind)
        title, account, fields = otpauth.parse(uri)
        f = [(otpauth.T_TITLE, title.encode("utf-8")), (otpauth.T_URL, (b if b.startswith("app:") else
                                                                        "https://" + b).encode("ascii"))]
        if account:
            f.append((otpauth.T_USER, account.encode("utf-8")[:64]))
        self.session(on_pending=on_pending)
        return self.put(0, wire.ENTRY_TOTP, f + fields, on_pending=on_pending)
