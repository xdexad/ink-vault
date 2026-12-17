#!/usr/bin/env python3
"""Talk to the InkVault CCID interface directly over libusb (ctypes, no extra packages), for board
tests where pcscd does not bind the reader (libccid only knows listed VID:PIDs).

  ccid_raw.py status                  GetSlotStatus (card present = vault unlocked)
  ccid_raw.py atr                     IccPowerOn -> ATR
  ccid_raw.py apdu <hex> [<hex>...]   power on, send APDUs (61xx answered with GET RESPONSE)
  ccid_raw.py sign [--slot 9a|9c] [--pin 123456]
                                      SELECT, VERIFY, read the slot's certificate, one ECDSA signature
                                      (hold B4 on the device), verified against the certificate key;
                                      SHA-256 for a P-256 key, SHA-384 for a P-384 key
  ccid_raw.py ecdh [--slot 9d]        key agreement with an ephemeral key of the certificate's curve (hold B4);
                                      prints only whether both sides got the same secret
  ccid_raw.py unblock [--pin 123456]  three wrong PINs (PIN blocked), RESET RETRY COUNTER with the default PUK
                                      12345678 and the new PIN (hold B4), then VERIFY with it

--pin on the command line is visible in ps: use it only with the published test PIN 123456.
Never resets the USB device (the uConsole hub dislikes fast re-enumeration). Nothing secret is printed
(the PIN only goes to the card).
"""
import argparse
import ctypes
import hashlib
import os
import struct
import sys
import time

VID, PID = 0x1209, 0x0001
EP_OUT, EP_IN = 0x07, 0x87

lib = ctypes.CDLL("libusb-1.0.so.0")
lib.libusb_open_device_with_vid_pid.restype = ctypes.c_void_p
lib.libusb_open_device_with_vid_pid.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint16]
lib.libusb_claim_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
lib.libusb_release_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
lib.libusb_close.argtypes = [ctypes.c_void_p]
lib.libusb_bulk_transfer.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_void_p, ctypes.c_int,
                                     ctypes.POINTER(ctypes.c_int), ctypes.c_uint]


class Reader:
    def __init__(self, interface, claim_wait=90.0):
        self.ctx = ctypes.c_void_p()
        if lib.libusb_init(ctypes.byref(self.ctx)) != 0:
            sys.exit("libusb_init failed")
        self.h = lib.libusb_open_device_with_vid_pid(self.ctx, VID, PID)
        if not self.h:
            sys.exit("device 1209:0001 not found or no permission")
        self.iface = interface
        # pcscd (once libccid lists 1209:0001) keeps the CCID interface claimed while it runs; with
        # --auto-exit it quits about 60 s after its last PC/SC client. LIBUSB_ERROR_BUSY (-6): wait for that.
        deadline = time.time() + claim_wait
        told = False
        while True:
            r = lib.libusb_claim_interface(self.h, interface)
            if r == 0:
                break
            if r != -6 or time.time() > deadline:
                lib.libusb_close(self.h)
                sys.exit(f"claim interface {interface} failed: {r}"
                         + (" (busy: pcscd holds the reader; stop PC/SC clients or use ccid_check.sh)" if r == -6 else ""))
            if not told:
                print("interface busy (pcscd holds the reader, it exits ~60 s after its last client): waiting",
                      file=sys.stderr, flush=True)
                told = True
            time.sleep(2)
        self.seq = 0

    def close(self):
        lib.libusb_release_interface(self.h, self.iface)
        lib.libusb_close(self.h)

    def xfer(self, mtype, data=b"", b7=0, timeout_s=70.0):
        self.seq = (self.seq + 1) & 0xFF
        msg = struct.pack("<BIBBBBB", mtype, len(data), 0, self.seq, b7, 0, 0) + data
        buf = ctypes.create_string_buffer(msg, len(msg))
        n = ctypes.c_int()
        r = lib.libusb_bulk_transfer(self.h, EP_OUT, buf, len(msg), ctypes.byref(n), 3000)
        if r != 0:
            raise RuntimeError(f"bulk OUT failed {r}")
        t0 = time.time()
        while True:
            rb = ctypes.create_string_buffer(512)
            r = lib.libusb_bulk_transfer(self.h, EP_IN, rb, 512, ctypes.byref(n), 5000)
            if r != 0:
                raise RuntimeError(f"bulk IN failed {r}")
            ans = rb.raw[: n.value]
            if len(ans) < 10:
                raise RuntimeError(f"short answer {ans.hex()}")
            status = ans[7]
            if status & 0xC0 == 0x80:          # time extension: the owner is deciding
                if time.time() - t0 > timeout_s:
                    raise RuntimeError("no answer")
                continue
            dlen = struct.unpack("<I", ans[1:5])[0]
            return ans[0], status, ans[8], ans[10:10 + dlen], ans[6]

    def status(self):
        t, st, err, _, _ = self.xfer(0x65)
        return st & 3, st >> 6, err

    def power_on(self):
        t, st, err, data, _ = self.xfer(0x62)
        if st & 0x40:
            raise RuntimeError(f"power on failed: status {st:02X} error {err:02X} (vault locked?)")
        return data

    def apdu(self, a):
        t, st, err, data, _ = self.xfer(0x6F, a)
        if st & 0x40:
            raise RuntimeError(f"XfrBlock failed: status {st:02X} error {err:02X}")
        out, sw = data[:-2], data[-2:]
        while sw[0] == 0x61:
            t, st, err, data, _ = self.xfer(0x6F, bytes([0x00, 0xC0, 0x00, 0x00, sw[1]]))
            out += data[:-2]
            sw = data[-2:]
        return out, (sw[0] << 8) | sw[1]


def tlv(buf, i=0):
    t = buf[i]; i += 1
    if t & 0x1F == 0x1F:
        t = (t << 8) | buf[i]; i += 1
    ln = buf[i]; i += 1
    if ln == 0x81:
        ln = buf[i]; i += 1
    elif ln == 0x82:
        ln = (buf[i] << 8) | buf[i + 1]; i += 2
    return t, buf[i:i + ln], i + ln


SELECT = bytes.fromhex("00A4040009A00000030800001000")
SLOTS = {"9a": (0x9A, 0x05), "9c": (0x9C, 0x0A), "9d": (0x9D, 0x0B)}     # slot -> (reference, certificate tag 5FC1xx)


def pin_bytes(pin):
    return pin.encode().ljust(8, b"\xff")


def read_cert(rd, slot):
    """Power on, SELECT, GET DATA of the slot's certificate -> DER (exits when there is no key)."""
    print("ATR", rd.power_on().hex())
    r, sw = rd.apdu(SELECT)
    print(f"SELECT {sw:04X}")
    r, sw = rd.apdu(bytes([0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, SLOTS[slot][1], 0x00]))
    if sw != 0x9000:
        sys.exit(f"no certificate in {slot.upper()} ({sw:04X}): run 'ccid gen {slot}' on the device first")
    _, obj, _ = tlv(r)
    _, cert, _ = tlv(obj)
    print(f"certificate {slot.upper()}: {len(cert)} bytes")
    return cert


def verify_pin(rd, pin):
    r, sw = rd.apdu(bytes([0x00, 0x20, 0x00, 0x80, 8]) + pin_bytes(pin))
    print(f"VERIFY {sw:04X}")
    if sw != 0x9000:
        sys.exit("PIN not accepted")


def general_auth(rd, alg, ref, body, what):
    data = bytes([0x7C]) + der_len(len(body)) + body
    print(f"GENERAL AUTHENTICATE: hold B4 on the device ({what})", flush=True)
    t0 = time.time()
    r, sw = rd.apdu(bytes([0x00, 0x87, alg, ref, len(data)]) + data + b"\x00")
    print(f"GENERAL AUTHENTICATE {sw:04X} after {time.time() - t0:.1f} s")
    if sw != 0x9000:
        sys.exit(1)
    _, dyn, _ = tlv(r)
    _, val, _ = tlv(dyn)
    return val


def der_len(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n])


def cmd_sign(rd, pin, slot):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    cert = read_cert(rd, slot)
    key = x509.load_der_x509_certificate(cert).public_key()
    p384 = key.curve.key_size == 384
    print(f"key: {'P-384' if p384 else 'P-256'}")
    verify_pin(rd, pin)                                # 9C: right before the signature
    msg = os.urandom(64)
    h = (hashlib.sha384 if p384 else hashlib.sha256)(msg).digest()
    sig = general_auth(rd, 0x14 if p384 else 0x11, SLOTS[slot][0], bytes([0x82, 0x00, 0x81, len(h)]) + h, "PIV SIGN")
    key.verify(sig, msg, ec.ECDSA(hashes.SHA384() if p384 else hashes.SHA256()))
    print("signature VERIFIED with the certificate key")


def cmd_ecdh(rd, pin, slot):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    cert = read_cert(rd, slot)
    card = x509.load_der_x509_certificate(cert).public_key()
    p384 = card.curve.key_size == 384
    print(f"key: {'P-384' if p384 else 'P-256'}")
    eph = ec.generate_private_key(ec.SECP384R1() if p384 else ec.SECP256R1())
    pt = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    verify_pin(rd, pin)
    z = general_auth(rd, 0x14 if p384 else 0x11, SLOTS[slot][0], bytes([0x82, 0x00, 0x85, len(pt)]) + pt, "PIV KEY")
    want = eph.exchange(ec.ECDH(), card)
    print(f"shared secret {len(z)} bytes: " + ("MATCHES the computer's side" if z == want else "DIFFERS"))
    if z != want:
        sys.exit(1)


def cmd_unblock(rd, pin):
    rd.power_on()
    r, sw = rd.apdu(SELECT)
    r, sw = rd.apdu(bytes([0x00, 0x20, 0x00, 0x80]))
    print(f"PIN status {sw:04X}")
    for _ in range(3):
        r, sw = rd.apdu(bytes([0x00, 0x20, 0x00, 0x80, 8]) + pin_bytes("000000"))
    print(f"three wrong PINs: {sw:04X}")
    if sw != 0x6983:
        sys.exit("PIN not blocked")
    print("RESET RETRY COUNTER: hold B4 on the device (UNBLOCK PIV PIN)", flush=True)
    t0 = time.time()
    r, sw = rd.apdu(bytes([0x00, 0x2C, 0x00, 0x80, 16]) + pin_bytes("12345678") + pin_bytes(pin))
    print(f"RESET RETRY COUNTER {sw:04X} after {time.time() - t0:.1f} s")
    r, sw2 = rd.apdu(bytes([0x00, 0x20, 0x00, 0x80, 8]) + pin_bytes(pin))
    print(f"VERIFY with the new PIN {sw2:04X}")
    if sw != 0x9000 or sw2 != 0x9000:
        sys.exit(1)
    print("PIN UNBLOCKED with the PUK")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["status", "atr", "apdu", "sign", "ecdh", "unblock"])
    ap.add_argument("apdus", nargs="*")
    ap.add_argument("--pin", default="123456")
    ap.add_argument("--slot", choices=sorted(SLOTS), help="sign: 9a (default) or 9c; ecdh: 9d")
    ap.add_argument("--interface", type=int, default=6, help="CCID interface number (6 debug, 4 demo)")
    ap.add_argument("--claim-wait", type=float, default=90.0, help="seconds to wait while pcscd holds the interface")
    a = ap.parse_intermixed_args()          # "apdu --interface 6 <hex> <hex>" as well as "apdu <hex> --interface 6"
    rd = Reader(a.interface, a.claim_wait)
    try:
        if a.cmd == "status":
            icc, cmd, err = rd.status()
            print(f"slot: {['present, active', 'present, inactive', 'ABSENT (vault locked)'][icc]}, cmd {cmd}, err {err:02X}")
        elif a.cmd == "atr":
            print("ATR", rd.power_on().hex())
        elif a.cmd == "apdu":
            rd.power_on()
            for h in a.apdus:
                r, sw = rd.apdu(bytes.fromhex(h))
                print(f"{h} -> {r.hex()} {sw:04X}")
        elif a.cmd == "sign":
            cmd_sign(rd, a.pin, a.slot or "9a")
        elif a.cmd == "ecdh":
            cmd_ecdh(rd, a.pin, a.slot or "9d")
        else:
            cmd_unblock(rd, a.pin)
    finally:
        rd.close()


if __name__ == "__main__":
    main()
