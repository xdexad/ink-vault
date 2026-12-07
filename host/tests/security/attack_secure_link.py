#!/usr/bin/env python3
"""On real hardware: attacks on the paired, encrypted link (INKVAULT_SECURE_LINK=1 build).

    # on the uConsole (board's own USB), board lock held, inkvaultd stopped, vault unlocked:
    python3 host/tests/security/attack_secure_link.py [--port /dev/ttyACM0]

The script pairs as the honest agent (the steps of Device.pair). It prints the 6-digit code and waits for the owner
to compare it with the e-paper and hold B4 (on a debug build the tester can send `long 4` on the UART
console instead). It pairs twice: once at the start, once after the DTR drop.

The attacks share the honest agent's port. The device cannot tell processes apart, and two readers on
one tty would steal each other's answers.

Checks after pairing:
  1. plain FILL_BEGIN, LIST, SET_TIME             -> 17
  2. forged SECURE frame, counter FF FF FF FF     -> 3, session still alive
  3. plain PAIR_COMMIT                            -> 6, session still alive
  4. replay of an accepted counter (valid tag)    -> 3, session still alive
  5. tampered tag                                 -> 3, session still alive
  6. DTR drop                                     -> session ends (9), plain FILL_BEGIN still 17
  7. re-pairing                                   -> works, encrypted GET_INFO works again
No secret is read or typed: the FILL_BEGIN requests are refused before they reach the screen.
Exit status 1 if a check fails.
"""
import argparse
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "host"))

from inkvault_agent.link import Device, LinkError, wire  # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  (%s)" % (detail,)) if detail and not ok else ""), flush=True)


def secure_alive(dev):
    try:
        info = dev.info()                                # goes inside SECURE while paired
        return info.get("paired", False)
    except LinkError as e:
        return "ended" if e.status == 9 else str(e)


def raw_secure(dev, ctr, inner, tamper=False):
    """A SECURE frame with an explicit counter, encrypted with the honest session key."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    seq = (dev.seq + 1) & 0xFF
    nonce = b"\x00" + bytes(7) + ctr.to_bytes(4, "big")
    ct = bytearray(AESGCM(dev._sec["k_hd"]).encrypt(nonce, inner, bytes([wire.CMD_SECURE, seq])))
    if tamper:
        ct[-1] ^= 0x5A
    return dev._raw_exchange(wire.CMD_SECURE, ctr.to_bytes(4, "little") + bytes(ct), seq=seq)


def pair(dev, label, approve=None):
    """The honest agent's pairing, step by step (like Device.pair). If the outcome POLL is refused with 17
    although the device paired, record it and derive the keys anyway so the attacks can run."""
    import hashlib
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    dev._sec = None
    priv = ec.generate_private_key(ec.SECP256R1())
    host_pub = priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    st, dev_pub = dev._raw_exchange(wire.CMD_PAIR_COMMIT, hashlib.sha256(b"IV-COMMIT" + host_pub).digest())
    check("%s: PAIR_COMMIT -> device key" % label, st == wire.OK and len(dev_pub) == 65, st)
    if st != wire.OK:
        return False
    code = int.from_bytes(hashlib.sha256(b"IV-SAS" + host_pub + bytes(dev_pub)).digest()[:4], "big") % 1000000
    st, _ = dev._raw_exchange(wire.CMD_PAIR_REVEAL, host_pub)
    check("%s: PAIR_REVEAL -> 7 (code on the e-paper)" % label, st == wire.PENDING, st)
    if st != wire.PENDING:
        return False
    print("\n>>> %s: code on the host %03d %03d — compare with the e-paper and hold B4" % (label, code // 1000, code % 1000),
          flush=True)
    if approve:
        approve()
    end = time.time() + 90
    while st == wire.PENDING and time.time() < end:
        time.sleep(0.3)
        try:
            st, _ = dev._raw_exchange(wire.CMD_POLL)
        except LinkError as e:
            if str(e) != "timeout":
                raise
    paired_flag = bool(dev._raw_exchange(wire.CMD_GET_INFO)[1][4] & 0x80)    # GET_INFO flags bit 7
    check("%s: the POLL after the owner's B4 answers OK" % label, st == wire.OK, (st, "device paired" if paired_flag else "not paired"))
    if not (st == wire.OK or (st == wire.NOT_PAIRED and paired_flag)):
        return False
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes(dev_pub))
    okm = HKDF(hashes.SHA256(), 64, salt=host_pub + bytes(dev_pub), info=b"InkVault link v4").derive(
        priv.exchange(ec.ECDH(), peer))
    dev._sec = {"k_hd": okm[:32], "k_dh": okm[32:], "tx": 0, "rx": 0}
    check("%s: encrypted GET_INFO works" % label, secure_alive(dev) is True, secure_alive(dev))
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default=None)
    a = ap.parse_args()
    with open(os.path.join(ROOT, "host", "inkvault_agent", "link", "examples", "login_devhub.json")) as f:
        fill = wire.encode_fill_begin(wire.plan_to_request(json.load(f)))

    dev = Device.open(a.port)
    try:
        info = dev.info()
        print("device: %s fw %s, unlocked %s, paired %s" % (info["name"], info["firmware"], info["unlocked"],
                                                             info["paired"]), flush=True)
        if not info["unlocked"]:
            print("unlock the vault on the device first")
            return 2
        if not pair(dev, "pairing 1"):
            return 1

        # 1. plain commands outside the short list are refused once paired
        for name, cmd, p in (("FILL_BEGIN", wire.CMD_FILL_BEGIN, fill), ("LIST", wire.CMD_LIST, b"\x00\x00"),
                             ("SET_TIME", wire.CMD_SET_TIME, struct.pack("<I", int(time.time())))):
            st, _ = dev._raw_exchange(cmd, p)
            check("plain %s while paired -> 17" % name, st == wire.NOT_PAIRED, st)

        # 2. forged frame with the last counter (no key): must not end the session
        st, _ = dev._raw_exchange(wire.CMD_SECURE, b"\xff\xff\xff\xff" + os.urandom(30))
        check("forged SECURE, counter FF FF FF FF -> 3", st == 3, st)
        check("session alive after the forged frame", secure_alive(dev) is True, secure_alive(dev))

        # 3. a plain PAIR_COMMIT from another program
        st, _ = dev._raw_exchange(wire.CMD_PAIR_COMMIT, os.urandom(32))
        check("plain PAIR_COMMIT while paired -> 6", st == 6, st)
        check("session alive after PAIR_COMMIT", secure_alive(dev) is True, secure_alive(dev))

        # 4. replay of a counter the device already accepted (valid tag)
        used = dev._sec["tx"]
        st, _ = raw_secure(dev, used, bytes([wire.CMD_GET_INFO]))
        check("replay of counter %d -> 3" % used, st == 3, st)
        # 5. tampered tag with a fresh counter
        st, _ = raw_secure(dev, used + 1, bytes([wire.CMD_GET_INFO]), tamper=True)
        check("tampered tag -> 3", st == 3, st)
        dev._sec["tx"] = used + 1                          # that counter is spent for the honest agent too
        check("session alive after replay / tampered frames", secure_alive(dev) is True, secure_alive(dev))

        # 6. DTR drop: the session ends, plain stays refused
        dev.ser.dtr = False
        time.sleep(0.5)
        dev.ser.dtr = True
        time.sleep(0.5)
        state = secure_alive(dev)
        check("DTR drop ends the session (next SECURE -> 9)", state == "ended", state)
        st, _ = dev._raw_exchange(wire.CMD_FILL_BEGIN, fill)
        check("plain FILL_BEGIN after the session ended -> 17", st == wire.NOT_PAIRED, st)

        # 7. the honest agent pairs again
        if pair(dev, "pairing 2"):
            check("encrypted GET_INFO after re-pairing", secure_alive(dev) is True, secure_alive(dev))
    finally:
        dev.close()
    fails = results.count(False)
    print("attack_secure_link: %d checks, %d failed" % (len(results), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
