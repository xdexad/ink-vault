#!/usr/bin/env python3
"""InkVault firmware signing (format: firmware/UPDATE_FORMAT.md, firmware/bootloader/boot_image.h).

    fw_sign.py sign --app inkvault.elf --boot inkvault_boot.elf --out DIR [--key KEY.pem] [--dev-image]
        writes DIR/inkvault.ivfw (signed update file: manifest + image) and DIR/inkvault_full.hex
        (bootloader + manifest page + application, for the ST-LINK or the ROM bootloader)
    fw_sign.py check FILE.ivfw [--key KEY.pem ...]     prints the manifest, checks signature and hashes
    fw_sign.py genkey KEY.pem                           new release key (P-256, SEC1 PEM, mode 0600)
    fw_sign.py pubkey [KEY.pem]                         public key and key id (no key: the development key)
    fw_sign.py keys-header OUT.h --release KEY_OR_PUB   the bootloader's trusted keys (C header)

Without --key the development key signs. It is derived from a public string, so anyone can sign with it:
a development bootloader trusts it, a release bootloader does not. A release key stays off the repository
(release/keys/, never committed); lose it and devices with the release bootloader take new firmware only
over the ST-LINK.

Pure Python (hashlib only): ECDSA P-256 with deterministic nonces (RFC 6979), SEC1 / PKCS#8 PEM keys.
"""
import argparse
import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import subprocess
import sys
import time

# -- flash layout (boot_image.h) ----------------------------------------------------------------
BOOT_BASE = 0x08000000
BOOT_SIZE = 0x6000                 # bootloader code; 0x08006000 is the version floor page
MAN_ADDR = 0x08008000
APP_ADDR = 0x0800A000
APP_END = 0x08080000
APP_MAX = APP_END - APP_ADDR
PAGE = 8192
PAGES_MAX = APP_MAX // PAGE
MAN_MAGIC = 0x57465649
MAN_FORMAT = 1
MAN_SIZE = 2048
MAN_SIGNED = 1984
FLAG_DEV = 1
FLAG_BOOT = 2                      # a bootloader image (.ivbl, self-update by the firmware: app/bootupd.h)
BOOT_IMAGE_MAX = 0x4000            # pages 0 and 1 (write-protection group 0)
BOOT_INFO_OFS = 0x200
BOOT_INFO_MAGIC = 0x544F4256
DEV_SEED = b"InkVault development signing key - public, anyone can sign with it"

# -- P-256 --------------------------------------------------------------------------------------
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def on_curve(pt):
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - x * x * x - A * x - B) % P == 0


def pub_of(d):
    return _mul(d, G)


def pub_bytes(pt):
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def key_id(pt):
    return hashlib.sha256(pub_bytes(pt)).digest()[:8]


def _rfc6979_k(d, h):
    x = d.to_bytes(32, "big")
    h1 = (int.from_bytes(h, "big") % N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        t = int.from_bytes(v, "big")
        if 1 <= t < N:
            return t
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign(d, h):
    """(r, s) of the 32-byte hash h, low-s form."""
    e = int.from_bytes(h, "big")
    k = _rfc6979_k(d, h)
    r = pub_of(k)[0] % N
    s = pow(k, -1, N) * (e + r * d) % N
    if not (r and s):                       # probability ~2^-256; RFC 6979 would give the same k again
        raise ValueError("signature with r or s = 0: change the input (e.g. the build time) and sign again")
    return r, min(s, N - s)


def verify(pt, h, r, s):
    if not (1 <= r < N and 1 <= s < N) or not on_curve(pt):
        return False
    e = int.from_bytes(h, "big")
    w = pow(s, -1, N)
    q = _add(_mul(e * w % N, G), _mul(r * w % N, pt))
    return q is not None and q[0] % N == r


def dev_key():
    return int.from_bytes(hashlib.sha256(DEV_SEED).digest(), "big") % (N - 1) + 1


# -- PEM (SEC1 "EC PRIVATE KEY", PKCS#8 "PRIVATE KEY", SubjectPublicKeyInfo "PUBLIC KEY") ----------
OID_P256 = bytes.fromhex("06082a8648ce3d030107")
OID_EC = bytes.fromhex("06072a8648ce3d0201")


def _der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else (bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255]))
    return bytes([tag]) + ln + body


def _pem(label, der):
    b = base64.b64encode(der).decode()
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(b[i:i + 64] for i in range(0, len(b), 64)),
                                                         label)


def key_pem(d):
    pub = pub_bytes(pub_of(d))
    body = _der(2, b"\x01") + _der(4, d.to_bytes(32, "big")) + _der(0xA0, OID_P256) + _der(0xA1, _der(3, b"\x00" + pub))
    return _pem("EC PRIVATE KEY", _der(0x30, body))


def _pem_der(text):
    m = re.search(r"-----BEGIN ([A-Z ]+)-----(.*?)-----END \1-----", text, re.S)
    if not m:
        raise ValueError("no PEM block")
    return m.group(1), base64.b64decode("".join(m.group(2).split()))


def load_key(path):
    """('priv', d) or ('pub', point) from a PEM file."""
    label, der = _pem_der(open(path, encoding="ascii").read())
    if label == "EC PRIVATE KEY":
        i = der.index(b"\x04\x20")                      # OCTET STRING of 32 bytes: d
        return "priv", int.from_bytes(der[i + 2:i + 34], "big")
    if label == "PRIVATE KEY":
        if OID_P256 not in der:
            raise ValueError("not a P-256 key")
        i = der.index(b"\x04\x20", der.index(OID_P256))
        return "priv", int.from_bytes(der[i + 2:i + 34], "big")
    if label == "PUBLIC KEY":
        if OID_P256 not in der:
            raise ValueError("not a P-256 key")
        raw = der[-65:]
        if raw[0] != 4:
            raise ValueError("compressed public keys are not supported")
        return "pub", (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:], "big"))
    raise ValueError("unsupported PEM block %s" % label)


def pub_pem(pt):
    spki = _der(0x30, _der(0x30, OID_EC + OID_P256) + _der(3, b"\x00" + pub_bytes(pt)))
    return _pem("PUBLIC KEY", spki)


# -- ELF ------------------------------------------------------------------------------------------
def elf_image(path):
    """(lowest address, bytes) of the loadable flash content of a 32-bit little-endian ELF (PT_LOAD
    segments by physical address, gaps 0xFF)."""
    raw = open(path, "rb").read()
    if raw[:4] != b"\x7fELF" or raw[4] != 1 or raw[5] != 1:
        raise ValueError("%s: not a 32-bit little-endian ELF" % path)
    phoff, = struct.unpack_from("<I", raw, 28)
    phentsize, phnum = struct.unpack_from("<HH", raw, 42)
    segs = []
    for i in range(phnum):
        ptype, off, _vaddr, paddr, filesz, _memsz, _flags, _align = struct.unpack_from("<8I", raw, phoff + i * phentsize)
        if ptype == 1 and filesz:
            segs.append((paddr, raw[off:off + filesz]))
    if not segs:
        raise ValueError("%s: nothing to load" % path)
    lo = min(a for a, _ in segs)
    hi = max(a + len(b) for a, b in segs)
    img = bytearray(b"\xff" * (hi - lo))
    for a, b in segs:
        img[a - lo:a - lo + len(b)] = b
    return lo, bytes(img)


def ihex(chunks):
    """Intel HEX of [(address, bytes)]."""
    out = []

    def rec(addr, typ, data):
        b = bytes([len(data), (addr >> 8) & 255, addr & 255, typ]) + data
        out.append(":%s%02X" % (b.hex().upper(), (-sum(b)) & 255))
    for base, data in chunks:
        hi = None
        for i in range(0, len(data), 16):
            a = base + i
            if a >> 16 != hi:
                hi = a >> 16
                rec(0, 4, struct.pack(">H", hi))
            rec(a & 0xFFFF, 0, data[i:i + 16])
    rec(0, 1, b"")
    return "\n".join(out) + "\n"


# -- manifest -------------------------------------------------------------------------------------
def pack_version(s):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", s)
    if not m:
        raise ValueError("version %r is not x.y.z" % s)
    a, b, c = (int(x) for x in m.groups())
    if max(a, b, c) > 255:
        raise ValueError("version %r: each part must be 0..255" % s)
    return a << 24 | b << 16 | c << 8


def make_manifest(image, d, version, git="", flags=0, build_time=None):
    if len(image) > APP_MAX:
        raise ValueError("image of %d bytes does not fit the %d-byte slot" % (len(image), APP_MAX))
    if len(image) < 1024:
        raise ValueError("image of %d bytes: the bootloader takes 1024 bytes or more" % len(image))
    pt = pub_of(d)
    pages = [hashlib.sha256(image[i:i + PAGE]).digest() for i in range(0, len(image), PAGE)]
    head = struct.pack("<IHHIIIIII", MAN_MAGIC, MAN_FORMAT, MAN_SIZE, pack_version(version), APP_ADDR, len(image),
                       PAGE, flags, int(time.time()) if build_time is None else build_time)
    head += version.encode()[:16].ljust(16, b"\0") + key_id(pt) + git.encode()[:8].ljust(8, b"\0")
    head += hashlib.sha256(image).digest()
    body = head + b"".join(pages).ljust(PAGES_MAX * 32, b"\0")
    assert len(body) == MAN_SIGNED
    r, s = sign(d, hashlib.sha256(body).digest())
    return body + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def make_boot_manifest(image, d, version, git="", flags=0, build_time=None):
    """Manifest of a bootloader image (.ivbl): load address 0x08000000, FLAG_BOOT, version = BOOT_VERSION."""
    if len(image) % 16:
        image += b"\xff" * (16 - len(image) % 16)
    if not 1024 <= len(image) <= BOOT_IMAGE_MAX:
        raise ValueError("bootloader image of %d bytes: 1024 .. %d" % (len(image), BOOT_IMAGE_MAX))
    pt = pub_of(d)
    pages = [hashlib.sha256(image[i:i + PAGE]).digest() for i in range(0, len(image), PAGE)]
    head = struct.pack("<IHHIIIIII", MAN_MAGIC, MAN_FORMAT, MAN_SIZE, version, BOOT_BASE, len(image), PAGE,
                       flags | FLAG_BOOT, int(time.time()) if build_time is None else build_time)
    head += ("boot %d" % version).encode()[:16].ljust(16, b"\0") + key_id(pt) + git.encode()[:8].ljust(8, b"\0")
    head += hashlib.sha256(image).digest()
    body = head + b"".join(pages).ljust(PAGES_MAX * 32, b"\0")
    r, s = sign(d, hashlib.sha256(body).digest())
    return body + r.to_bytes(32, "big") + s.to_bytes(32, "big"), image


def parse_manifest(man):
    if len(man) < MAN_SIZE:
        raise ValueError("short manifest")
    f = struct.unpack_from("<IHHIIIIII", man, 0)
    m = dict(zip(("magic", "format", "size", "version", "load_addr", "image_size", "page_size", "flags",
                  "build_time"), f))
    m["version_str"] = man[32:48].rstrip(b"\0").decode("ascii", "replace")
    m["key_id"] = man[48:56]
    m["git"] = man[56:64].rstrip(b"\0").decode("ascii", "replace")
    m["image_sha256"] = man[64:96]
    m["pages"] = [man[96 + 32 * i:128 + 32 * i] for i in range(PAGES_MAX)]
    m["r"] = int.from_bytes(man[MAN_SIGNED:MAN_SIGNED + 32], "big")
    m["s"] = int.from_bytes(man[MAN_SIGNED + 32:MAN_SIZE], "big")
    return m


def check_file(blob, keys):
    """Problems of an .ivfw file ([] = good) and its manifest. keys: {name: point}."""
    m = parse_manifest(blob)
    image = blob[MAN_SIZE:]
    bad = []
    if m["magic"] != MAN_MAGIC or m["format"] != MAN_FORMAT or m["size"] != MAN_SIZE:
        bad.append("not an InkVault firmware file")
        return bad, m
    boot = bool(m["flags"] & FLAG_BOOT)
    if m["load_addr"] != (BOOT_BASE if boot else APP_ADDR) or m["page_size"] != PAGE:
        bad.append("made for another flash layout")
    if m["image_size"] != len(image) or len(image) > (BOOT_IMAGE_MAX if boot else APP_MAX):
        bad.append("image size %d, file holds %d" % (m["image_size"], len(image)))
    name = next((n for n, pt in keys.items() if key_id(pt) == m["key_id"]), None)
    if name is None:
        bad.append("signed with an unknown key %s" % m["key_id"].hex())
    elif not verify(keys[name], hashlib.sha256(blob[:MAN_SIGNED]).digest(), m["r"], m["s"]):
        bad.append("bad signature")
    m["key_name"] = name
    if hashlib.sha256(image).digest() != m["image_sha256"]:
        bad.append("image hash differs")
    for i in range(0, len(image), PAGE):
        if hashlib.sha256(image[i:i + PAGE]).digest() != m["pages"][i // PAGE]:
            bad.append("page %d hash differs" % (i // PAGE))
            break
    return bad, m


def known_keys(extra=()):
    keys = {"development": pub_of(dev_key())}
    here = os.path.dirname(os.path.abspath(__file__))
    rel = os.path.join(here, "..", "bootloader", "keys", "release.pub.pem")
    if os.path.exists(rel):
        keys["release"] = load_key(rel)[1]
    for p in extra:
        kind, v = load_key(p)
        keys[os.path.basename(p)] = pub_of(v) if kind == "priv" else v
    return keys


# -- commands -------------------------------------------------------------------------------------
def git_rev(root):
    try:
        return subprocess.run(["git", "-C", root, "rev-parse", "--short=7", "HEAD"], capture_output=True, text=True,
                              timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def cmd_sign(a):
    lo, image = elf_image(a.app)
    if lo != APP_ADDR:
        raise SystemExit("fw_sign: %s starts at 0x%08X, not at the application slot 0x%08X" % (a.app, lo, APP_ADDR))
    if a.key:
        kind, d = load_key(a.key)
        if kind != "priv":
            raise SystemExit("fw_sign: %s holds no private key" % a.key)
    else:
        d = dev_key()
    version = a.version or re.search(r'FW_VERSION\s+"([^"]+)"', open(a.version_h).read()).group(1)
    man = make_manifest(image, d, version, git=a.git or git_rev(os.path.dirname(os.path.abspath(__file__))),
                        flags=FLAG_DEV if a.dev_image else 0)
    os.makedirs(a.out, exist_ok=True)
    name = a.name or "inkvault"
    with open(os.path.join(a.out, name + ".ivfw"), "wb") as f:
        f.write(man + image)
    chunks = []
    if a.boot:
        blo, boot = elf_image(a.boot)
        if blo != BOOT_BASE or len(boot) > BOOT_SIZE:
            raise SystemExit("fw_sign: the bootloader must start at 0x%08X and fit %d bytes" % (BOOT_BASE, BOOT_SIZE))
        chunks.append((BOOT_BASE, boot))
    chunks += [(MAN_ADDR, man), (APP_ADDR, image)]
    with open(os.path.join(a.out, name + "_full.hex"), "w") as f:
        f.write(ihex(chunks))
    if a.boot:                                       # one binary from 0x08000000 for the ROM bootloader (flash-usb)
        full = bytearray(b"\xff" * (APP_ADDR - BOOT_BASE + len(image)))
        for base, data in chunks:
            full[base - BOOT_BASE:base - BOOT_BASE + len(data)] = data
        with open(os.path.join(a.out, name + "_full.bin"), "wb") as f:
            f.write(full)
    print("signed %s %s: %d bytes (%d%% of the slot), key %s%s" % (
        name, version, len(image), 100 * len(image) // APP_MAX, key_id(pub_of(d)).hex(),
        " (development key)" if not a.key else "") + (", development image" if a.dev_image else ""))


def cmd_sign_boot(a):
    lo, image = elf_image(a.boot)
    if lo != BOOT_BASE:
        raise SystemExit("fw_sign: %s starts at 0x%08X, not at 0x%08X" % (a.boot, lo, BOOT_BASE))
    magic, version, bflags = struct.unpack_from("<III", image, BOOT_INFO_OFS)
    if magic != BOOT_INFO_MAGIC:
        raise SystemExit("fw_sign: %s has no bootloader information block" % a.boot)
    if a.key:
        kind, d = load_key(a.key)
        if kind != "priv":
            raise SystemExit("fw_sign: %s holds no private key" % a.key)
    else:
        d = dev_key()
    man, image = make_boot_manifest(image, d, version, git=a.git or git_rev(os.path.dirname(os.path.abspath(__file__))),
                                    flags=FLAG_DEV if bflags & 1 else 0)
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, (a.name or "inkvault_boot") + ".ivbl")
    with open(path, "wb") as f:
        f.write(man + image)
    print("signed bootloader %d (%s): %d bytes, key %s%s" % (version, "development" if bflags & 1 else "release",
                                                              len(image), key_id(pub_of(d)).hex(),
                                                              " (development key)" if not a.key else ""))


def cmd_check(a):
    blob = open(a.file, "rb").read()
    bad, m = check_file(blob, known_keys(a.key or []))
    print("InkVault %s %s (git %s), %d bytes, signed %s with %s key %s%s" % (
        "bootloader" if m.get("flags", 0) & FLAG_BOOT else "firmware", m.get("version_str"), m.get("git") or "-", m.get("image_size", 0),
        time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(m.get("build_time", 0))),
        m.get("key_name") or "an unknown", m["key_id"].hex(), ", development image" if m.get("flags", 0) & FLAG_DEV else ""))
    for b in bad:
        print("BAD   " + b)
    print("good" if not bad else "NOT GOOD")
    return 1 if bad else 0


def cmd_genkey(a):
    if os.path.exists(a.file):
        raise SystemExit("fw_sign: %s exists" % a.file)
    d = secrets.randbelow(N - 1) + 1
    fd = os.open(a.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key_pem(d))
    print("new key %s, id %s; keep a copy offline" % (a.file, key_id(pub_of(d)).hex()))


def cmd_pubkey(a):
    if a.file:
        kind, v = load_key(a.file)
        pt = pub_of(v) if kind == "priv" else v
    else:
        pt = pub_of(dev_key())
    sys.stdout.write(pub_pem(pt))
    print("key id %s" % key_id(pt).hex())


def cmd_keys_header(a):
    kind, v = load_key(a.release)
    rel = pub_of(v) if kind == "priv" else v
    dev = pub_of(dev_key())

    def arr(name, b):
        rows = ["  " + ", ".join("0x%02X" % x for x in b[i:i + 13]) + "," for i in range(0, len(b), 13)]
        return "static const uint8_t %s[65] = {\n%s\n};\n" % (name, "\n".join(rows))
    text = ("/* Trusted public keys of the bootloader (P-256, 04 || X || Y). Generated by\n"
            " * firmware/tools/fw_sign.py keys-header; the private release key is never in the repository,\n"
            " * the development key is public (fw_sign.py derives it from a published string). */\n"
            "#ifndef BOOT_KEYS_H\n#define BOOT_KEYS_H\n\n#include <stdint.h>\n\n")
    text += arr("boot_key_release", pub_bytes(rel)) + "\n" + arr("boot_key_dev", pub_bytes(dev))
    text += "\n#endif /* BOOT_KEYS_H */\n"
    open(a.out, "w").write(text)
    print("%s: release %s, development %s" % (a.out, key_id(rel).hex(), key_id(dev).hex()))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="fw_sign.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--app", required=True)
    s.add_argument("--boot")
    s.add_argument("--out", required=True)
    s.add_argument("--key")
    s.add_argument("--version")
    s.add_argument("--version-h", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                                     "inkvault_cmake", "app", "version.h"))
    s.add_argument("--git")
    s.add_argument("--name")
    s.add_argument("--dev-image", action="store_true", help="mark as a development build")
    c = sub.add_parser("check")
    c.add_argument("file")
    c.add_argument("--key", action="append")
    g = sub.add_parser("genkey")
    g.add_argument("file")
    p = sub.add_parser("pubkey")
    p.add_argument("file", nargs="?")
    b = sub.add_parser("sign-boot", help="bootloader image -> .ivbl (self-update by the firmware)")
    b.add_argument("--boot", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--key")
    b.add_argument("--git")
    b.add_argument("--name")
    k = sub.add_parser("keys-header")
    k.add_argument("out")
    k.add_argument("--release", required=True)
    a = ap.parse_args(argv)
    return {"sign": cmd_sign, "check": cmd_check, "genkey": cmd_genkey, "pubkey": cmd_pubkey,
            "keys-header": cmd_keys_header, "sign-boot": cmd_sign_boot}[a.cmd](a) or 0


if __name__ == "__main__":
    raise SystemExit(main())
