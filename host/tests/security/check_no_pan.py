#!/usr/bin/env python3
"""No real payment card number anywhere in the repository.

    python3 host/tests/security/check_no_pan.py [--all]   (default: files tracked by git + untracked, not ignored)

Finds every run of 12-19 digits (optionally separated by single spaces or dashes) that passes the Luhn
check and is not a published test card number. Prints file:line and a masked number (first 6 / last 4),
never the full number. Exit 1 if any is found.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# Published test numbers (card networks / payment providers' sandbox lists).
TEST_PANS = {
    "4111111111111111", "4012888888881881", "4222222222222", "4242424242424242", "4000056655665556",
    "4000000000000002", "4000000000009995", "5555555555554444", "5105105105105100", "5200828282828210",
    "2223003122003222", "378282246310005", "371449635398431", "378734493671000", "6011111111111117",
    "6011000990139424", "3530111333300000", "3566002020360505", "30569309025904", "38520000023237",
    "6200000000000005", "4000000760000002", "4000001240000000",
}
SKIP_DIRS = {".git", "node_modules", "build", "__pycache__", ".board_lock"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".bin", ".elf", ".hex", ".o", ".a", ".so", ".ttf", ".otf",
            ".woff", ".woff2", ".mp4", ".webm", ".zip", ".gz", ".ivt", ".ivbak", ".pbbak", ".ico", ".svgz", ".gguf"}
RUN = re.compile(r"(?<![0-9A-Za-z.])\d(?:[ -]?\d){11,18}(?![0-9A-Za-z.])")   # not inside hex digests / words


def luhn(d):
    s, alt = 0, False
    for c in reversed(d):
        n = ord(c) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        s += n
        alt = not alt
    return s % 10 == 0


def files(all_files):
    if not all_files:
        try:
            out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                                 capture_output=True, check=True).stdout
            return [os.path.join(ROOT, p.decode()) for p in out.split(b"\0") if p]
        except (OSError, subprocess.CalledProcessError):
            pass
    res = []
    for d, dirs, fs in os.walk(ROOT):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        res += [os.path.join(d, f) for f in fs]
    return res


def looks_like_pan(d):
    # IIN ranges of real networks only: Visa 4, Mastercard 51-55 / 2221-2720, Amex 34/37, Discover 6011/65/644-649,
    # JCB 3528-3589, Diners 36/38/300-305, UnionPay 62; plain numbers (timestamps, ids) are mostly outside these
    if not luhn(d):
        return False
    p2, p4 = int(d[:2]), int(d[:4])
    return (d[0] == "4" or 51 <= p2 <= 55 or 2221 <= p4 <= 2720 or p2 in (34, 37, 36, 38, 62, 65)
            or p4 == 6011 or 644 <= int(d[:3]) <= 649 or 3528 <= p4 <= 3589 or 300 <= int(d[:3]) <= 305)


def scan(paths):
    hits = []
    for path in paths:
        if os.path.splitext(path)[1].lower() in SKIP_EXT or not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for no, line in enumerate(f, 1):
                    for m in RUN.finditer(line):
                        d = re.sub(r"[ -]", "", m.group(0))
                        if 12 <= len(d) <= 19 and d not in TEST_PANS and looks_like_pan(d):
                            hits.append((os.path.relpath(path, ROOT), no, d[:6] + "…" + d[-4:]))
        except OSError:
            continue
    return hits


def self_test():
    assert luhn("4111111111111111") and not luhn("4111111111111112")
    assert scan_text("card 4111 1111 1111 1111 ok") == []
    assert scan_text("card 4539 1488 0343 646" + "7 x") != []     # Luhn-valid, not a test number (split: no hit here)
    assert scan_text("t=1732838400000 id 1234567890123") == []    # timestamps / ids
    assert scan_text("digest 9f" + "5159350000000000" + "eb96") == []   # inside a hex digest
    return True


def scan_text(t):
    out = []
    for m in RUN.finditer(t):
        d = re.sub(r"[ -]", "", m.group(0))
        if 12 <= len(d) <= 19 and d not in TEST_PANS and looks_like_pan(d):
            out.append(d)
    return out


def main():
    self_test()
    hits = scan(files("--all" in sys.argv))
    for f, no, masked in hits:
        print("PAN-like number (not a published test card): %s:%d %s" % (f, no, masked))
    print("check_no_pan: %d finding%s" % (len(hits), "" if len(hits) == 1 else "s"))
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
