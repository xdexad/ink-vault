#!/usr/bin/env python3
"""USB keyboard typing test for InkVault.

The board types text through its USB HID keyboard; a receiver in a terminal
the user has focused writes it to a file; then the file is compared with the
reference this script writes.

  1. In a terminal (the user clicks into it):   head -n LINES > typed.txt
  2. Run:  kbd_typing_test.py --lines 15 --expected expected.txt
  3. cmp typed.txt expected.txt

Lines are random printable ASCII (every character 0x20..0x7E can appear,
repeated spaces included), each sent as one console 'type' command over the
ST-LINK UART; the script waits until the keyboard is idle before the next one.
"""
import argparse
import random
import string
import time

import serial

PRINTABLE = string.ascii_letters + string.digits + string.punctuation + " "


def send(port, text, wait=0.3):
    port.write((text + "\r").encode())
    end = time.time() + wait
    out = b""
    while time.time() < end:
        out += port.read(4096)
    return out.decode("ascii", "replace")


def wait_idle(port, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        if "idle" in send(port, "kbd", 0.15):
            return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default="/dev/ttyACM0")
    ap.add_argument("--lines", type=int, default=15)
    ap.add_argument("--length", type=int, default=70, help="characters per line (<= 80)")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--expected", required=True, help="file to write the reference text to")
    ap.add_argument("--start-delay", type=float, default=0.0,
                    help="seconds to wait first, so the user can click into the receiver")
    a = ap.parse_args()

    rng = random.Random(a.seed)
    lines = []
    for i in range(a.lines):
        s = "".join(rng.choice(PRINTABLE) for _ in range(a.length))
        lines.append(s)
    # Every printable character at least once in the first lines.
    lines[0] = PRINTABLE[: a.length]
    if a.lines > 1:
        lines[1] = PRINTABLE[a.length:] + lines[1][len(PRINTABLE) - a.length:]

    with open(a.expected, "w") as f:
        f.write("".join(line + "\n" for line in lines))

    time.sleep(a.start_delay)
    t0 = time.time()
    with serial.Serial(a.port, 115200, timeout=0.05) as p:
        p.reset_input_buffer()
        for i, line in enumerate(lines):
            reply = send(p, "type " + line.replace("\\", "\\\\") + "\\n")
            if "typing %d of %d" % (len(line) + 1, len(line) + 1) not in reply:
                print("line %d not accepted: %r" % (i + 1, reply))
                return 1
            if not wait_idle(p):
                print("keyboard did not finish line %d" % (i + 1))
                return 1
    total = sum(len(x) + 1 for x in lines)
    dt = time.time() - t0
    print("typed %d lines, %d characters in %.1f s (%.0f chars/s incl. console overhead)"
          % (len(lines), total, dt, total / dt))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
