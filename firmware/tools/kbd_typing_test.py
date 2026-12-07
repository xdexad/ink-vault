#!/usr/bin/env python3
"""USB keyboard typing test for InkVault.

The board types text through its USB HID keyboard; a receiver in a terminal
the user has focused writes it to a file; then the file is compared with the
reference this script writes.

  1. In a terminal (the user clicks into it):   head -n LINES > typed.txt
  2. Run:  kbd_typing_test.py --lines 15 --expected expected.txt
  3. cmp typed.txt expected.txt

Hands-free variant with a second test computer (board USB CN13 plugged into it,
ST-LINK on this computer): the keystrokes are captured there by hid_capture.py
(via tools/pi.sh, run "tools/pi.sh sync" once) and compared here:

  kbd_typing_test.py --lines 15 --remote

Lines are random printable ASCII (every character 0x20..0x7E can appear,
repeated spaces included), each sent as one console 'type' command over the
ST-LINK UART; the script waits until the keyboard is idle before the next one.
"""
import argparse
import os
import random
import string
import subprocess
import time

import serial

PI_SH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pi.sh")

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
    ap.add_argument("--port", default=None)  # None: the ST-LINK console port (board_lock.console_port)
    ap.add_argument("--lines", type=int, default=15)
    ap.add_argument("--length", type=int, default=70, help="characters per line (<= 80)")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--expected", help="file to write the reference text to")
    ap.add_argument("--start-delay", type=float, default=0.0,
                    help="seconds to wait first, so the user can click into the receiver")
    ap.add_argument("--remote", action="store_true",
                    help="capture on the second test computer (tools/pi.sh hid) and compare")
    a = ap.parse_args()
    if not a.expected and not a.remote:
        ap.error("--expected is required without --remote")

    rng = random.Random(a.seed)
    lines = []
    for i in range(a.lines):
        s = "".join(rng.choice(PRINTABLE) for _ in range(a.length))
        lines.append(s)
    # Every printable character at least once in the first lines.
    lines[0] = PRINTABLE[: a.length]
    if a.lines > 1:
        lines[1] = PRINTABLE[a.length:] + lines[1][len(PRINTABLE) - a.length:]

    expected = "".join(line + "\n" for line in lines)
    if a.expected:
        with open(a.expected, "w") as f:
            f.write(expected)

    cap = None
    if a.remote:
        cap = subprocess.Popen([PI_SH, "hid", "--lines", str(a.lines), "--idle", "20",
                                "--wait-device", "5"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        status = cap.stderr.readline()
        if not status.startswith("capturing"):
            cap.kill()
            print("remote capture did not start: %s%s" % (status, cap.stderr.read()))
            return 1

    time.sleep(a.start_delay)
    t0 = time.time()
    if a.port is None:
        import sys
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import board_lock
        a.port = board_lock.console_port()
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
    if cap is None:
        return 0

    try:
        got, _ = cap.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        cap.kill()
        got, _ = cap.communicate()
    if got == expected:
        print("remote capture: OK, %d characters match" % len(expected))
        return 0
    got_lines = got.split("\n")
    bad = [i for i, line in enumerate(lines) if i >= len(got_lines) or got_lines[i] != line]
    print("remote capture: MISMATCH in %d of %d lines (got %d characters, expected %d)"
          % (len(bad), len(lines), len(got), len(expected)))
    for i in bad[:5]:
        print("  line %d expected %r" % (i + 1, lines[i]))
        print("  line %d got      %r" % (i + 1, got_lines[i] if i < len(got_lines) else None))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
