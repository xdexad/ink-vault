#!/usr/bin/env python3
"""Capture what the board types through its USB HID keyboard (runs on the test host).

Used on a second Linux computer (e.g. the uConsole) that has the board's own USB port
(CN13) plugged in. The keyboard's input device is grabbed exclusively (EVIOCGRAB), so the
keystrokes go only to this script, not into whatever window or console is focused there.
Key events are decoded with the US layout (the layout the firmware types) and written to
stdout as text.

  hid_capture.py --lines 15                 stop after 15 newlines
  hid_capture.py --idle 5                   stop after 5 s without a key
  hid_capture.py --wait-device 10 ...       wait up to 10 s for the keyboard to appear

Only the standard library is used (no python-evdev). The user needs read access to
/dev/input/event* (group "input"). Non-printable keys are written as <NAME>, chords with
Ctrl/Alt/GUI as <C-x>, <A-x>, <G-x>. Kernel auto-repeat events are counted as typed
characters, as a real host would (a key held too long shows up as a repeat).
"""
import argparse
import fcntl
import os
import re
import select
import struct
import sys
import time

VID, PID = 0x1209, 0x0001
EVIOCGRAB = 0x40044590           # _IOW('E', 0x90, int)
EVENT = struct.Struct("llHHi")   # struct input_event: timeval, type, code, value
EV_KEY = 1

# Linux key code -> (plain, shifted), US layout.
KEYS = {
    2: ("1", "!"), 3: ("2", "@"), 4: ("3", "#"), 5: ("4", "$"), 6: ("5", "%"),
    7: ("6", "^"), 8: ("7", "&"), 9: ("8", "*"), 10: ("9", "("), 11: ("0", ")"),
    12: ("-", "_"), 13: ("=", "+"), 15: ("\t", "\t"), 26: ("[", "{"), 27: ("]", "}"),
    28: ("\n", "\n"), 39: (";", ":"), 40: ("'", '"'), 41: ("`", "~"), 43: ("\\", "|"),
    51: (",", "<"), 52: (".", ">"), 53: ("/", "?"), 57: (" ", " "),
}
for _code, _ch in zip(range(16, 26), "qwertyuiop"):
    KEYS[_code] = (_ch, _ch.upper())
for _code, _ch in zip(range(30, 39), "asdfghjkl"):
    KEYS[_code] = (_ch, _ch.upper())
for _code, _ch in zip(range(44, 51), "zxcvbnm"):
    KEYS[_code] = (_ch, _ch.upper())
NAMES = {1: "ESC", 14: "BS", 58: "CAPS", 102: "HOME", 103: "UP", 104: "PGUP", 105: "LEFT",
         106: "RIGHT", 107: "END", 108: "DOWN", 109: "PGDN", 110: "INS", 111: "DEL"}
SHIFT = {42, 54}
CTRL = {29, 97}
ALT = {56, 100}
GUI = {125, 126}
MODS = SHIFT | CTRL | ALT | GUI


def find_keyboards(vid=VID, pid=PID):
    """Event device paths of the board's keyboard interface(s)."""
    with open("/proc/bus/input/devices") as f:
        blocks = f.read().split("\n\n")
    found = []
    want = "Vendor=%04x Product=%04x" % (vid, pid)
    for b in blocks:
        if want not in b:
            continue
        m = re.search(r"^H: Handlers=(.*)$", b, re.M)
        if not m or "kbd" not in m.group(1).split():
            continue
        for h in m.group(1).split():
            if h.startswith("event"):
                found.append("/dev/input/" + h)
    return found


def decode(code, held):
    if code in KEYS:
        ch = KEYS[code][1 if held & SHIFT else 0]
        for mods, tag in ((CTRL, "C"), (ALT, "A"), (GUI, "G")):
            if held & mods:
                return "<%s-%s>" % (tag, ch.strip() or repr(ch))
        return ch
    return "<%s>" % NAMES.get(code, "KEY_%d" % code)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--lines", type=int, default=0, help="stop after this many newlines (0 = no limit)")
    ap.add_argument("--idle", type=float, default=10.0, help="stop after this many seconds without a key")
    ap.add_argument("--wait-device", type=float, default=0.0, help="seconds to wait for the keyboard")
    ap.add_argument("--vid", type=lambda s: int(s, 16), default=VID)
    ap.add_argument("--pid", type=lambda s: int(s, 16), default=PID)
    a = ap.parse_args()

    end = time.time() + a.wait_device
    paths = find_keyboards(a.vid, a.pid)
    while not paths and time.time() < end:
        time.sleep(0.2)
        paths = find_keyboards(a.vid, a.pid)
    if not paths:
        print("keyboard %04x:%04x not found" % (a.vid, a.pid), file=sys.stderr)
        return 2

    fds = []
    for p in paths:
        fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK)
        fcntl.ioctl(fd, EVIOCGRAB, 1)
        fds.append(fd)
    print("capturing %s" % " ".join(paths), file=sys.stderr, flush=True)

    held, newlines, out = set(), 0, sys.stdout
    last = time.time()
    try:
        while True:
            r, _, _ = select.select(fds, [], [], 0.2)
            if not r:
                if time.time() - last >= a.idle:
                    break
                continue
            for fd in r:
                data = os.read(fd, EVENT.size * 64)
                for off in range(0, len(data) - EVENT.size + 1, EVENT.size):
                    _, _, typ, code, value = EVENT.unpack_from(data, off)
                    if typ != EV_KEY:
                        continue
                    last = time.time()
                    if code in MODS:
                        (held.add if value else held.discard)(code)
                        continue
                    if value == 0:          # release
                        continue
                    ch = decode(code, held)
                    out.write(ch)
                    out.flush()
                    if ch == "\n":
                        newlines += 1
                        if a.lines and newlines >= a.lines:
                            return 0
    finally:
        for fd in fds:
            try:
                fcntl.ioctl(fd, EVIOCGRAB, 0)
            except OSError:
                pass
            os.close(fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
