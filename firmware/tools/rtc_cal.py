#!/usr/bin/env python3
"""Set and calibrate the InkVault RTC from this computer's clock (keep it NTP-synced).

  rtc_cal.py offset                 device clock minus host clock, in milliseconds
  rtc_cal.py settime                set the device clock to the host's (on a second boundary)
  rtc_cal.py measure --minutes 30   drift in ppm over that time, and the 'time cal' value to apply
  rtc_cal.py measure --minutes 30 --apply

The device answers 'time' with "YYYY-MM-DD HH:MM:SS.mmm UTC  unix N"; the host stamps the moment the
reply line arrives, so one sample is good to a few milliseconds. Over 30 minutes that is ~2 ppm.
Development builds only (the demo build's clock is read-only on the console).
"""
import argparse
import re
import sys
import time

import serial

import board_lock

LINE = re.compile(rb"\.(\d{3}) UTC\s+unix (\d+)")
CAL = re.compile(rb"cal\s+([+-]\d+\.\d+) ppm")


def ask(s, cmd, pattern, timeout=2.0):
    s.reset_input_buffer()
    s.write((cmd + "\r").encode())
    buf, end = b"", time.time() + timeout
    while time.time() < end:
        buf += s.read(256)
        m = pattern.search(buf)
        if m:
            return m, time.time()
    raise SystemExit("no answer to %r: %r" % (cmd, buf[-200:]))


def offset(s):
    """Device minus host, seconds (best of three samples: the smallest serial delay)."""
    best = None
    for _ in range(3):
        m, t_host = ask(s, "time", LINE)
        dev = int(m.group(2)) + int(m.group(1)) / 1000.0
        off = dev - t_host
        best = off if best is None or off > best else best    # a late reply only makes it look smaller
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["offset", "settime", "measure"])
    ap.add_argument("--minutes", type=float, default=30.0)
    ap.add_argument("--apply", action="store_true", help="measure: write the new 'time cal' value")
    ap.add_argument("--latency", type=float, default=0.054,
                    help="settime: seconds between sending 'time set' and the device setting it (measured 54 ms)")
    ap.add_argument("--port", default=None)
    a = ap.parse_args()
    board_lock.require()
    with serial.Serial(a.port or board_lock.console_port(), 115200, timeout=0.05) as s:
        if a.mode == "offset":
            print("offset %+.1f ms" % (offset(s) * 1000))
        elif a.mode == "settime":
            target = int(time.time()) + 2                       # the device sets whole seconds
            time.sleep(max(0.0, target - a.latency - time.time()))
            s.write(("time set %d\r" % target).encode())
            time.sleep(0.5)
            print("offset after set %+.1f ms" % (offset(s) * 1000))
        else:
            m, _ = ask(s, "time cal", CAL)
            cal = float(m.group(1).decode())
            o1, t1 = offset(s), time.time()
            print("offset %+.1f ms, cal %+.2f ppm; waiting %.1f min ..." % (o1 * 1000, cal, a.minutes), flush=True)
            time.sleep(a.minutes * 60)
            o2, t2 = offset(s), time.time()
            drift = (o2 - o1) / (t2 - t1) * 1e6                  # > 0: the device runs fast
            new = cal - drift
            print("offset %+.1f ms after %.1f min: drift %+.2f ppm -> time cal %+.2f" % (o2 * 1000, (t2 - t1) / 60,
                                                                                       drift, new))
            if a.apply:
                ask(s, "time cal %.2f" % new, CAL)
                print("applied")


if __name__ == "__main__":
    sys.exit(main())
