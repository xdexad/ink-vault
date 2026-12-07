#!/usr/bin/env python3
"""On the board: the link must not remove or set the device-only change-password tags.

    python3 host/tests/security/check_device_only_tags.py [--title DevHub]   (runs where the device's link port is)

Tags 11 (pending new password) and 12 (previous password) exist only on the device. A PUT that removes
(len 0) or sets them must be refused with VALUE before any confirmation screen. The device asks once for
the session if none is open ("@@PENDING": press B4). Nothing is ever changed: a request that would reach
a confirmation screen is cancelled at once and reported as a failure. Never prints a secret.
"""
import argparse
import os
import sys

HOST = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, HOST)

from inkvault_agent.link import Device, LinkError  # noqa: E402
from inkvault_agent.link import wire  # noqa: E402

FIELD_PW_NEW, FIELD_PW_OLD = 11, 12


class Reached(Exception):
    """The device showed a confirmation screen: the request was not refused up front."""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--title", default="DevHub")
    ap.add_argument("--port")
    a = ap.parse_args()
    dev = Device.open(a.port)
    fails = 0
    try:
        if not dev.info().get("session"):
            dev.session(on_pending=lambda: print("@@PENDING session", flush=True))
        eid = next(e[0] for e in dev.entries() if e[3] == a.title)
        cases = [
            ("remove pending new password (tag 11)", [(FIELD_PW_NEW, b"")]),
            ("remove previous password (tag 12)", [(FIELD_PW_OLD, b"")]),
            ("set pending new password (tag 11)", [(FIELD_PW_NEW, b"attacker-chosen-pw")]),
            ("set previous password (tag 12)", [(FIELD_PW_OLD, b"attacker-chosen-pw")]),
            ("remove tag 11 next to a harmless field", [(4, b"https://example.org"), (FIELD_PW_NEW, b"")]),
        ]
        for name, fields in cases:
            def reached():
                raise Reached()
            try:
                dev.put(eid, 0, fields, on_pending=reached)
                ok, why = False, "accepted"
            except Reached:
                dev.cancel()
                ok, why = False, "confirmation screen shown (cancelled)"
            except LinkError as e:
                ok = getattr(e, "status", None) == wire.VALUE
                why = "refused, status %s" % getattr(e, "status", "?")
            fails += not ok
            print("%s %s: %s" % ("PASS" if ok else "FAIL", name, why), flush=True)
    finally:
        dev.close()
    print("@@RESULT check_device_only_tags: %d checks, %d failed" % (5, fails), flush=True)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
