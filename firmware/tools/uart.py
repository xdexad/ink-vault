#!/usr/bin/env python3
"""Tiny helper to talk to the InkVault UART console (ST-LINK VCP).

  uart.py log [--port <ST-LINK VCP, found by id>] [--seconds 10]       print everything received
  uart.py cmd "info" "btn" [--wait 1.5]                   send commands, print replies
"""
import argparse
import sys
import time

import serial

import board_lock  # noqa: E402  (firmware/tools/board_lock.py)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["log", "cmd"])
    ap.add_argument("commands", nargs="*")
    ap.add_argument("--port", default=None)  # None: the ST-LINK console port (board_lock.console_port)
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--seconds", type=float, default=10.0)
    ap.add_argument("--wait", type=float, default=1.0, help="seconds to collect output after each command")
    a = ap.parse_args()
    if a.mode == "cmd":
        board_lock.require()

    with serial.Serial(a.port or board_lock.console_port(), a.baud, timeout=0.1) as s:
        if a.mode == "log":
            end = time.time() + a.seconds
            while time.time() < end:
                data = s.read(4096)
                if data:
                    sys.stdout.write(data.decode("ascii", "replace"))
                    sys.stdout.flush()
            return
        s.reset_input_buffer()
        for c in a.commands:
            s.write((c + "\r").encode())
            end = time.time() + a.wait
            while time.time() < end:
                data = s.read(4096)
                if data:
                    sys.stdout.write(data.decode("ascii", "replace"))
                    sys.stdout.flush()
        print()


if __name__ == "__main__":
    main()
