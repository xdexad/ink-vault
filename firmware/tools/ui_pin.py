#!/usr/bin/env python3
"""Enter a Grid PIN through emulated buttons (development test).

Reads the current grid with the console command 'ui grid' (the same layout
the screen shows) and presses the row button, then the column button, for
every symbol. Buttons by quadrant: 0 = B1 (upper left), 1 = B4 (upper
right), 2 = B2 (lower left), 3 = B3 (lower right).

  ui_pin.py 1A2B3C [--port <ST-LINK VCP, found by id>]
"""
import argparse
import time

import serial

import board_lock  # noqa: E402  (firmware/tools/board_lock.py)

QUAD_BUTTON = {0: 1, 1: 4, 2: 2, 3: 3}


def cmd(s, c, wait=0.25):
    s.write((c + "\r").encode())
    time.sleep(wait)
    return s.read(65536).decode("ascii", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pin")
    ap.add_argument("--port", default=None)  # None: the ST-LINK console port (board_lock.console_port)
    a = ap.parse_args()
    board_lock.require()
    with serial.Serial(a.port or board_lock.console_port(), 115200, timeout=0.1) as s:
        s.reset_input_buffer()
        for sym in a.pin.upper():
            out = cmd(s, "ui grid")
            grid = next(l.split()[1] for l in out.splitlines() if l.startswith("grid "))
            if grid == "-":
                raise SystemExit("not on the PIN screen")
            i = grid.index(sym)
            cmd(s, "press %d" % QUAD_BUTTON[i // 4], 0.6)
            cmd(s, "press %d" % QUAD_BUTTON[i % 4], 0.6)
        print("entered %d symbols" % len(a.pin))


if __name__ == "__main__":
    main()
