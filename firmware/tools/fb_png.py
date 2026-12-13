#!/usr/bin/env python3
"""Render the InkVault frame buffer to a PNG (development).

Sends the console command 'fb', parses the hex dump of both planes and draws
the portrait screen (rotation 3) like the panel would show it after a FULL
refresh (red visible). Uses the ST-LINK UART (the USB console drops data
when its 2 KB buffer is full).

  fb_png.py out.png [--port <ST-LINK VCP, found by id>] [--scale 3] [--cmd "press 4"]...

--cmd sends console commands first (e.g. emulated buttons), --wait seconds
after them so the UI can redraw.
"""
import argparse
import sys
import time

import serial

import board_lock  # noqa: E402  (firmware/tools/board_lock.py)
from PIL import Image

W, H = 128, 296
PAPER, INK, RED = (232, 228, 218), (24, 24, 24), (190, 30, 35)


def read_fb(port, cmds, wait):
    with serial.Serial(port, 115200, timeout=0.1) as s:
        s.reset_input_buffer()
        for c in cmds:
            s.write((c + "\r").encode())
            time.sleep(0.4)
        time.sleep(wait)
        s.reset_input_buffer()
        s.write(b"fb\r")
        data = b""
        end = time.time() + 8
        while time.time() < end and b"END" not in data:
            data += s.read(65536)
    text = data.decode("ascii", "replace").replace("\r", "")
    lines = text.split("\n")
    planes, cur = {}, None
    for ln in lines:
        ln = ln.strip()
        if ln in ("BW", "RED", "BAND"):
            cur = ln
            planes[cur] = bytearray()
        elif ln == "END":
            break
        elif cur and len(ln) == 64 and all(ch in "0123456789abcdef" for ch in ln):
            planes[cur] += bytes.fromhex(ln)
    if len(planes.get("BW", b"")) != 4736 or len(planes.get("RED", b"")) != 4736:
        sys.exit("incomplete frame buffer dump")
    band = planes.get("BAND")
    return planes["BW"], planes["RED"], (band if band and len(band) == 34 * 16 else None)


def render(bw, red, scale, band=None):
    img = Image.new("RGB", (W, H), PAPER)
    px = img.load()
    for ny in range(296):
        for nx in range(128):
            i = ny * 16 + (nx >> 3)
            bit = 0x80 >> (nx & 7)
            x, y = 127 - nx, 295 - ny          # rotation 3 (see gfx.c)
            if red[i] & bit:
                px[x, y] = RED
            elif not bw[i] & bit:
                px[x, y] = INK
    if band:                                   # the kernel's band (app/kband.c): rows 0..33, written over the frame
        for y in range(34):
            for nx in range(128):
                white = band[y * 16 + (nx >> 3)] & (0x80 >> (nx & 7))
                px[127 - nx, y] = PAPER if white else INK
    return img.resize((W * scale, H * scale), Image.NEAREST)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--port", default=None)  # None: the ST-LINK console port (board_lock.console_port)
    ap.add_argument("--scale", type=int, default=3)
    ap.add_argument("--cmd", action="append", default=[])
    ap.add_argument("--wait", type=float, default=0.5)
    a = ap.parse_args()
    board_lock.require()
    bw, red, band = read_fb(a.port or board_lock.console_port(), a.cmd, a.wait)
    render(bw, red, a.scale, band).save(a.out)
    print("saved", a.out)


if __name__ == "__main__":
    main()
