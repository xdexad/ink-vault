#!/usr/bin/env python3
"""Screen captures, device renders and GIFs of the InkVault UI (development).

Drives the firmware over the ST-LINK UART console (emulated buttons), reads
the frame buffer with 'fb' after every refresh and writes PNG frames and
animated GIFs. Optionally draws the screen inside a picture of the device
(panel module + the four buttons, the pressed one highlighted).

  screens.py shot out.png [--device] [--scale 2]
  screens.py run media/screens/scripts/tour.txt media/screens [--device]

Script lines (one action each, '#' starts a comment):

  gif <name>             frames from here go to <name>.gif (--frames: also <name>_NNN.png);
                         "gif -" pauses recording (e.g. while entering the PIN)
  console <command>      console command, no frame (e.g. "ui geek")
  press <1-4> [ms]       click: frame with the button highlighted, then the
                         new screen after the refresh, shown for ms (1500)
  long <1-4> [ms]        long press (same frames)
  chord <a> <b> [ms]     two-button chord
  pin <PIN> [ms]         enter a Grid PIN, a frame after every press
  shot [ms]              frame of the current screen (1500 ms)
  anim [repeat]          every step of the current screen's Vix animation
                         ('ui anim hold'), step durations from the asset
  wait <s>               just wait (e.g. for the clock or a TOTP period)
  png <name>             save the current screen as <name>.png only
  spawn <shell command>  start a command in host/ in the background, no frame (e.g. a fill request from the
                         link tool, with firmware/tools/hid_capture.py grabbing what the board types)

The frame buffer can hold secrets: use a test vault only. The tool never
reads or prints vault contents itself.
"""
import argparse
import os
import re
import subprocess
import sys
import time

import serial

import board_lock  # noqa: E402  (firmware/tools/board_lock.py)
from PIL import Image, ImageDraw

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fb_png import H, W, render  # noqa: E402

HOST_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "host")
QUAD_BUTTON = {0: 1, 1: 4, 2: 2, 3: 3}
# soft key rectangles in screen pixels (ui_draw.c ui_softkeys)
SOFTKEY = {1: (1, 248), 2: (1, 277), 3: (66, 277), 4: (66, 248)}
SOFTKEY_W, SOFTKEY_H = 61, 18
HILITE = (255, 120, 0)


class Board:
    def __init__(self, port):
        self.s = serial.Serial(port, 115200, timeout=0.1)
        self.s.reset_input_buffer()

    def cmd(self, line, wait=0.3):
        self.s.reset_input_buffer()
        self.s.write((line + "\r").encode())
        time.sleep(wait)
        return self.s.read(65536).decode("ascii", "replace")

    def epd_state(self):
        out = self.cmd("info", 0.25)
        m = re.search(r"BUSY (\w+), full (\d+), fast (\d+)", out)
        if not m:
            return None
        return m.group(1) == "high", int(m.group(2)), int(m.group(3))

    def settle(self, before=None, quiet=1.0, timeout=40.0):
        """Wait for the refresh caused by the last action (before = epd_state()
        taken before it). Done when the refresh counters moved and the panel is
        idle, or when nothing started within `quiet` seconds. Screens that redraw
        on their own (TOTP every 2 s) therefore do not keep it waiting."""
        start = time.time()
        while time.time() - start < timeout:
            st = self.epd_state()
            if st is None or st[0]:
                continue
            if before is not None and st[1:] != before[1:]:
                return
            if time.time() - start >= quiet:
                return
        print("  (display still busy after %.0f s)" % timeout)

    def fb(self):
        self.s.reset_input_buffer()
        self.s.write(b"fb\r")
        data = b""
        end = time.time() + 10
        while time.time() < end and b"END" not in data:
            data += self.s.read(65536)
        planes, cur = {}, None
        for ln in data.decode("ascii", "replace").replace("\r", "").split("\n"):
            ln = ln.strip()
            if ln in ("BW", "RED"):
                cur = ln
                planes[cur] = bytearray()
            elif ln == "END":
                break
            elif cur and len(ln) == 64 and all(c in "0123456789abcdef" for c in ln):
                planes[cur] += bytes.fromhex(ln)
        if len(planes.get("BW", b"")) != 4736 or len(planes.get("RED", b"")) != 4736:
            raise RuntimeError("incomplete frame buffer dump")
        return planes["BW"], planes["RED"]


def screen(board, scale):
    bw, red = board.fb()
    return render(bw, red, scale)


def hilite_key(img, button, scale):
    """Soft key of the pressed button tinted on the screen image."""
    img = img.convert("RGBA")
    over = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(over)
    x, y = SOFTKEY[button]
    box = [x * scale, y * scale, (x + SOFTKEY_W) * scale - 1, (y + SOFTKEY_H) * scale - 1]
    d.rectangle(box, fill=HILITE + (70,), outline=HILITE + (255,), width=max(2, scale))
    return Image.alpha_composite(img, over).convert("RGB")


def device(img, scale, pressed=()):
    """The screen inside a drawing of the panel module and the four buttons."""
    sw, sh = img.size
    side, top, bottom, btn_area = 10 * scale, 12 * scale, 30 * scale, 26 * scale
    mw, mh = sw + 2 * side, sh + top + bottom
    cw, ch = mw + 2 * btn_area, mh + 8 * scale
    out = Image.new("RGB", (cw, ch), (243, 244, 246))
    d = ImageDraw.Draw(out)
    mx, my = btn_area, 4 * scale
    d.rounded_rectangle([mx, my, mx + mw, my + mh], radius=5 * scale, fill=(52, 54, 58))
    d.rectangle([mx + side - scale, my + top - scale, mx + side + sw + scale - 1, my + top + sh + scale - 1],
                fill=(150, 150, 145))
    out.paste(img, (mx + side, my + top))
    # connector strip with two mounting holes
    hy = my + top + sh + bottom // 2
    for hx in (mx + side + 8 * scale, mx + mw - side - 8 * scale):
        d.ellipse([hx - 4 * scale, hy - 4 * scale, hx + 4 * scale, hy + 4 * scale], fill=(243, 244, 246))
    # buttons: B1/B2 on the left, B4/B3 on the right, level with the soft key rows
    rows = {1: SOFTKEY[1][1], 2: SOFTKEY[2][1], 4: SOFTKEY[4][1], 3: SOFTKEY[3][1]}
    for b, ry in rows.items():
        cy = my + top + (ry + SOFTKEY_H // 2) * scale
        cx = btn_area // 2 if b in (1, 2) else cw - btn_area // 2
        r = 7 * scale
        on = b in pressed
        d.rectangle([cx - r, cy - r, cx + r, cy + r], fill=(70, 72, 76))
        d.ellipse([cx - r + 2 * scale, cy - r + 2 * scale, cx + r - 2 * scale, cy + r - 2 * scale],
                  fill=HILITE if on else (25, 25, 25))
        d.text((cx - 5 * scale if b in (1, 2) else cx - 5 * scale, cy + r + scale), "B%d" % b, fill=(90, 90, 90))
    return out


class Recorder:
    def __init__(self, board, outdir, scale, with_device, frames=False):
        self.b, self.outdir, self.scale, self.dev = board, outdir, scale, with_device
        self.save_frames = frames
        self.name, self.frames = None, []

    def compose(self, img, pressed=()):
        if not self.dev:
            return img
        return device(img, self.scale, pressed)

    def add(self, img, ms, pressed=()):
        if self.name is None:
            self.start("capture")
        if self.name == "-":                  # recording paused
            return
        frame = self.compose(img, pressed)
        if self.save_frames:
            frame.save(os.path.join(self.outdir, "%s_%03d.png" % (self.name, len(self.frames))))
        self.frames.append((frame, ms))

    def start(self, name):
        self.flush()
        self.name, self.frames = name, []

    def flush(self):
        if not self.frames or self.name == "-":
            return
        imgs = [f.convert("P", palette=Image.ADAPTIVE, colors=32) for f, _ in self.frames]
        path = os.path.join(self.outdir, self.name + ".gif")
        imgs[0].save(path, save_all=True, append_images=imgs[1:], duration=[ms for _, ms in self.frames],
                     loop=0, optimize=True, disposal=1)
        print("saved %s (%d frames)" % (path, len(imgs)))
        self.frames = []

    def button(self, how, buttons, ms):
        before = screen(self.b, self.scale)
        pressed = tuple(buttons)
        shown = before
        for b in buttons:
            shown = hilite_key(shown, b, self.scale)
        self.add(shown, 450, pressed)
        before = self.b.epd_state()
        if how == "press":
            self.b.cmd("press %d" % buttons[0], 0.2)
        elif how == "long":
            self.b.cmd("long %d" % buttons[0], 1.6)
        else:
            self.b.cmd("chord %d %d" % (buttons[0], buttons[1]), 0.6)
        self.b.settle(before)
        self.add(screen(self.b, self.scale), ms)

    def pin(self, pin, ms):
        for sym in pin.upper():
            out = self.b.cmd("ui grid")
            m = re.search(r"grid (\S+)", out)
            if not m or m.group(1) == "-":
                raise RuntimeError("not on the PIN screen")
            i = m.group(1).index(sym)
            self.button("press", [QUAD_BUTTON[i // 4]], 700)
            self.button("press", [QUAD_BUTTON[i % 4]], 700)
        self.add(screen(self.b, self.scale), ms)

    def anim(self, repeat):
        out = self.b.cmd("ui anim")
        steps = re.findall(r" (\d+):(\d+)", out.split("steps", 1)[-1]) if "steps" in out else []
        if not steps:
            print("  no animation on this screen")
            return
        frames = []
        for i, (_, ms) in enumerate(steps):
            before = self.b.epd_state()
            self.b.cmd("ui anim hold %d" % i)
            self.b.settle(before)
            frames.append((screen(self.b, self.scale), int(ms)))
        for _ in range(repeat):
            for img, ms in frames:
                self.add(img, ms)
        before = self.b.epd_state()
        self.b.cmd("ui anim play 0")
        self.b.settle(before)


def run_script(path, rec):
    procs = []
    try:
        _run_lines(path, rec, procs)
    finally:
        for p in procs:
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()


def _run_lines(path, rec, procs):
    for raw in open(path):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        w = line.split()
        op, args = w[0], w[1:]
        print(">", line)
        if op == "gif":
            rec.start(args[0])
        elif op == "console":
            before = rec.b.epd_state()
            rec.b.cmd(" ".join(args), 0.5)
            rec.b.settle(before, quiet=1.5)
        elif op in ("press", "long"):
            rec.button(op, [int(args[0])], int(args[1]) if len(args) > 1 else 1500)
        elif op == "chord":
            rec.button("chord", [int(args[0]), int(args[1])], int(args[2]) if len(args) > 2 else 1500)
        elif op == "pin":
            rec.pin(args[0], int(args[1]) if len(args) > 1 else 1500)
        elif op == "shot":
            rec.add(screen(rec.b, rec.scale), int(args[0]) if args else 1500)
        elif op == "anim":
            rec.anim(int(args[0]) if args else 2)
        elif op == "wait":
            time.sleep(float(args[0]))
        elif op == "spawn":
            procs.append(subprocess.Popen(" ".join(args), shell=True, cwd=HOST_DIR))
        elif op == "png":
            img = rec.compose(screen(rec.b, rec.scale))
            img.save(os.path.join(rec.outdir, args[0] + ".png"))
            print("saved", args[0] + ".png")
        else:
            raise SystemExit("unknown script command: " + op)
    rec.flush()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["shot", "run"])
    ap.add_argument("path", help="shot: output PNG; run: script file")
    ap.add_argument("outdir", nargs="?", default=".", help="run: output directory")
    ap.add_argument("--port", default=None)  # None: the ST-LINK console port (board_lock.console_port)
    ap.add_argument("--scale", type=int, default=2)
    ap.add_argument("--device", action="store_true", help="draw the device around the screen")
    ap.add_argument("--frames", action="store_true", help="run: also save every GIF frame as PNG")
    a = ap.parse_args()
    board_lock.require()
    board = Board(a.port or board_lock.console_port())
    if a.mode == "shot":
        img = screen(board, a.scale)
        (device(img, a.scale) if a.device else img).save(a.path)
        print("saved", a.path)
        return
    os.makedirs(a.outdir, exist_ok=True)
    run_script(a.path, Recorder(board, a.outdir, a.scale, a.device, a.frames))


if __name__ == "__main__":
    main()
