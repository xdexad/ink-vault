#!/usr/bin/env python3
"""Press the device buttons and enter a Grid PIN over SWD (development test, any build).

The UART commands `press` / `long` / `ui grid` exist only in development builds. This tool does the
same through the ST-LINK debug port, so it also drives the demo build (DEMO=1): it writes the
button driver's emulation mask (`virt_mask`, OR-ed with the real pins by buttons_poll()) and the
kernel's copy (`kconfirm_dbg_mask`: the kernel watches B4 itself for approvals, app/kconfirm.h), and
reads the Grid PIN layout (`p.grid` in ui_pin.c) from RAM while the firmware runs. Nothing but those
two RAM bytes is ever written: no flash, no option bytes. Addresses come from the ELF of the running build
(gdb-multiarch), memory access from ST's OpenOCD (firmware/tools/openocd/nucleo-c5a3.cfg).

  swd_buttons.py --elf <build>/inkvault.elf press 4          click B4
  swd_buttons.py --elf <build>/inkvault.elf long 4 [ms]      hold B4 (default 1500 ms)
  swd_buttons.py --elf <build>/inkvault.elf screen           current UI screen number
  swd_buttons.py --elf <build>/inkvault.elf pin 1A2B3C       enter a PIN on the Grid PIN screen

PIN safety (three wrong PINs erase the vault): before every press the screen must be the PIN screen,
the grid a permutation of the 16 symbols and the entered count one more than before; otherwise the
tool stops without pressing anything else. The PIN itself is never printed.
"""
import argparse
import os
import socket
import subprocess
import sys
import time

import board_lock  # noqa: E402  (firmware/tools/board_lock.py)

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.join(HERE, "openocd", "nucleo-c5a3.cfg")
OCD = os.environ.get("OPENOCD", "/opt/openocd-st/bin/openocd")
TCL_PORT = 6666
QUAD_BUTTON = {0: 1, 1: 4, 2: 2, 3: 3}      # grid quadrant -> button (B1 upper left, B4 upper right, ...)
EXPR = {
    "virt": "&'buttons.c'::virt_mask",
    "grid": "&'ui_pin.c'::p.grid",
    "n": "&'ui_pin.c'::p.n",
    "screen": "&'ui.c'::u.screen",
    "UI_PIN": "(int)UI_PIN",
}


def symbols(elf):
    args = ["gdb-multiarch", "-batch", "-nx"]
    for e in EXPR.values():
        args += ["-ex", "print/x " + e]
    out = subprocess.run(args + [elf], capture_output=True, text=True, timeout=60).stdout
    vals = [int(ln.split("=", 1)[1], 16) for ln in out.splitlines() if ln.startswith("$")]
    if len(vals) != len(EXPR):
        raise SystemExit("symbols not found in %s (is it the ELF of the running build?)\n%s" % (elf, out))
    sym = dict(zip(EXPR, vals))
    # The kernel's copy of the emulated buttons (firmware with kernel-side approvals; older builds lack it).
    out = subprocess.run(["gdb-multiarch", "-batch", "-nx", "-ex", "print/x &kconfirm_dbg_mask", elf],
                         capture_output=True, text=True, timeout=60).stdout
    k = [int(ln.split("=", 1)[1], 16) for ln in out.splitlines() if ln.startswith("$")]
    sym["kvirt"] = k[0] if k else None
    return sym


class Ocd:
    """ST's OpenOCD with its Tcl RPC port on localhost; memory access while the core runs."""

    def __init__(self):
        self.p = subprocess.Popen([OCD, "-f", CFG, "-c", "tcl_port %d" % TCL_PORT, "-c", "telnet_port disabled",
                                   "-c", "gdb_port disabled", "-c", "init"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        end = time.time() + 15
        while True:
            try:
                self.s = socket.create_connection(("127.0.0.1", TCL_PORT), timeout=5)
                break
            except OSError:
                if time.time() > end or self.p.poll() is not None:
                    self.p.kill()
                    raise SystemExit("OpenOCD did not start (ST-LINK busy or board not connected?)")
                time.sleep(0.2)

    def cmd(self, c):
        self.s.sendall(c.encode() + b"\x1a")
        buf = b""
        while not buf.endswith(b"\x1a"):
            chunk = self.s.recv(4096)
            if not chunk:
                raise SystemExit("OpenOCD closed the connection")
            buf += chunk
        return buf[:-1].decode("ascii", "replace").strip()

    def read(self, addr, n):
        r = self.cmd("read_memory 0x%x 8 %d" % (addr, n))
        try:
            return [int(x, 0) for x in r.split()]
        except ValueError:
            raise SystemExit("memory read failed: %s" % r)

    def write8(self, addr, v):
        self.cmd("write_memory 0x%x 8 {0x%x}" % (addr, v))

    def close(self):
        try:
            self.cmd("shutdown")
        except SystemExit:
            pass
        self.s.close()
        self.p.wait(timeout=10)


def press_mask(ocd, sym, mask):
    ocd.write8(sym["virt"], mask)
    if sym.get("kvirt") is not None:
        ocd.write8(sym["kvirt"], mask)


def hold(ocd, sym, button, ms):
    press_mask(ocd, sym, 1 << (button - 1))
    try:
        time.sleep(ms / 1000.0)
    finally:
        press_mask(ocd, sym, 0)


def enter_pin(ocd, sym, pin, gap):
    pin = pin.upper()
    if len(pin) != 6 or any(c not in "0123456789ABCDEF" for c in pin):
        raise SystemExit("PIN must be 6 hex symbols")
    for k, c in enumerate(pin):
        if ocd.read(sym["screen"], 1)[0] != sym["UI_PIN"]:
            raise SystemExit("stopped before symbol %d: not on the PIN screen" % (k + 1))
        n = ocd.read(sym["n"], 1)[0]
        if n != k:
            raise SystemExit("stopped before symbol %d: the device counts %d entered symbols" % (k + 1, n))
        grid = ocd.read(sym["grid"], 16)
        if sorted(grid) != list(range(16)):
            raise SystemExit("stopped before symbol %d: grid is not a permutation (screen still drawing?)" % (k + 1))
        i = grid.index(int(c, 16))
        hold(ocd, sym, QUAD_BUTTON[i // 4], 120)       # row (quadrant)
        time.sleep(gap)
        hold(ocd, sym, QUAD_BUTTON[i % 4], 120)        # cell in it
        time.sleep(gap)
    print("entered %d symbols" % len(pin))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--elf", required=True, help="ELF of the build that runs on the board")
    ap.add_argument("--gap", type=float, default=0.8, help="seconds between presses (e-paper refresh)")
    ap.add_argument("action", choices=("press", "long", "screen", "pin"))
    ap.add_argument("arg", nargs="?")
    ap.add_argument("ms", nargs="?", type=int, default=1500)
    a = ap.parse_args()
    board_lock.require()
    sym = symbols(a.elf)
    ocd = Ocd()
    try:
        if a.action == "screen":
            print(ocd.read(sym["screen"], 1)[0])
        elif a.action == "pin":
            enter_pin(ocd, sym, a.arg or "", a.gap)
        else:
            b = int(a.arg or 0)
            if not 1 <= b <= 4:
                raise SystemExit("button 1..4")
            hold(ocd, sym, b, 120 if a.action == "press" else a.ms)
    finally:
        ocd.close()


if __name__ == "__main__":
    sys.exit(main())
