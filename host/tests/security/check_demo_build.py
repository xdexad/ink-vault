#!/usr/bin/env python3
"""Demo-build checklist on the real board: no debug console, DFU only with the owner, clock budget.

    # on the uConsole (the board's own USB, CN13), board lock taken, inkvaultd stopped:
    python3 host/tests/security/check_demo_build.py link [--port /dev/ttyACM0]
    # on the laptop (ST-LINK UART console):
    python3 host/tests/security/check_demo_build.py uart [--port <ST-LINK VCP, found by USB id>]

No button press is needed: every confirmation screen the test opens is withdrawn with CANCEL.
Nothing is written to the vault. The clock is moved by +150 s, -150 s and (if a step is refused
as expected) not at all; it ends where it started (± the test's own run time).

link:  USB layout without the debug console (sysfs + /dev/serial/by-id), GET_INFO name,
       ENTER_DFU asks on the device and does not reboot without the owner (no 0483:df11 appears),
       SET_TIME: at most 300 s of unconfirmed changes in total, reported with the vault
       state (the budget must hold while the vault is locked, too).
uart:  `help` lists no development command; `press 4` and `vault` are unknown commands (probed only when
       `help` already shows a demo build: a non-demo build would act on them).
Exit status 1 if a check fails.
"""
import argparse
import glob
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "host"))

results = []
DEV_COMMANDS = ("press", "long", "double", "chord", "type", "vault", "entry", "totp", "backup", "fill",
                "identity", "kbd", "rng", "nvm", "gen", "ui", "usb", "msc", "fb", "led", "rot", "icache")
# `dfu` is in every build: it shows the bootloader and the signature; only a development build enters update mode


def check(name, ok, detail=""):
    results.append(ok)
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  (%s)" % (detail,)) if detail and not ok else ""))


def _sysfs(d, name):
    try:
        with open(os.path.join(d, name)) as f:
            return f.read().strip()
    except OSError:
        return None


def sysfs_device(vid="1209", pid="0001", update_mode=False):
    """The device with this USB id; for 1209:0001 the running firmware (update_mode=False) or the InkVault
    bootloader's update mode (bcdDevice B001, same id)."""
    for d in glob.glob("/sys/bus/usb/devices/*"):
        if _sysfs(d, "idVendor") != vid or _sysfs(d, "idProduct") != pid:
            continue
        if vid == "1209" and (_sysfs(d, "bcdDevice") or "").lower() == "b001" and not update_mode:
            continue
        if vid == "1209" and update_mode and (_sysfs(d, "bcdDevice") or "").lower() != "b001":
            continue
        return d
    return None


def dfu_present():
    """ST's ROM bootloader or the InkVault bootloader's update mode."""
    return sysfs_device("0483", "df11") is not None or sysfs_device(update_mode=True) is not None


def run_link(port):
    from inkvault_agent.link import Device, wire

    d = sysfs_device()
    check("InkVault on USB (1209:0001)", d is not None)
    if d:
        names = []
        for it in sorted(glob.glob(d + ":1.*")):
            try:
                with open(os.path.join(it, "interface")) as f:
                    names.append(f.read().strip())
            except OSError:
                names.append("?")
        with open(os.path.join(d, "bcdDevice")) as f:
            bcd = f.read().strip()
        print("      interfaces: %s; bcdDevice %s" % (names, bcd))
        check("no debug console interface", not any("Console" in n for n in names), names)
        check("4 interfaces (HID, CDC link x2, MSC)", len(names) == 4, len(names))
    byid = glob.glob("/dev/serial/by-id/*InkVault*")
    check("no -if04 serial port", not any(p.endswith("-if04") for p in byid), byid)

    dev = Device.open(port)
    try:
        info = dev.info()
        print("      device: %s fw %s, vault %s, unlocked %s" % (info["name"], info["firmware"], info["vault"],
                                                               info["unlocked"]))
        check("GET_INFO name is the demo build", info["name"].strip() == "InkVault demo", info["name"])

        # ---- ENTER_DFU must wait for the owner
        for _ in range(8):                                 # 6 = screen busy (boot screen after a flash)
            st, _ = dev.exchange(wire.CMD_ENTER_DFU)
            if st != wire.BUSY:
                break
            time.sleep(5)
        check("ENTER_DFU answers 7 (UPDATE FIRMWARE? on the device)", st == wire.PENDING, st)
        time.sleep(2.0)
        check("no reboot into DFU without the owner", not dfu_present() and sysfs_device() is not None)
        dev.exchange(wire.CMD_CANCEL)
        time.sleep(1.0)
        st, _ = dev.exchange(wire.CMD_POLL)
        check("after CANCEL the request is refused", st in (wire.DENIED, 12), st)
        time.sleep(1.0)
        check("still no DFU device, link still answers", not dfu_present() and dev.info()["name"] is not None)

        # ---- unconfirmed clock changes limited to 300 s in total
        def now_dev():
            d = dev._request(wire.CMD_GET_TIME)
            return struct.unpack("<I", d[1:5])[0]

        locked = not dev.info()["unlocked"]
        t0 = now_dev()
        steps, answers = [+150, -150, +1], []
        for s in steps:
            st, _ = dev.exchange(wire.CMD_SET_TIME, struct.pack("<I", now_dev() + s))
            answers.append(st)
            if st == wire.PENDING:
                dev.exchange(wire.CMD_CANCEL)
                time.sleep(0.5)
                dev.exchange(wire.CMD_POLL)
                break
        if answers[-1] == wire.OK and len(answers) == 3:        # restore the +1 s
            dev.exchange(wire.CMD_SET_TIME, struct.pack("<I", now_dev() - 1))
        drift = now_dev() - t0
        print("      SET_TIME answers %s (vault %s), clock moved %+d s during the test" %
              (answers, "locked" if locked else "unlocked", drift))
        # a fresh boot gives [0, 0, 7]; if an earlier run already spent the 300 s (the budget only restarts at
        # boot or after an owner-confirmed change), the first change asks at once: [7]
        check("SET_TIME budget: at most 300 s unconfirmed, then the device asks (vault %s)"
              % ("locked" if locked else "unlocked"),
              answers == [0, 0, wire.PENDING] or answers == [wire.PENDING], answers)
    finally:
        dev.close()


def run_uart(port):
    tool = os.path.join(ROOT, "firmware", "tools", "uart.py")

    def cmd(*c):
        where = ["--port", port] if port else []      # default: uart.py finds the ST-LINK console by USB id
        r = subprocess.run([sys.executable, tool, *where, "cmd", *c, "--wait", "2"],
                           capture_output=True, text=True, timeout=30)
        return r.stdout + r.stderr

    out = ""
    for _ in range(5):                       # the board may still be booting after a flash
        out = cmd("help")
        if "Commands:" in out:
            break
        time.sleep(2)
    check("UART answers help", "Commands:" in out and "info" in out, out.strip()[-80:])
    body = out.split("Commands:", 1)[-1]
    listed = [ln.split()[0] for ln in body.splitlines() if ln.startswith("  ") and ln.split()]
    bad = sorted(set(listed) & set(DEV_COMMANDS))
    check("UART help lists no development command", "Commands:" in out and not bad, bad)
    if bad or "Commands:" not in out:
        # not a demo build: probing could act (a wrong PIN costs one of the 3 attempts before the wipe)
        print("      skipped the unknown-command probes: this is not a demo build")
        return
    for c in ("press 4", "vault", "entry list", "type x"):     # never a PIN, even a wrong one
        o = cmd(c).lower()
        check("UART %r is unknown" % c, "unknown" in o, o.strip()[-80:])
    for c in ("dfu enter", "dfu rom"):                         # information only in a demo build
        o = cmd(c)
        time.sleep(2.0)
        check("UART %r shows the bootloader and enters nothing" % c,
              "bootloader" in o and "settings -> update" in o and not dfu_present(), o.strip()[-80:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("side", choices=("link", "uart"))
    ap.add_argument("--port", default=None)
    a = ap.parse_args()
    if a.side == "link":
        run_link(a.port)
    else:
        run_uart(a.port)
    fails = results.count(False)
    print("check_demo_build %s: %d checks, %d failed" % (a.side, len(results), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
