#!/usr/bin/env python3
"""Cut a flash page erase with a reset, to see the bootloader repair the page (firmware/UPDATE_FORMAT.md).

Power lost in the middle of erasing or writing a flash word can leave it with a double ECC error, which raises an
NMI at every read. The InkVault bootloader erases the manifest or version-floor page when that happens instead of
stopping at every start. This tool makes it happen on purpose, over SWD with ST's OpenOCD:

  1. save the page; halt the chip, unlock the flash and select the page erase (FLASH_CR: PER, PNB; bank 1);
  2. run a few instructions from SRAM that start the erase (STRT), count down a delay and request a system reset
     (AIRCR.SYSRESETREQ) while the erase runs; the core halts at the reset vector (DEMCR.VC_CORERESET). A page erase
     takes about 2 ms, too short to hit with NRST from the debugger;
  3. read the page and FLASH_ECCDETR: a read error or ECCD set means a double ECC error is in the page. The page
     intact means the reset came too early, erased means too late: the page is written back from the copy and the
     delay is bisected;
  4. with --boot, let the bootloader run and read again: the page must be erased, ECCDETR clear.

Only user flash is touched (the manifest at 0x08008000 or the floor page at 0x08006000); no option byte register is
written. After --boot the device has no valid manifest (update mode) until the firmware is flashed again
(firmware/tools/build_flash.sh flash); without --boot the page is written back from the copy at the end. Runs on the
development host with the board lock.

usage: ecc_cut.py [--page manifest|floor] [--tries N] [--boot]
"""
import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.join(HERE, "openocd", "nucleo-c5a3.cfg")
OCD = os.environ.get("OPENOCD", "/opt/openocd-st/bin/openocd")

FLASH = 0x40022000
KEYR, OPSR, SR, CR, CCR, ECCDETR = (FLASH + 0x004, FLASH + 0x018, FLASH + 0x020, FLASH + 0x028, FLASH + 0x030,
                                    FLASH + 0x104)
CR_PG, CR_PER, CR_STRT, CR_PNB_POS = 1 << 1, 1 << 2, 1 << 5, 6
PAGES = {"manifest": 0x08008000, "floor": 0x08006000}
PAGE_SIZE = 8192
WORDS = 64                          # words read from the start of the page (the manifest header and more)


def ocd(*cmds, timeout=60):
    args = [OCD, "-f", CFG, "-c", "reset_config srst_only srst_nogate"]
    for c in cmds:
        args += ["-c", c]
    args += ["-c", "exit"]
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def words(out):
    """Values printed by mdw lines ("0x08008000: 57465649 00000001 ...")."""
    vals = []
    for m in re.finditer(r"^0x[0-9a-fA-F]+:((?:\s+[0-9a-fA-F]{8})+)", out, re.M):
        vals += [int(x, 16) for x in m.group(1).split()]
    return vals


def read_state(addr):
    rc, out = ocd("init", "halt", "mdw 0x%08X" % OPSR, "reset halt", "mdw 0x%08X" % ECCDETR,
                  "mdw 0x%08X %d" % (addr, WORDS), "mdw 0x%08X" % ECCDETR)
    v = words(out)
    opsr = v.pop(0) if v else 0
    ecc = [x for i, x in enumerate(v) if i in (0, len(v) - 1)] if v else []
    data = v[1:-1] if len(v) >= 2 else []
    read_err = "Failed to read memory" in out or "error" in out.lower() and len(data) < WORDS
    return {"ecc_before": ecc[0] if ecc else None, "ecc_after": v[-1] if v else None, "data": data,
            "read_err": read_err, "opsr": opsr, "raw": out}


AIRCR, DEMCR = 0xE000ED0C, 0xE000EDFC
RAM = 0x20000000
# str r1,[r0]; 1: subs r2,#1; bne 1b; str r4,[r3]; b .   (Thumb)
STUB = (0x6001, 0x3A01, 0xD1FD, 0x601C, 0xE7FE)


def cut_nrst(addr, delay_ms):
    """NRST from the ST-LINK right after STRT (one USB transfer later), held for 20 ms."""
    page = (addr - 0x08000000) // PAGE_SIZE
    cr = CR_PER | (page << CR_PNB_POS)
    cmds = ["init", "reset halt",
            "mww 0x%08X 0x45670123" % KEYR, "mww 0x%08X 0xCDEF89AB" % KEYR,
            "mww 0x%08X 0x%08X" % (CR, cr), "mww 0x%08X 0x%08X" % (CR, cr | CR_STRT)]
    if delay_ms:
        cmds.append("sleep %d" % delay_ms)
    cmds += ["adapter assert srst", "sleep 20", "adapter deassert srst"]
    return ocd(*cmds)


def cut(addr, loops):
    page = (addr - 0x08000000) // PAGE_SIZE
    cr = CR_PER | (page << CR_PNB_POS)                # BKSEL = 0: bank 1
    cmds = ["init", "reset halt",
            "mww 0x%08X 0x45670123" % KEYR, "mww 0x%08X 0xCDEF89AB" % KEYR,
            "mww 0x%08X 0x%08X" % (CR, cr),
            "mww 0x%08X 0x01000001" % DEMCR]          # TRCENA | VC_CORERESET: halt at the reset vector
    for i in range(0, len(STUB), 2):
        lo, hi = STUB[i], (STUB[i + 1] if i + 1 < len(STUB) else 0xBF00)
        cmds.append("mww 0x%08X 0x%08X" % (RAM + 2 * i, lo | hi << 16))
    cmds += ["reg r0 0x%08X" % CR, "reg r1 0x%08X" % (cr | CR_STRT), "reg r2 %d" % max(1, loops),
             "reg r3 0x%08X" % AIRCR, "reg r4 0x05FA0004", "reg xpsr 0x01000000", "reg pc 0x%08X" % RAM,
             "resume", "sleep 100", "halt"]
    return ocd(*cmds)


# str r5,[r6]; str r5,[r6,#4]; str r5,[r6,#8]; str r5,[r6,#12]; 1: subs r2,#1; bne 1b; str r4,[r3]; b .
PROG_STUB = (0x6035, 0x6075, 0x60B5, 0x60F5, 0x3A01, 0xD1FD, 0x601C, 0xE7FE)


def cut_program(addr, loops):
    """Program the first flash word of the (erased) page with zeros and reset while the word is being written."""
    cmds = ["init", "reset halt", "flash erase_address 0x%08X %d" % (addr, PAGE_SIZE), "reset halt",
            "mww 0x%08X 0x45670123" % KEYR, "mww 0x%08X 0xCDEF89AB" % KEYR,
            "mww 0x%08X 0x%08X" % (CR, CR_PG), "mww 0x%08X 0x01000001" % DEMCR]
    for i in range(0, len(PROG_STUB), 2):
        cmds.append("mww 0x%08X 0x%08X" % (RAM + 2 * i, PROG_STUB[i] | PROG_STUB[i + 1] << 16))
    cmds += ["reg r2 %d" % max(1, loops), "reg r3 0x%08X" % AIRCR, "reg r4 0x05FA0004", "reg r5 0",
             "reg r6 0x%08X" % addr, "reg xpsr 0x01000000", "reg pc 0x%08X" % RAM, "resume", "sleep 100", "halt"]
    return ocd(*cmds)


def save(addr, path):
    return ocd("init", "reset halt", "dump_image %s 0x%08X %d" % (path, addr, PAGE_SIZE))


def restore(addr, path):
    return ocd("init", "reset halt", "flash write_image erase %s 0x%08X bin" % (path, addr),
               "verify_image %s 0x%08X bin" % (path, addr))


def classify(st, before):
    d = st["data"]
    if st["read_err"] or (st["ecc_after"] or 0) & (1 << 31):
        return "ecc"
    if d and all(x == 0xFFFFFFFF for x in d):
        return "erased"
    if d == before:
        return "intact"
    return "mixed" if d else "unread"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--page", choices=sorted(PAGES), default="manifest")
    ap.add_argument("--tries", type=int, default=40)
    ap.add_argument("--boot", action="store_true", help="after a hit, let the bootloader run and check the repair")
    ap.add_argument("--nrst", action="store_true", help="reset with NRST from the ST-LINK instead of SYSRESETREQ")
    ap.add_argument("--program", action="store_true",
                    help="cut the programming of the page's first flash word instead of the page erase")
    a = ap.parse_args()
    addr = PAGES[a.page]
    st = read_state(addr)
    before = st["data"]
    print("page 0x%08X before: %s, ECCDETR 0x%08X" % (addr, " ".join("%08X" % x for x in before[:4]),
                                                       st["ecc_after"] or 0))
    if not before or all(x == 0xFFFFFFFF for x in before):
        print("FAIL: the page is erased already; flash the firmware first")
        return 1
    copy = "/tmp/ecc_cut_%s.bin" % a.page
    save(addr, copy)
    if os.path.getsize(copy) != PAGE_SIZE:
        print("FAIL: could not save the page")
        return 1
    lo, hi = (1, 4000) if a.program else (1, 400000)  # delay loops: lo = reset too early, hi = too late
    hit = None
    for i in range(a.tries):
        if a.nrst:
            d = 0
            cut_nrst(addr, 0)
        elif a.program:
            d = (lo + hi) // 2 if i else 400
            cut_program(addr, d)
        else:
            d = (lo + hi) // 2 if i else 30000
            cut(addr, d)
        st = read_state(addr)
        kind = classify(st, before)
        print("try %2d, %6d loops after STRT: %-6s OPSR 0x%08X ECCDETR 0x%08X first words %s" % (
            i + 1, d, kind, st["opsr"], st["ecc_after"] or 0, " ".join("%08X" % x for x in st["data"][:4])))
        if kind == "ecc":
            hit = st
            break
        if a.program:
            w0 = st["data"][:4]
            if w0 == [0xFFFFFFFF] * 4:
                lo = d                              # nothing written yet: the reset came too early
            else:
                hi = d                              # written (all or part of it): too late
            if hi - lo <= 1:
                lo, hi = max(1, lo - 50), hi + 50
            continue
        if kind == "intact":
            lo = d
        else:                                       # erased (or partly): too late; put the page back
            hi = d
            rc, out = restore(addr, copy)
            if "verified" not in out:
                print("FAIL: the page could not be written back:\n" + out[-600:])
                return 1
        if hi - lo <= 1:
            lo, hi = max(1, lo - 200), hi + 200     # no hit at the edge: widen and try again
    if hit is None:
        print("no double ECC error after %d tries" % a.tries)
        restore(addr, copy)
        return 2
    print("double ECC error in the %s page (ECCDETR 0x%08X, offset 0x%X)" % (
        a.page, hit["ecc_after"] or 0, ((hit["ecc_after"] or 0) & 0x3FFF) * 16))
    if not a.boot:
        rc, out = restore(addr, copy)
        print("page written back from the copy:", "ok" if "verified" in out else "FAILED")
        return 0
    ocd("init", "reset run")
    import time
    time.sleep(4.0)                                 # the bootloader repairs and restarts
    st = read_state(addr)
    ok = not st["read_err"] and st["data"] and all(x == 0xFFFFFFFF for x in st["data"]) and \
        not (st["ecc_after"] or 0) & (1 << 31)
    print("after the bootloader ran: %s, ECCDETR 0x%08X, first words %s" % (
        "page erased, no ECC error (repaired)" if ok else "NOT repaired", st["ecc_after"] or 0,
        " ".join("%08X" % x for x in st["data"][:4])))
    ocd("init", "reset run")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
