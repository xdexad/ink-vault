#!/usr/bin/env python3
"""Hardware-in-the-loop run: flash the board, then every board test in one go, with a summary.

Runs on the development host that has the board (ST-LINK + CN13), from the repository root:

    IV_LOCK_OWNER=qa IV_PIN=... PI_HOST=local python3 host/e2e/hil.py [options]

Steps (each one PASS / FAIL / SKIP with its time and last lines):
  flash     dev build with GAMES=ON FIDO=ON (skipped with --no-flash), wait for the boot screen, set the clock
  e2e       host/e2e/run.py --backend board (the fill cases on the real device)
  hw:<name> host/e2e/hw_checks.py <name> for usb, msc, lockcycle, usbloss, put, import, pwcheck, games,
            order, pin, notes, pwage, fp, settings, merge (restore with merge: adds only what is missing),
            piv (smart card: slots 9C / 9D, P-384, PUK; CCID builds), gate, secure (secure forgets and re-pairs
            the computers),
            page (the status page from the computer; pairs over the encrypted link and forgets it again),
            vdrive, files (the file manager), drivewrite (files copied onto the drive from the computer),
            vix (Vix by the time of day and the season), vixmood (her mood, the poke, the page), vixscene (unknown
            computer, scared, fox-fire),
            power (light sleep, Stop 0 with the console wake-up), focus (the focus timer),
            signed (the bootloader refuses a bad signature, an unknown key, a damaged page and an interrupted
            transfer, then installs the signed file), update (settings -> update with the PIN, the bootloader's
            update mode, the same development build sent again over USB as a signed .ivfw)
  demo      with --demo: flash the DEMO=1 build, run check_demo_build.py uart + link, flash dev again

--elf FILE flashes that development image instead of building one (dev/inkvault-X-dev_full.hex of a release package:
bootloader + application; the .ivfw next to it is what hw:signed and hw:update send over USB);
--demo-elf FILE does the same for the demo step (release/inkvault-X_full.hex), so the exact published binaries are tested.

--quick leaves out e2e and the slow checks (lockcycle, usbloss, secure, update). --desk adds the checks that use the
uConsole desktop (enroll opens a browser window); --idle adds the 10-minute USB idle watch. --report FILE writes
the summary as Markdown. Exit code 1 if anything failed. Never touches option bytes (build_flash.sh does not).
"""
import argparse
import os
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CHECKS = ["usb", "msc", "lockcycle", "usbloss", "put", "import", "pwcheck", "games", "order", "pin", "notes", "pwage", "fp", "proof", "fido", "settings", "merge", "piv",
          "gate", "secure", "page", "kconfirm", "isolation", "band", "listbuild", "vdrive", "files", "drivewrite", "vix", "vixmood", "vixscene", "power", "focus",
          "bootupd", "migrate", "clean",
          "signed", "update"]
SLOW = {"lockcycle", "usbloss", "secure", "bootupd", "migrate", "signed", "update"}
BUILD_PREFIX = os.environ.get("IV_HIL_BUILD", "/tmp/ivhil")   # build directories <prefix>_dev / <prefix>_demo
ELF = {"dev": None, "demo": None}             # --elf / --demo-elf: flash these files instead of building
UART_ONLY = {"games", "order", "fp", "kconfirm", "isolation", "band", "listbuild", "clean", "vix", "vixmood", "focus", "power"}          # these talk to the board over the ST-LINK UART only


def on_usb(wait=25.0):
    """The InkVault USB device (VID:PID 1209:0001) is enumerated; waits a little (re-enumeration after a reset)."""
    from serial.tools import list_ports
    t0 = time.time()
    while True:
        if any(p.vid == 0x1209 and p.pid == 0x0001 for p in list_ports.comports()):
            return True
        if time.time() - t0 > wait:
            return False
        time.sleep(1.0)


NO_USB = ("the device is not on USB (VID:PID 1209:0001 missing; dmesg: error -71?): check the CN13 cable / "
          "the hub port, then run the failed steps again")


def run(cmd, timeout, env=None):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout,
                           env=dict(os.environ, **(env or {})))
        out, rc = p.stdout + p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        out, rc = out + "\n(timeout after %d s)" % timeout, 124
    return rc, out, time.time() - t0


def uart(*cmds, timeout=60):
    return run([sys.executable, "firmware/tools/uart.py", "cmd"] + list(cmds), timeout)[1]


def screen():
    for ln in uart("ui").splitlines():
        if ln.strip().startswith("ui "):
            return ln.split("screen", 1)[-1].split(",")[0].strip()
    return "?"


def wait_boot(limit=60):
    t0 = time.time()
    while time.time() - t0 < limit:
        if screen() not in ("boot", "?"):
            return True
        time.sleep(2)
    return False


def flash(opts, timeout=900):
    kind = "demo" if opts.get("DEMO") else "dev"
    env = dict(opts, BUILD_DIR="%s_%s" % (BUILD_PREFIX, kind))
    if ELF[kind]:
        env["FLASH_ELF"] = ELF[kind]
    rc, out, dt = run(["firmware/tools/build_flash.sh", "flash"], timeout, env)
    warn = sum(1 for ln in out.splitlines() if "warning:" in ln)
    ok = rc == 0 and warn == 0 and ("verified" in out.lower() or "Verify" in out or "verify" in out)
    if ok:
        wait_boot()
        uart("time set %d" % int(time.time()))
    return ok, "rc %d, %d warnings" % (rc, warn) + ("" if ok else "\n" + out[-1500:]), dt


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--no-flash", action="store_true", help="test the firmware that is on the board")
    ap.add_argument("--quick", action="store_true", help="no e2e, no slow checks")
    ap.add_argument("--demo", action="store_true", help="also flash and check the DEMO=1 build")
    ap.add_argument("--desk", action="store_true", help="also the checks that use the uConsole desktop (enroll)")
    ap.add_argument("--idle", action="store_true", help="also the 10-minute USB idle watch")
    ap.add_argument("--wipe", action="store_true", help="also the duress PIN check (erases the vault, restores it "
                                                        "from a backup)")
    ap.add_argument("--only", help="comma-separated step names (flash, e2e, hw:<name>, demo)")
    ap.add_argument("--report", help="write the summary as Markdown here")
    ap.add_argument("--logs", help="directory for the full output of every step (default /tmp/ivhil_logs/<time>)")
    ap.add_argument("--elf", help="flash this development image (_full.hex or ELF) instead of building one")
    ap.add_argument("--demo-elf", help="the demo step flashes this image (_full.hex or ELF) instead of building one")
    a = ap.parse_args()
    for kind, f in (("dev", a.elf), ("demo", a.demo_elf)):
        if f:
            if not os.path.isfile(f):
                sys.exit("no such file: " + f)
            ELF[kind] = os.path.abspath(f)
    if not os.environ.get("IV_LOCK_OWNER"):
        sys.exit("IV_LOCK_OWNER is not set (take the board lock first: firmware/tools/board_lock.sh)")
    if not os.environ.get("IV_PIN"):
        sys.exit("IV_PIN is not set (the debug PIN; never guessed: 3 wrong PINs wipe the vault)")

    steps = []
    if not a.no_flash:
        steps.append(("flash", lambda: flash({"GAMES": "ON", "FIDO": "ON"})))
    if not a.quick:
        steps.append(("e2e", lambda: hw([sys.executable, "host/e2e/run.py", "--backend", "board"], 1500,
                                        ok_text="E2E (board): 0 failed")))
    names = [c for c in CHECKS if not (a.quick and c in SLOW)]
    if a.desk:
        names += ["enroll", "webauthn"]
    if a.idle:
        names.append("idle")
    if a.wipe:
        names.append("duress")
    for n in names:
        steps.append(("hw:" + n, (lambda n=n: hw([sys.executable, "host/e2e/hw_checks.py", n], 900,
                                                 usb=n not in UART_ONLY))))
    if a.demo:
        steps.append(("demo", demo))
    if a.only:
        want = set(a.only.split(","))
        steps = [s for s in steps if s[0] in want]

    rows, failed = [], 0
    logdir = a.logs or "/tmp/ivhil_logs/" + time.strftime("%Y%m%d-%H%M%S")
    os.makedirs(logdir, exist_ok=True)
    print("step logs:", logdir, flush=True)
    head = uart("info")
    fw = next((x.strip() for x in head.splitlines() if "InkVault v" in x), "?")
    print("HIL run on:", fw, flush=True)
    for name, fn in steps:
        ok, detail, dt = fn()
        with open(os.path.join(logdir, name.replace(":", "_") + ".log"), "w") as f:
            f.write(detail)                                   # the whole output: a failure can be read later
        state = "PASS" if ok is True else "SKIP" if ok is None else "FAIL"
        failed += state == "FAIL"
        last = [ln for ln in detail.strip().splitlines() if ln.strip()][-1:] or [""]
        rows.append((name, state, dt, last[0][:110]))
        print("%-12s %-4s %6.0f s  %s" % (name, state, dt, last[0][:110]), flush=True)
        if state == "FAIL":
            lines = detail.strip().splitlines()
            bad, inside = [], False                           # FAIL lines and the reasons indented below them
            for ln in lines:
                if ln.lstrip().startswith("FAIL"):
                    inside = True
                elif not ln.startswith("   "):
                    inside = False
                if inside:
                    bad.append(ln)
            print("    " + "\n    ".join((bad[:40] or lines[-12:])), flush=True)
        if name == "flash" and state == "FAIL":
            break
    fw = next((x.strip() for x in uart("info").splitlines() if "InkVault v" in x), fw)
    total = sum(r[2] for r in rows)
    print("HIL: %d steps, %d failed, %.0f min" % (len(rows), failed, total / 60), flush=True)
    if a.report:
        with open(a.report, "w") as f:
            f.write("# HIL run %s\n\nFirmware: %s\n\n| Step | Result | Time | Last line |\n|---|---|---|---|\n"
                    % (time.strftime("%Y-%m-%d %H:%M"), fw))
            for n, s, dt, last in rows:
                f.write("| %s | %s | %.0f s | %s |\n" % (n, s, dt, last.replace("|", "/")))
            f.write("\n%d steps, %d failed, %.0f min. Full step output: %s\n" % (len(rows), failed, total / 60,
                                                                               logdir))
    return 1 if failed else 0


def unlocked():
    """Wake the board from Standby, wait out the boot screen, unlock with IV_PIN when locked."""
    if screen() in ("sleep", "?"):                       # Standby: a reset wakes it
        run(["firmware/tools/build_flash.sh", "reset"], 300,
            dict({"BUILD_DIR": BUILD_PREFIX + "_dev", "GAMES": "ON", "FIDO": "ON"}, **({"FLASH_ELF": ELF["dev"]} if ELF["dev"] else {})))
    wait_boot()                                          # a reset (or a fault) shows the boot screen ~20 s
    if screen() in ("lock", "idle"):
        uart("press 4")
        time.sleep(1.5)
    if screen() == "pin":
        run([sys.executable, "firmware/tools/ui_pin.py", os.environ["IV_PIN"]], 120)
        time.sleep(2.0)
    return screen() not in ("lock", "pin", "idle", "sleep", "boot", "?")


def hw(cmd, timeout, ok_text=None, usb=True):
    if ELF["dev"] and ELF["dev"].endswith("_full.hex"):   # hw:signed / hw:update send the build under test over USB
        os.environ["IV_UPDATE_IVFW"] = ELF["dev"][:-len("_full.hex")] + ".ivfw"
    if usb and not on_usb():
        return False, NO_USB, 0.0
    if not unlocked():
        return False, "could not unlock the vault (screen %s)" % screen(), 0.0
    rc, out, dt = run(cmd, timeout)
    last = out.strip().splitlines()[-1] if out.strip() else ""
    if "skipped" in last:
        return None, out, dt
    ok = rc == 0 and (ok_text is None or ok_text in out)
    return ok, out, dt


def demo():
    t0 = time.time()
    ok, detail, _ = flash({"DEMO": "1", "GAMES": "ON"})
    outs = [detail]
    if ok:
        for part in ("uart", "link"):
            rc, out, _ = run([sys.executable, "host/tests/security/check_demo_build.py", part], 600)
            outs.append(out)
            ok = ok and rc == 0
    back, d2, _ = flash({"GAMES": "ON", "FIDO": "ON"})
    outs.append("dev build back: " + ("ok" if back else d2))
    return ok and back, "\n".join(outs), time.time() - t0


if __name__ == "__main__":
    sys.exit(main())
