#!/usr/bin/env python3
"""Hardware checks on the board + uConsole that the E2E fill harness does not cover
(USB drive, QR enrolment, app gate, lock on USB loss).

    IV_LOCK_OWNER=qa python3 host/e2e/hw_checks.py usb        # USB interfaces, serial ports, the drive
    IV_LOCK_OWNER=qa python3 host/e2e/hw_checks.py msc        # drive state now (medium? label, files)
    IV_LOCK_OWNER=qa IV_PIN=... python3 host/e2e/hw_checks.py lockcycle   # drive hidden while locked
    IV_LOCK_OWNER=qa python3 host/e2e/hw_checks.py enroll     # QR on screen -> device TOTP entry -> deleted again
    IV_LOCK_OWNER=qa IV_PIN=... python3 host/e2e/hw_checks.py gate        # app gate locked / ok, pin_off
    IV_LOCK_OWNER=qa IV_PIN=... python3 host/e2e/hw_checks.py usbloss     # lock on USB loss, glitch, usblock off
    IV_LOCK_OWNER=qa python3 host/e2e/hw_checks.py put        # entry add / change / delete, malformed PUTs refused
    IV_LOCK_OWNER=qa python3 host/e2e/hw_checks.py idle       # suspend counter during a 10 min idle
    IV_LOCK_OWNER=qa IV_PIN=... python3 host/e2e/hw_checks.py kconfirm    # the kernel refuses changes without a hold
    IV_LOCK_OWNER=qa IV_PIN=... python3 host/e2e/hw_checks.py migrate     # SSH keys + long note in, backup opened
                                         # here with test words, keys back byte for byte (sets a test backup key)
    IV_LOCK_OWNER=qa IV_PIN=... python3 host/e2e/hw_checks.py signed      # bootloader refuses bad / foreign /
                                         # damaged / interrupted files, installs the signed one (IV_UPDATE_IVFW)
    IV_LOCK_OWNER=qa IV_PIN=... python3 host/e2e/hw_checks.py update      # settings -> hold update, PIN -> update
                                         # mode, flash-usb sends the .ivfw, the vault is kept (IV_UPDATE_IVFW)
    IV_LOCK_OWNER=qa IV_PIN=... python3 host/e2e/hw_checks.py secure [--shot sas.png]   # encrypted link:
                                         # pairing, encrypted vault + fill, resume without a code (v5),
                                         # plain refused, lock / unlock, B1 refuses, "pair forget"

Needs the board AND uconsole locks (firmware/tools/board_lock.sh). B4 is pressed over the ST-LINK UART
console (debug build only; the DEMO=1 build has no press/long). The PIN comes from the environment
(IV_PIN), never from this file. Nothing secret is printed: entries by id / type / title only, the
drive by name, size and file names.
"""
import argparse
import base64
import json
import os
import shlex
import subprocess
import sys
import time
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "host"))

import board  # noqa: E402

SSH = board.SSH
DESK = board.DESK_ENV
PI = board.PI_DIR
DRIVE_MODEL = "Vault Drive"          # SCSI INQUIRY product of the device's drive (usb_msc.c)


def ssh(cmd, timeout=60):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout + r.stderr


def drive():
    """{"dev": "/dev/sdX", "size": bytes, "label": str, "mount": str|None, "present": bool}."""
    out = ssh("lsblk -J -b -o NAME,VENDOR,MODEL,SIZE,RM,LABEL,MOUNTPOINT,TRAN")
    try:
        devs = json.loads(out[out.index("{"):])["blockdevices"]
    except (ValueError, KeyError):
        return {"present": False, "error": out.strip()[-200:]}
    for d in devs:
        if (d.get("model") or "").strip() == DRIVE_MODEL:
            parts = d.get("children") or []
            vol = parts[0] if parts else d
            return {"present": True, "dev": "/dev/" + vol["name"], "size": int(d.get("size") or 0),
                    "label": vol.get("label"), "mount": vol.get("mountpoint")}
    return {"present": False}


def medium(info):
    """True when the drive has a medium (size > 0); the USB function may stay enumerated while locked."""
    return bool(info.get("present") and info.get("size"))


def try_mount(dev):
    """udisks mount as the desktop user (what a file manager does) -> (ok, mountpoint or error)."""
    out = ssh("%s; udisksctl mount -b %s --no-user-interaction 2>&1" % (DESK, shlex.quote(dev)), timeout=30)
    clean = out.strip().replace("`", "").replace("'", "")
    if clean.startswith("Mounted"):
        return True, clean.split(" at ")[-1].rstrip(".")
    if "already mounted" in clean.lower() or "AlreadyMounted" in clean:
        return True, clean.split(" at ")[-1].rstrip(".").strip()
    return False, clean[-160:]


def files(mount):
    return ssh("ls -1 %s 2>&1 | head -20" % shlex.quote(mount)).split()


def unmount(dev):
    ssh("%s; udisksctl unmount -b %s --no-user-interaction 2>&1" % (DESK, shlex.quote(dev)), timeout=30)


def report_drive(tag):
    d = drive()
    line = "%-10s drive: present %s, medium %s, size %s, label %s, mounted %s" % (
        tag, d.get("present"), medium(d), d.get("size"), d.get("label"), d.get("mount"))
    print(line)
    return d


def ui_screen(uart):
    st = uart.cmd("ui", 0.6)
    for ln in st.splitlines():
        if ln.strip().startswith("ui "):
            return ln.split("screen", 1)[-1].split(",")[0].strip()
    return "?"


def lock(uart):
    uart.cmd("ui lock", 1.0)


def ensure_unlocked(uart, timeout=45.0):
    """Wait out the boot screen (a FULL refresh takes ~21 s), then unlock if the vault is locked."""
    t0 = time.time()
    while ui_screen(uart) in ("boot", "?") and time.time() - t0 < timeout:
        time.sleep(1.0)
    if ui_screen(uart) in ("lock", "pin", "sleep", "idle"):
        unlock(uart)


def unlock(uart):
    pin = os.environ.get("IV_PIN")
    if not pin:
        sys.exit("IV_PIN is not set (debug PIN, see the root logs) - never guessed: 3 wrong PINs wipe the vault")
    uart.cmd("press 4", 1.5)
    subprocess.run([sys.executable, os.path.join(ROOT, "firmware", "tools", "ui_pin.py"), pin],
                   capture_output=True, timeout=120)
    time.sleep(2.0)


# -- remote device calls with B4 from the UART -------------------------------------------------

PRELUDE = r'''
import json, sys
sys.path.insert(0, ".")
from inkvault_agent.link import Device
dev = Device.open()
_orig = dev._await
def _await(cmd, status, data, interval=0.3, on_pending=None):
    def p():
        print("@@PENDING", flush=True)
        if on_pending:
            on_pending()
    return _orig(cmd, status, data, interval=interval, on_pending=p)
dev._await = _await
'''


def _wait_band(uart):
    """A kernel-checked request is pending: wait until the kernel's band is on the screen (or nothing is armed).
    A three-colour refresh still running (the fox-fire after a backup in geek mode, ~20 s) delays the band."""
    end = time.time() + 40.0
    while time.time() < end:
        k = uart.cmd("kc", 0.4)
        if "not armed" in k or "band shown" in k:
            return
        time.sleep(0.3)


def remote_py(body, uart, approve=True, timeout=120, desk=False, after_hold=None):
    """Run PRELUDE + body in ~/inkvault/host on the uConsole; "@@PENDING" -> B4 (or B1); after_hold(n) runs
    after the n-th hold (1, 2, ...)."""
    code = PRELUDE + body + "\ndev.close()\n"
    env = (DESK + "; ") if desk else ""
    cmd = "%scd $HOME/%s/host && python3 -u -c %s" % (env, PI, shlex.quote(code))
    p = subprocess.Popen(SSH + [cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines, presses = [], 0
    end = time.time() + timeout
    for ln in p.stdout:
        ln = ln.rstrip("\n")
        if ln.startswith("@@PENDING"):
            time.sleep(1.5)
            if approve:                  # a kernel-checked request: hold only once the kernel's band is up
                _wait_band(uart)
            uart.cmd("long 4" if approve else "press 1", 1.6)
            presses += 1
            if after_hold:
                after_hold(presses)
        else:
            lines.append(ln)
        if time.time() > end:
            p.kill()
            break
    p.wait()
    res = next((json.loads(x[9:]) for x in reversed(lines) if x.startswith("@@RESULT ")), None)
    return res, presses, lines


# -- checks ------------------------------------------------------------------------------------

def check_usb(uart):
    out = ssh("lsusb -v -d 1209:0001 2>/dev/null | grep -E 'bcdDevice|bInterfaceClass|iProduct|iInterface'; "
              "ls /dev/serial/by-id/ 2>/dev/null | grep -i -e 1209 -e inkvault")
    print(out.strip())
    classes = [ln.split()[-1] for ln in out.splitlines() if "bInterfaceClass" in ln]
    print("interfaces:", len(classes), classes)
    report_drive("now")
    return 0 if "Storage" in " ".join(classes) or "Mass" in " ".join(classes) else 1


def check_msc(uart):
    ensure_unlocked(uart)
    d = wait_drive(True, 20.0)
    d = report_drive("now")
    if not medium(d):
        print("no medium (locked vault or no drive)")
        return 0
    if medium(d) and not d.get("mount"):           # the desktop mounts it once it has probed it (10-20 s)
        d = wait_drive(True, 30.0, want_mount=True)
    want = {"README.TXT", "FILES.TXT"}             # the vault drive (vdrive.c): 1 MB, read-only
    if d.get("size") != 1 << 20:
        print("FAIL size %s, expected 1 MB" % d.get("size"))
        return 1
    if d.get("mount"):                   # the file manager automounts it on the desktop
        names = files(d["mount"])
        print("automounted at", d["mount"], "files:", names)
        return 0 if want <= set(names) else 1
    ok, where = try_mount(d["dev"])
    print("mount:", ok, where)
    names = []
    if ok and where.startswith("/"):
        names = files(where)
        print("files:", names)
        unmount(d["dev"])
    return 0 if ok and want <= set(names) else 1


def wait_drive(want_medium, timeout=12.0, want_mount=None):
    """Poll lsblk until the medium (and optionally the desktop's automount) is as wanted."""
    end, d = time.time() + timeout, {}
    while time.time() < end:
        d = drive()
        if medium(d) == want_medium and (want_mount is None or bool(d.get("mount")) == want_mount):
            break
        time.sleep(1.0)
    return d


def check_lockcycle(uart):
    """No medium while locked (and the desktop's automount goes away), the medium appears after the
    unlock and the file manager mounts it, gone again after the next lock. The test never mounts or
    unmounts anything itself (udisks over ssh is refused by polkit; the desktop session automounts)."""
    bad = []
    lock(uart)
    print("device screen:", ui_screen(uart))
    d = wait_drive(False, want_mount=False)
    print("locked     drive: present %s, medium %s, size %s, mounted %s" % (
        d.get("present"), medium(d), d.get("size"), d.get("mount")))
    if medium(d):
        bad.append("medium visible while locked")
    if d.get("mount"):
        bad.append("still mounted while locked (%s)" % d["mount"])
    unlock(uart)
    print("device screen:", ui_screen(uart))
    d = wait_drive(True, timeout=15.0, want_mount=True)
    print("unlocked   drive: present %s, medium %s, size %s, label %s, mounted %s %s" % (
        d.get("present"), medium(d), d.get("size"), d.get("label"), d.get("mount"),
        files(d["mount"]) if d.get("mount") else ""))
    if not medium(d):
        bad.append("no medium after unlock")
    elif not d.get("mount"):
        bad.append("the desktop did not automount it after unlock")
    lock(uart)
    d = wait_drive(False, want_mount=False)
    print("relocked   drive: present %s, medium %s, size %s, mounted %s" % (
        d.get("present"), medium(d), d.get("size"), d.get("mount")))
    if medium(d):
        bad.append("medium still there after the lock")
    if d.get("mount"):
        bad.append("still mounted after the lock (%s)" % d["mount"])
    unlock(uart)
    time.sleep(2.0)
    print("device screen after the test:", ui_screen(uart))
    for b in bad:
        print("FAIL", b)
    print("drive lock cycle:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def usb_events(uart):
    st = uart.cmd("usb", 0.6)
    ev = {}
    for ln in st.splitlines():
        if ln.strip().startswith("events"):
            for part in ln.split(None, 1)[1].split(","):
                k, _, v = part.strip().partition(" ")
                if v.strip().isdigit():
                    ev[k] = int(v)
    return ev


def usb_gap(uart, seconds):
    """The device drops off the bus for `seconds` (console `usb stop` / `usb start`), as if the cable went."""
    if seconds < 2.0:
        raise SystemExit("usb_gap: gaps under 2 s can wedge the uConsole's USB hub - not allowed")
    uart.cmd("usb stop", 0.3)
    time.sleep(seconds)
    uart.cmd("usb start", 1.0)
    time.sleep(4.0)                       # re-enumeration on the uConsole


def check_usbloss(uart):
    """USB lost > ~1.5 s -> the vault locks (setting usblock, default on); a short glitch does not;
    usblock off -> no lock. The drive and the app follow (no medium / gate locked)."""
    bad = []
    uart.cmd("ui usblock on", 0.5)
    # Never sub-second gaps: fast stop/start cycles wedged the uConsole's internal dwc2 hub (2026-11-29, -71 on
    # every device behind it until a reboot). usb_gap() refuses gaps < 2 s.
    for label, secs, usblock, want in (("loss 3 s", 3.0, "on", "lock"),
                                       ("loss 3 s, usblock off", 3.0, "off", "list")):
        uart.cmd("ui usblock %s" % usblock, 0.5)
        if ui_screen(uart) == "lock":
            unlock(uart)
        usb_gap(uart, secs)
        scr = ui_screen(uart)
        d = wait_drive(want != "lock", timeout=10.0)
        time.sleep(3.0)
        g = (board.daemon_status().get("gate") or {}).get("state")
        print("%-24s screen %-6s drive medium %-5s app gate %s" % (label, scr, medium(d), g))
        if scr != want:
            bad.append("%s: screen %s, expected %s" % (label, scr, want))
        if want == "lock" and medium(d):
            bad.append("%s: drive medium visible after the lock" % label)
    uart.cmd("ui usblock on", 0.5)
    if ui_screen(uart) == "lock":
        unlock(uart)
    print("usb events:", usb_events(uart), "| screen after the test:", ui_screen(uart))
    for b in bad:
        print("FAIL", b)
    print("lock on USB loss:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_idle(uart, minutes=10):
    """Watch the USB suspend counter while nobody touches the uConsole: a host autosuspend would lock the vault."""
    ev0, end = usb_events(uart), time.time() + minutes * 60
    while time.time() < end:
        time.sleep(30)
        ev, scr = usb_events(uart), ui_screen(uart)
        print("%s suspends %s (start %s), resets %s, screen %s" % (time.strftime("%H:%M:%S"), ev.get("suspends"),
                                                                   ev0.get("suspends"), ev.get("resets"), scr))
        if scr == "lock":
            print("FAIL the device locked during the idle watch")
            return 1
    print("idle watch: ok, suspends %s -> %s" % (ev0.get("suspends"), usb_events(uart).get("suspends")))
    return 0


ENROLL_BODY = r'''
from inkvault_agent import enroll
dev.session()
before = [e[0] for e in dev.entries()]
r = enroll.run_enroll(dev, options={"out": lambda s: None})
after = dev.entries()
new = [e for e in after if e[0] not in before]
print("@@RESULT " + json.dumps({"status": r.status, "message": r.message, "bind": getattr(r, "bind", None),
                               "new": [(e[0], e[1], e[2], e[3]) for e in new], "count": len(after)}), flush=True)
'''

DELETE_BODY = r'''
dev.session()
eid = int(sys.argv[1]) if len(sys.argv) > 1 else %d
dev.delete(eid)
print("@@RESULT " + json.dumps({"count": len(dev.entries()), "gone": eid not in [e[0] for e in dev.entries()]}), flush=True)
'''


PUT_BODY = r'''
import struct
from inkvault_agent.link import wire
from inkvault_agent.link.device import LinkError
r = {"refused": {}, "steps": []}
dev.session()
before = len(dev.entries())
def raw(name, payload):
    try:
        dev._confirmed(wire.CMD_PUT, payload)
        r["refused"][name] = "ACCEPTED"
    except LinkError as e:
        r["refused"][name] = str(e)
hdr = struct.pack("<HB", 0, 1)
raw("truncated field", hdr + bytes([1, 10]) + b"abc")
raw("control byte in password", hdr + bytes([1, 3]) + b"Bad" + bytes([3, 4]) + b"pw\x09x")
raw("same field twice", hdr + bytes([1, 3]) + b"One" + bytes([1, 3]) + b"Two")
raw("card number fails Luhn", struct.pack("<HB", 0, 6) + bytes([1, 4]) + b"Card" + bytes([45, 16]) +
    b"4111111111111112" + bytes([46, 5]) + b"12/30")
raw("key record type", struct.pack("<HB", 0, 4) + bytes([1, 3]) + b"Key")
raw("generate marker with a value", hdr + bytes([1, 3]) + b"Gen" + bytes([0x80, 1]) + b"x")
raw("no title", hdr + bytes([2, 4]) + b"user")
eid = dev.put(0, 1, [(1, b"Sandbox check"), (2, b"tester"), (3, b"Pw-for-the-check-1"), (4, b"https://check.localhost"),
                     (13, struct.pack("<I", 1924992000))])
r["steps"].append(["add login", eid])
eid2 = dev.put(eid, 0, [(5, b"a note"), (4, b"")])
r["steps"].append(["change login", eid2 == eid])
cid = dev.put(0, 6, [(1, b"Sandbox card"), (44, b"TEST HOLDER"), (45, b"4111111111111111"), (46, b"12/30")])
r["steps"].append(["add card", cid])
gid = dev.put(0, 1, [(1, b"Sandbox generated"), (0x80, b"")])
r["steps"].append(["add generated", gid])
titles = {e[0]: e[3] for e in dev.entries()}
r["titles"] = [titles.get(eid), titles.get(cid), titles.get(gid)]
for x in (eid, cid, gid):
    dev.delete(x)
r["count"] = [before, len(dev.entries())]
print("@@RESULT " + json.dumps(r), flush=True)
'''


def check_put(uart):
    """Entry add / change / delete over the link (PUT structure checks run in the sandbox): seven
    malformed requests refused at once, three valid ones confirmed with B4 and deleted again."""
    uart.cmd("ui open 1", 1.0)            # a screen that accepts link requests (after a console unlock)
    uart.cmd("press 1", 1.0)
    calls0 = sandbox_calls(uart)
    res, presses, lines = remote_py(PUT_BODY, uart, timeout=240)
    if not res:
        print("\n".join(lines[-10:]))
        return 1
    bad = []
    for name, err in sorted(res["refused"].items()):
        print("refused %-30s %s" % (name, err))
        if err == "ACCEPTED":
            bad.append("accepted: " + name)
    print("steps:", json.dumps(res["steps"]), "| titles", json.dumps(res["titles"]), "| holds", presses)
    if res["titles"] != ["Sandbox check", "Sandbox card", "Sandbox generated"]:
        bad.append("entries not stored as sent")
    if res["count"][0] != res["count"][1]:
        bad.append("entry count %d -> %d" % tuple(res["count"]))
    calls1 = sandbox_calls(uart)
    print("sandbox calls: %s -> %s" % (calls0, calls1))
    if calls0 is not None and calls1 is not None and calls1 - calls0 < 10:
        bad.append("PUT parsing did not run in the sandbox")
    for b in bad:
        print("FAIL", b)
    print("PUT checks:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


IMPORT_BODY = r"""
import struct
from inkvault_agent.link import wire, csv_import
from inkvault_agent.link.device import LinkError
r = {"steps": []}
dev.session()
before = len(dev.entries())
text = "name,url,username,password,note\n" + "".join(
    "Import check %d,https://import%d.localhost,tester%d,Import-Pw-%d,synthetic\n" % (i, i, i, i) for i in range(1, 4))
fmt, entries, skipped = csv_import.parse(text)
pend = []
added, dup = csv_import.import_entries(dev, entries, out=lambda *_: None, on_pending=lambda: pend.append(1))
r["steps"].append(["import", fmt, added, len(pend)])
# the grant is used up: the next new entry needs its own confirmation again
st, d = dev.exchange(wire.CMD_PUT, struct.pack("<HB", 0, 1) + bytes([1, 5]) + b"Extra")
r["steps"].append(["after grant", st])
if st == wire.PENDING:
    dev.exchange(wire.CMD_CANCEL)
# a change is never covered by a grant
dev.import_begin(2)
mine = {e[3]: e[0] for e in dev.entries() if e[3].startswith("Import check")}
st, d = dev.exchange(wire.CMD_PUT, struct.pack("<HB", mine["Import check 1"], 0) + bytes([5, 3]) + b"chg")
r["steps"].append(["change under grant", st])
if st == wire.PENDING:
    dev.exchange(wire.CMD_CANCEL)
r["steps"].append(["bad count", dev.exchange(wire.CMD_IMPORT, struct.pack("<H", 0))[0],
                   dev.exchange(wire.CMD_IMPORT, struct.pack("<H", 251))[0]])
r["titles"] = sorted(mine)
for x in mine.values():
    dev.delete(x)
r["count"] = [before, len(dev.entries())]
r["audit"] = [a["result"] for a in dev.audit()[-6:]]
print("@@RESULT " + json.dumps(r), flush=True)
"""


MIGRATE_BODY = r"""
import os, shutil, struct, subprocess, tempfile, filecmp
from inkvault_agent.link import wire, ssh_keys, backupfile, export, csv_import
from inkvault_agent.link.device import LinkError
from inkvault_app.vault import link as vlink
WORDS = %r
r = {"steps": []}
dev.session()
before = len(dev.entries())
r["protocol"] = dev.info()["protocol"]
d = tempfile.mkdtemp()
src = os.path.join(d, "ssh")
os.mkdir(src, 0o700)
for kind, extra in (("ed25519", []), ("rsa", ["-b", "4096"])):
    subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-C", "migrate-check", "-f",
                    os.path.join(src, "migrate_check_" + kind)] + extra, check=True, stdin=subprocess.DEVNULL)
keys = ssh_keys.scan(src)
long_note = "".join("migrate check line %%04d\n" %% i for i in range(150))      # 3600 bytes
pend = []
entries = ssh_keys.to_entries(keys) + [{"type": "note", "title": "Migrate check note", "notes": long_note}]
added, dup = csv_import.import_entries(dev, entries, out=lambda *_: None, on_pending=lambda: pend.append(1))
r["steps"].append(["import", added, len(pend)])
mine = {e[3]: e[0] for e in dev.entries() if "migrate_check" in e[3] or e[3] == "Migrate check note"}
older = min(e[0] for e in dev.entries() if e[0] not in mine.values())
st, _ = dev.exchange(wire.CMD_APPEND, struct.pack("<HB", older, 5) + b"x")
r["steps"].append(["append to an older entry", st])
st, _ = dev.exchange(wire.CMD_APPEND, struct.pack("<HB", mine["ssh migrate_check_ed25519"], 5) + b"x")
r["steps"].append(["append to another new entry", st])          # added before the note: no longer the last
hdr, recs = vlink.backup(dev)
info, back = backupfile.decrypt(hdr + b"".join(recs), WORDS)
got = {e["title"]: e for e in back}
r["steps"].append(["backup", info["entries"], len(recs)])
r["note_ok"] = got.get("Migrate check note", {}).get("notes") == long_note
out = os.path.join(d, "out")
written = ssh_keys.export_keys(back, out, out=lambda *_: None)
r["keys"] = sorted(os.path.basename(p) for p in written)
r["same"] = [filecmp.cmp(os.path.join(src, n), os.path.join(out, n), shallow=False) for n in r["keys"]]
pub = subprocess.run(["ssh-keygen", "-y", "-f", os.path.join(out, "migrate_check_rsa")], capture_output=True,
                     text=True).stdout.split()[:2]
r["pub_same"] = pub == open(os.path.join(src, "migrate_check_rsa.pub")).read().split()[:2]
text, skipped = export.render(back, "browser")
fmt, rows, _ = csv_import.parse(text)
r["browser"] = [fmt, len(rows)]
shutil.rmtree(d)
for x in mine.values():
    dev.delete(x)
r["count"] = [before, len(dev.entries())]
print("@@RESULT " + json.dumps(r), flush=True)
"""


WORD_COUNT = 7776                      # the EFF large list
QUAD_BUTTON = {0: 1, 1: 4, 2: 2, 3: 3}  # ui_words.c: part q of the range is on this button


def word_presses(index):
    """The buttons that pick word `index` on the device's word picker (ui_words.c): each press keeps one of
    four alphabetical parts of the range until one word is left."""
    lo, hi, out = 0, WORD_COUNT, []
    while True:
        n = hi - lo
        for q in range(4):
            a, b = lo + n * q // 4, lo + n * (q + 1) // 4
            if a <= index < b:
                break
        out.append(QUAD_BUTTON[q])
        if b - a == 1:
            return out
        lo, hi = a, b


def enter_words(uart, numbers, gap=1.1):
    """Enter backup words (by list number) on the device's word picker with emulated buttons."""
    for n in numbers:
        for btn in word_presses(n):
            uart.cmd("press %d" % btn, gap)


def eff_words(numbers):
    """Words of the EFF large list by number (the firmware's order: the list file's)."""
    path = os.path.join(ROOT, "firmware", "tools", "data", "eff_large_wordlist.txt")
    words = [ln.split("\t")[1].strip() for ln in open(path, encoding="ascii") if "\t" in ln]
    return " ".join(words[n] for n in numbers)


def check_migrate(uart):
    """Moving in and out (link v6): two throw-away SSH keys (Ed25519, RSA 4096) and a 3.6 KB note imported
    with one confirmation (long notes in pieces with APPEND); APPEND to any other entry refused; a device
    backup opened on the computer with the words gives the note and the key files back byte for byte, and a
    browser CSV. The board's backup key is set from test words first (`backup testkey`, development build);
    the entries are deleted again."""
    nums = [1234, 2345, 3456, 4567, 5678, 6789]
    ensure_unlocked(uart)
    out = uart.cmd("backup testkey " + " ".join(map(str, nums)), 8.0)
    if "stored" not in out:
        print("FAIL backup testkey: %s" % out.strip()[-120:])
        return 1
    uart.cmd("ui open 1", 1.0)
    uart.cmd("press 1", 1.0)
    res, presses, lines = remote_py(MIGRATE_BODY % eff_words(nums), uart, timeout=600)
    if not res:
        print("\n".join(lines[-12:]))
        return 1
    print(json.dumps(res), "| holds", presses)
    st = {x[0]: x[1:] for x in res["steps"]}
    bad = []
    if res["protocol"] < 6:
        bad.append("protocol %d (APPEND needs 6)" % res["protocol"])
    if st.get("import") != [3, 1]:
        bad.append("import: expected 3 added with 1 confirmation, got %s" % st.get("import"))
    if st.get("append to an older entry") != [wire_denied()] or st.get("append to another new entry") != [wire_denied()]:
        bad.append("APPEND outside the entry added last was not refused")
    if not res.get("note_ok"):
        bad.append("the long note did not come back from the backup")
    if res.get("keys") != ["migrate_check_ed25519", "migrate_check_rsa"] or not all(res.get("same", [])):
        bad.append("key files differ after the round trip: %s %s" % (res.get("keys"), res.get("same")))
    if not res.get("pub_same"):
        bad.append("RSA public key not the same")
    if res.get("browser", [None])[0] != "chrome":
        bad.append("browser export not readable")
    if res["count"][0] != res["count"][1]:
        bad.append("entry count %d -> %d" % tuple(res["count"]))
    for b in bad:
        print("FAIL", b)
    print("migration checks:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def wire_denied():
    return 4


def check_import(uart):
    """CSV import: three synthetic logins with ONE confirmation (IMPORT), then the grant is used up
    (the next new entry asks again), a change under a grant still asks, counts 0 and 251 refused;
    the entries are deleted again."""
    uart.cmd("ui open 1", 1.0)
    uart.cmd("press 1", 1.0)
    res, presses, lines = remote_py(IMPORT_BODY, uart, timeout=240)
    if not res:
        print("\n".join(lines[-10:]))
        return 1
    print("steps:", json.dumps(res["steps"]), "| titles", json.dumps(res["titles"]), "| holds", presses,
          "| audit", json.dumps(res["audit"]))
    st = {x[0]: x[1:] for x in res["steps"]}
    bad = []
    if st["import"] != ["chrome", 3, 1]:
        bad.append("import: expected 3 added with 1 confirmation, got %s" % st["import"])
    if st["after grant"] != [7]:
        bad.append("a new entry after the grant was not confirmed")
    if st["change under grant"] != [7]:
        bad.append("a change under a grant was not confirmed")
    if st["bad count"] != [5, 5]:
        bad.append("import counts 0 / 251 not refused: %s" % st["bad count"])
    if res["titles"] != ["Import check 1", "Import check 2", "Import check 3"]:
        bad.append("entries not stored")
    if res["count"][0] != res["count"][1]:
        bad.append("entry count %d -> %d" % tuple(res["count"]))
    if "import" not in res["audit"]:
        bad.append("no import record in the audit log")
    for b in bad:
        print("FAIL", b)
    print("import checks:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def sandbox_calls(uart):
    for ln in uart.cmd("mpu", 0.8).splitlines():
        if "sandbox" in ln and "calls" in ln:
            digits = [w for w in ln.replace(",", " ").split() if w.isdigit()]
            if digits:
                return int(digits[-1])
    return None


def check_enroll(uart):
    """DevHub's 2FA settings page shows an otpauth QR -> enroll -> device asks -> new TOTP entry
    bound to devhub.localhost -> deleted again (the demo vault stays as it was)."""
    subprocess.run([os.path.join(ROOT, "host", "tools", "uconsole.sh"), "firefox",
                    "http://devhub.localhost:8800/settings/2fa"], capture_output=True, timeout=60,
                   stdin=subprocess.DEVNULL)
    time.sleep(5.0)
    res, presses, lines = remote_py(ENROLL_BODY, uart, desk=True, timeout=150)
    print("enroll:", json.dumps(res), "| holds", presses)
    if not res:
        print("\n".join(lines[-8:]))
        return 1
    ok = res.get("status") in ("stored", "done", "ok") and len(res.get("new") or []) == 1
    for eid, etype, flags, title in res.get("new") or []:
        dres, dpress, dl = remote_py(DELETE_BODY % eid, uart, timeout=90)
        print("delete #%d (%s): %s | holds %d" % (eid, title, json.dumps(dres), dpress))
        ok = ok and bool(dres and dres.get("gone"))
    print("QR enrolment:", "ok" if ok else "FAIL")
    return 0 if ok else 1


def check_gate(uart):
    """inkvaultd's gate follows the device: locked -> 'locked' (vault/fills refused), unlocked -> 'ok';
    pin_off reported on the debug build. Starts inkvaultd from this tree when it is not running (not the systemd
    unit, which may run an older checkout) and stops it again afterwards, so the check also runs unattended."""
    bad = []
    started = None
    if not board.daemon_status():
        print("inkvaultd not running: starting it from this tree for this check")
        started = board.app_start()
        if not board.daemon_status():
            print("FAIL inkvaultd did not start (/tmp/iv_app_test.log)")
            board.app_stop(started)
            return 1
    try:
        return _gate_steps(uart, bad)
    finally:
        board.app_stop(started)


def _gate_steps(uart, bad):
    for step in ("unlocked", "locked", "unlocked again"):
        if step == "locked":
            lock(uart)
        elif step == "unlocked again":
            unlock(uart)
        time.sleep(6.0)
        g = board.daemon_status().get("gate") or {}
        print("%-15s gate %s" % (step, json.dumps({k: g.get(k) for k in ("state", "ok", "pin_off", "pin_off_source",
                                                                         "verified_by")})))
        want = "locked" if step == "locked" else "ok"
        if g.get("state") != want:
            bad.append("%s: gate %s, expected %s" % (step, g.get("state"), want))
    for b in bad:
        print("FAIL", b)
    print("app gate:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


SECURE_PAIR = r'''
import subprocess, time
r = {}
i = dev.info()
r["before"] = [i.get("paired"), i.get("secure_required")]
def sas(code):
    print("@@SAS " + code, flush=True)
    print("@@PENDING", flush=True)
r["pair"] = dev.pair(show_sas=sas)
i = dev.info()
r["after"] = [i.get("paired"), i.get("secure_required")]
dev.session()                                      # vault access: B4 once (inside the encrypted link)
r["entries"] = len(dev.entries())
plan = json.load(open("inkvault_agent/link/examples/login_devhub.json"))
v = json.load(open("demo_vault.json"))
e = next(x for x in v.get("entries", v) if x["title"] == "DevHub")
want = e["user"] + "\t" + e["password"] + "\n"
cap = subprocess.Popen([sys.executable, "-u", "../firmware/tools/hid_capture.py", "--idle", "8",
                        "--wait-device", "3"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
time.sleep(1.5)
fs = dev.fill_begin(plan)
with fs:
    for n, t in enumerate(fs.types):
        if t:
            fs.type_field(n)
got = cap.communicate(timeout=60)[0]
r["fill"] = {"entry": fs.entry_title, "typed_ok": got == want, "typed_len": len(got), "want_len": len(want)}
print("@@RESULT " + json.dumps(r))
'''

SECURE_RESUME = r'''
r = {}
i = dev.info()
r["flags"] = [i.get("paired"), i.get("secure_required")]
try:
    r["resumed"] = dev.resume()                    # stored pair key: no code, nothing to confirm
    i = dev.info()
    r["after"] = [i.get("paired"), i.get("secure_required")]
    if r["resumed"] and WITH_SESSION:
        dev.session()
        r["entries"] = len(dev.entries())
except Exception as e:
    r["resumed"] = [type(e).__name__, getattr(e, "status", None), str(e)]
from inkvault_agent.link.pairstore import PairStore
r["key_kept"] = PairStore().get(i["uid"]) is not None
print("@@RESULT " + json.dumps(r))
'''

SECURE_PLAIN = r'''
r = {}
i = dev.info()
r["flags"] = [i.get("paired"), i.get("secure_required")]
for name, call in (("entries", lambda: dev.entries()),
                   ("fill", lambda: dev.fill_begin(json.load(open("inkvault_agent/link/examples/login_devhub.json"))))):
    try:
        call()
        r[name] = "allowed"
    except Exception as e:
        r[name] = [type(e).__name__, getattr(e, "status", None), str(e)]
print("@@RESULT " + json.dumps(r))
'''

SECURE_REFUSE = r'''
r = {}
try:
    r["pair"] = dev.pair(show_sas=lambda c: print("@@PENDING", flush=True))
except Exception as e:
    r["pair"] = [type(e).__name__, getattr(e, "status", None), str(e)]
print("@@RESULT " + json.dumps(r))
'''


HW_STORE, HW_OTHER = "/tmp/inkvault_hw_pairs.json", "/tmp/inkvault_hw_other.json"


def check_secure(uart, shot=None):
    """Vault unlocked on the entry list, IV_PIN set: the device forgets its paired computers first.
    Pair (the code on the e-paper, B4), then the vault and a fill inside the encrypted link (keys
    captured on this host, values never printed). A new connection resumes with the stored pair key
    without a code (v5); a computer without a key is refused (status 17); locked -> 8, after the
    unlock it resumes again; B1 refuses a pairing; after "pair forget" the stored key is useless and
    dropped. The pair keys of this check live in /tmp files, never in the user's store."""
    bad = []
    ensure_unlocked(uart)
    uart.cmd("pair forget", 1.5)

    def run(body, approve=True, store=HW_STORE, session=False):
        code = PRELUDE + ("WITH_SESSION = %r\n" % session) + body + "\ndev.close()\n"
        cmd = "cd $HOME/%s/host && INKVAULT_PAIR_STORE=%s python3 -u -c %s" % (PI, store, shlex.quote(code))
        p = subprocess.Popen(SSH + [cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        lines = []
        for ln in p.stdout:
            ln = ln.rstrip("\n")
            if ln.startswith("@@SAS "):
                print("host code      %s" % ln[6:])
                if shot:                                   # the same code must be on the e-paper
                    time.sleep(2.5)
                    uart.s.close()
                    subprocess.run([sys.executable, os.path.join(ROOT, "firmware", "tools", "fb_png.py"), shot],
                                   capture_output=True, timeout=120, cwd=os.path.join(ROOT, "firmware", "tools"))
                    uart.s.open()
                    print("e-paper        %s" % shot)
            elif ln.startswith("@@PENDING"):
                time.sleep(1.5)
                if approve:              # the pairing is kernel-checked: hold only once the kernel's band is up
                    _wait_band(uart)
                uart.cmd("long 4" if approve else "press 1", 1.6)
            else:
                lines.append(ln)
        p.wait()
        res = next((json.loads(x[9:]) for x in reversed(lines) if x.startswith("@@RESULT ")), None)
        if res is None:
            print("\n".join(lines[-8:]))
        return res or {}

    subprocess.run(SSH + ["rm -f %s %s" % (HW_STORE, HW_OTHER)], timeout=30)
    r = run(SECURE_PAIR)
    print("pairing        %s" % json.dumps(r))
    if r.get("before") != [False, False]:
        bad.append("before pairing: paired/secure_required %s, expected [false, false] (fresh boot)" % r.get("before"))
    if r.get("pair") is not True or r.get("after") != [True, True]:
        bad.append("pairing failed: %s, after %s" % (r.get("pair"), r.get("after")))
    if not r.get("entries"):
        bad.append("no entries over the encrypted link")
    if not (r.get("fill") or {}).get("typed_ok"):
        bad.append("encrypted fill typed something else: %s" % r.get("fill"))
    time.sleep(2.0)
    r = run(SECURE_RESUME, session=True)
    print("resume         %s" % json.dumps(r))
    if r.get("flags") != [False, True] or r.get("resumed") is not True or r.get("after") != [True, True]:
        bad.append("resume with the stored key: %s" % r)
    if not r.get("entries"):
        bad.append("no entries after the resume")
    time.sleep(2.0)
    r = run(SECURE_PLAIN, store=HW_OTHER)
    print("plain after    %s" % json.dumps(r))
    if r.get("flags") != [False, True]:
        bad.append("new plain connection: paired/secure_required %s, expected [false, true]" % r.get("flags"))
    for k in ("entries", "fill"):
        if not (isinstance(r.get(k), list) and r[k][1] == 17):
            bad.append("plain %s after pairing: %s, expected status 17 (not paired)" % (k, r.get(k)))
    time.sleep(2.0)
    lock(uart)
    r = run(SECURE_RESUME)
    print("resume locked  %s" % json.dumps(r))
    if not (isinstance(r.get("resumed"), list) and r["resumed"][1] == 8) or not r.get("key_kept"):
        bad.append("resume while locked: %s, expected status 8 and the key kept" % r)
    proof = 'print("@@RESULT " + json.dumps({"check": dev.check_device(), "unlocked": dev.info()["unlocked"]}))'
    r = run(proof)                                         # still locked: the device proves itself before the PIN
    print("proof locked   %s" % json.dumps(r))
    if (r.get("check") or {}).get("state") != "verified" or r.get("unlocked") is not False:
        bad.append("device proof while locked: %s, expected verified (key learned at pairing)" % r)
    r = run(proof, store=HW_OTHER)
    print("proof other    %s" % json.dumps(r))
    if (r.get("check") or {}).get("state") != "unknown":
        bad.append("device proof from an unpaired computer: %s, expected unknown" % r)
    unlock(uart)
    uart.cmd("ui open 1", 1.0)
    r = run(SECURE_RESUME)
    print("resume unlock  %s" % json.dumps(r))
    if r.get("resumed") is not True:
        bad.append("resume after the unlock: %s" % r)
    time.sleep(2.0)
    r = run(SECURE_REFUSE, approve=False, store=HW_OTHER)
    print("B1 refuses     %s" % json.dumps(r))
    if not (isinstance(r.get("pair"), list) and r["pair"][1] == 4):
        bad.append("pairing with B1: %s, expected refused (status 4)" % r.get("pair"))
    time.sleep(2.0)
    out = uart.cmd("pair forget", 1.5)
    print("pair forget    %s" % " | ".join(x.strip() for x in out.splitlines() if x.strip())[:160])
    r = run(SECURE_RESUME)
    print("after forget   %s" % json.dumps(r))
    if r.get("resumed") is not False or r.get("key_kept"):
        bad.append("resume after forget: %s, expected false and the key dropped" % r)
    # A pairing in this boot keeps the plain link refused until the next start (by design): reset, so the checks
    # after this one find the fresh-boot state they expect.
    rr = subprocess.run(["firmware/tools/build_flash.sh", "reset"], cwd=ROOT, capture_output=True, text=True,
                        timeout=300, env=dict(os.environ, BUILD_DIR="/tmp/ivhil_dev", GAMES="ON"))
    if rr.returncode != 0:
        bad.append("reset after the check failed: %s" % rr.stderr.strip()[-120:])
    time.sleep(3.0)
    ensure_unlocked(uart)
    for b in bad:
        print("FAIL", b)
    print("encrypted link:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_pwcheck(uart):
    """Password check (`vault check`, menu "password check"): two synthetic entries with the same
    password form a group, a well-known short one is weak; the entries are deleted again."""
    import re
    added = []
    for title, user, pw in (("PwCheck-A", "alice", "Synthetic-Same-2026!"),
                            ("PwCheck-B", "bob", "Synthetic-Same-2026!"),
                            ("PwCheck-C", "carol", "letmein1")):
        m = re.search(r"entry add: ok, id (\d+)", uart.cmd("entry add %s %s %s" % (title, user, pw), 1.0))
        if not m:
            print("entry add failed (vault locked?)")
            return 1
        added.append(int(m.group(1)))
    out = uart.cmd("vault check", 2.0)
    for i in added:
        uart.cmd("entry del %d" % i, 0.8)
    rows = {int(m.group(1)): (m.group(2), m.group(3).strip())
            for m in re.finditer(r"^[ \t]+#(\d+)[ \t]+(same \S|weak)[ \t]+\S+[ \t]*(.*)$", out, re.M)}
    head = re.search(r"vault check: (\d+) passwords, (\d+) reused \((\d+) groups\), (\d+) weak(?:, \d+ old)? \((\d+) ms\)", out)
    print(head.group(0) if head else out[-400:])
    a, b, c = added
    bad = []
    if not head:
        bad.append("no summary line")
    if a not in rows or b not in rows or rows[a][0] != rows[b][0] or not rows[a][0].startswith("same"):
        bad.append("the two equal passwords are not one group: %s" % {k: rows.get(k) for k in (a, b)})
    if rows.get(c, ("", ""))[0] != "weak" or "common" not in rows.get(c, ("", ""))[1]:
        bad.append("letmein1 not reported as a common password: %s" % (rows.get(c),))
    if "Synthetic-Same" in out or "letmein" in out:
        bad.append("a password reached the console")
    print("password check:", "ok" if not bad else "; ".join(bad))
    return 1 if bad else 0


def check_pwage(uart):
    """Password age: a new password is stamped with the device time (GET tag 15, never sent by a computer);
    400 days later (`time set`) `vault check` lists it as old; the clock and the vault are put back."""
    import json
    import re
    ensure_unlocked(uart)
    m = re.search(r"unix (\d+)", uart.cmd("time", 0.6))
    if not m:
        print("password age: the clock is not set")
        return 1
    t0, h0 = int(m.group(1)), time.time()
    m = re.search(r"entry add: ok, id (\d+)", uart.cmd("entry add PwAge-Check ageuser Synthetic-Age-Pass-91!", 1.0))
    if not m:
        print("entry add failed (vault locked?)")
        return 1
    eid, bad = int(m.group(1)), []
    try:
        body = ('import json\ndev.session()\n'
                'print("@@RESULT " + json.dumps({k: v.hex() for k, v in dev.get(%d)[2].items()}))' % eid)
        fields, _, lines = remote_py(body, uart)
        raw = (fields or {}).get("15") if isinstance(fields, dict) else None
        stamp = int.from_bytes(bytes.fromhex(raw), "little") if raw else None
        print("stamp", stamp, "device time", t0)
        if stamp is None or abs(stamp - t0) > 120:
            bad.append("GET: changed date %s, device time %d" % (stamp, t0))
        out = uart.cmd("vault check", 2.0)
        if re.search(r"#%d\s+old" % eid, out):
            bad.append("a new password is listed as old")
        uart.cmd("time set %d" % (t0 + 400 * 86400), 0.6)
        out = uart.cmd("vault check", 2.0)
        head = re.search(r"vault check: .* (\d+) old", out)
        print(head.group(0) if head else out[-300:])
        if not re.search(r"#%d\s+old\s+PwAge-Check\s+over a year old" % eid, out):
            bad.append("400 days later the password is not listed as old")
        if "Synthetic-Age" in out:
            bad.append("a password reached the console")
    finally:
        uart.cmd("time set %d" % (t0 + int(time.time() - h0)), 0.6)
        out = uart.cmd("entry del %d" % eid, 1.5)
        if "ok" not in out:
            bad.append("entry del %d: %s" % (eid, out.strip()[-60:]))
    m = re.search(r"unix (\d+)", uart.cmd("time", 0.6))
    if not m or abs(int(m.group(1)) - (t0 + int(time.time() - h0))) > 5:
        bad.append("the clock was not put back")
    for x in bad:
        print("FAIL", x)
    print("password age:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def _fw_state(uart):
    import re
    out = uart.cmd("firewall state", 0.8)
    m = re.search(r"firewall: (\w+), score (\d+), wave (\d+), lives (\d+), enemies (\d+), cannon (\d+), step (\d+)", out)
    if not m:
        return None, out
    keys = ("state", "score", "wave", "lives", "enemies", "cannon", "step")
    st = {k: (v if k == "state" else int(v)) for k, v in zip(keys, m.groups())}
    st["paused"] = "PAUSED" in out
    st["grid"] = [ln.strip()[1:-1] for ln in out.splitlines() if ln.strip().startswith("|")]
    return st, out


def _df_state(uart):
    import re
    out = uart.cmd("defrag state", 0.8)
    m = re.search(r"defrag: (\w+), score (\d+), level (\d+), balls (\d+), blocks (\d+), head (\d+), "
                  r"ball (-?\d+) (-?\d+) (\w+), step (\d+)", out)
    if not m:
        return None, out
    keys = ("state", "score", "level", "balls", "blocks", "head", "bx", "by", "ball", "step")
    st = {k: (v if k in ("state", "ball") else int(v)) for k, v in zip(keys, m.groups())}
    st["paused"] = "PAUSED" in out
    st["grid"] = [ln.strip()[1:-1] for ln in out.splitlines() if ln.strip().startswith("|")]
    return st, out


def _check_defrag(uart):
    """defrag: start state, the head moves with the resting ball, launch, steps on its own, pause,
    B2+B3 quits."""
    bad = []
    uart.cmd("defrag start", 2.0)
    st, raw = _df_state(uart)
    if not st or st["state"] != "running":
        return ["defrag did not start: %s" % raw[-200:]]
    print("defrag     ", {k: st[k] for k in ("score", "level", "balls", "blocks", "head", "ball")})
    if (st["blocks"], st["balls"], st["ball"], len(st["grid"])) != (24, 3, "resting", 24):
        bad.append("defrag start state %s" % {k: st[k] for k in ("blocks", "balls", "ball")})
    h0, s0 = st["head"], st["step"]
    uart.cmd("press 2", 1.3)
    st, _ = _df_state(uart)
    if st["head"] != h0 - 2 or st["bx"] != st["head"] + 1:
        bad.append("defrag LEFT: head %d -> %d, ball x %d" % (h0, st["head"], st["bx"]))
    time.sleep(2.0)
    st, _ = _df_state(uart)
    if st["step"] != s0 or st["ball"] != "resting":
        bad.append("defrag: a resting ball moved before the launch")
    uart.cmd("press 4", 0.3)
    time.sleep(3.0)
    st, _ = _df_state(uart)
    if st["ball"] != "moving" or st["by"] >= 22 or st["step"] <= s0:
        bad.append("defrag LAUNCH: ball %s at row %d, steps %d" % (st["ball"], st["by"], st["step"]))
    uart.cmd("press 1", 2.0)
    p1, _ = _df_state(uart)
    time.sleep(2.5)
    p2, _ = _df_state(uart)
    if not p1["paused"] or p2["step"] != p1["step"]:
        bad.append("defrag PAUSE: paused %s, steps %d -> %d" % (p1["paused"], p1["step"], p2["step"]))
    uart.cmd("press 1", 1.5)
    uart.cmd("chord 2 3", 2.0)
    st, _ = _df_state(uart)
    if st["state"] != "off" or ui_screen(uart) != "menu":
        bad.append("defrag B2+B3: game %s, screen %s" % (st["state"], ui_screen(uart)))
    return bad


def _worm_state(uart):
    import re
    out = uart.cmd("worm state", 0.8)
    m = re.search(r"worm: (\w+), score (\d+), length (\d+), head (-?\d+) (-?\d+), heading (\w+), step (\d+)", out)
    if not m:
        return None, out
    keys = ("state", "score", "length", "hx", "hy", "heading", "step")
    st = {k: (v if k in ("state", "heading") else int(v)) for k, v in zip(keys, m.groups())}
    st["paused"] = "PAUSED" in out
    st["over"] = "GAME OVER" in out
    st["grid"] = [ln.strip()[1:-1] for ln in out.splitlines() if ln.strip().startswith("|")]
    return st, out


def _check_worm(uart):
    """worm: start state, B2 turns left at once, B3 back up, it crawls on its own, pause, B2+B3 quits.
    The worm starts at column 7, row 18 heading up, so these few steps stay far from the edges."""
    bad = []
    uart.cmd("worm start", 2.0)
    st, raw = _worm_state(uart)
    if not st or st["state"] != "running":
        return ["worm did not start: %s" % raw[-200:]]
    print("worm       ", {k: st[k] for k in ("score", "length", "hx", "hy", "heading", "step")})
    if (st["length"], st["hx"], st["heading"], len(st["grid"]), st["over"]) != (3, 7, "up", 24, False):
        bad.append("worm start state %s" % {k: st[k] for k in ("length", "hx", "heading", "over")})
    s0 = st["step"]
    uart.cmd("press 2", 1.3)
    st, _ = _worm_state(uart)
    if st["heading"] != "left":
        bad.append("worm LEFT: heading %s" % st["heading"])
    uart.cmd("press 3", 1.3)
    time.sleep(1.0)                                    # a turn pressed between two steps may wait for one
    st, _ = _worm_state(uart)
    if st["heading"] != "up" or st["step"] <= s0 or st["hx"] >= 7 or st["hy"] >= 18 or st["over"]:
        bad.append("worm RIGHT: heading %s, head %d %d, steps %d -> %d%s"
                   % (st["heading"], st["hx"], st["hy"], s0, st["step"], ", game over" if st["over"] else ""))
    time.sleep(2.0)
    st2, _ = _worm_state(uart)
    if st2["step"] <= st["step"] or st2["hy"] >= st["hy"]:
        bad.append("worm does not crawl on its own: steps %d -> %d, row %d -> %d"
                   % (st["step"], st2["step"], st["hy"], st2["hy"]))
    uart.cmd("press 1", 2.0)
    p1, _ = _worm_state(uart)
    time.sleep(2.5)
    p2, _ = _worm_state(uart)
    if not p1["paused"] or p2["step"] != p1["step"]:
        bad.append("worm PAUSE: paused %s, steps %d -> %d" % (p1["paused"], p1["step"], p2["step"]))
    uart.cmd("press 1", 1.5)
    uart.cmd("chord 2 3", 2.0)
    st, _ = _worm_state(uart)
    if st["state"] != "off" or ui_screen(uart) != "menu":
        bad.append("worm B2+B3: game %s, screen %s" % (st["state"], ui_screen(uart)))
    return bad


_PK_K = {"K": 1, "M": 1024, "G": 1024 * 1024}


def _packer_state(uart):
    out = uart.cmd("packer state", 0.8)
    m = re.search(r"packer: (\w+), score (\d+), moves (\d+), top (\S+), free (\d+)", out)
    if not m:
        return None, out
    st = {"state": m.group(1), "score": int(m.group(2)), "moves": int(m.group(3)), "top": m.group(4),
          "free": int(m.group(5)), "over": "GAME OVER" in out}
    st["grid"] = [ln.strip()[1:-1].split() for ln in out.splitlines() if ln.strip().startswith("|")]
    st["sum"] = sum(int(c[:-1]) * _PK_K[c[-1]] for row in st["grid"] for c in row if c != ".")
    return st, out


def _check_packer(uart):
    """packer: start state (two 1K / 2K blocks on a 4 x 4 grid), pushes with B1 up, B4 down, B2 left, B3 right,
    a new block after every push that moved something (the size sum grows by 1K or 2K per push), B2+B3 quits."""
    bad = []
    uart.cmd("packer start", 2.0)
    st, raw = _packer_state(uart)
    if not st or st["state"] != "running":
        return ["packer did not start: %s" % raw[-200:]]
    print("packer     ", {k: st[k] for k in ("score", "moves", "top", "free", "sum")})
    blocks = sum(c != "." for row in st["grid"] for c in row)
    if (len(st["grid"]), blocks, st["free"], st["moves"], st["score"], st["over"]) != (4, 2, 14, 0, 0, False) \
            or any(len(row) != 4 for row in st["grid"]) or not 2 <= st["sum"] <= 4:
        bad.append("packer start state %s" % {k: st[k] for k in ("moves", "score", "free", "sum", "grid")})
    sum0, moves0 = st["sum"], st["moves"]
    for b in (3, 2, 1, 4, 3, 2):                       # right, left, up, down, right, left
        uart.cmd("press %d" % b, 1.3)
    st, raw = _packer_state(uart)
    if not st:
        return bad + ["packer state after the pushes: %s" % raw[-200:]]
    pushes = st["moves"] - moves0
    if st["state"] != "running" or pushes < 1:
        bad.append("packer pushes: %d moves, game %s" % (pushes, st["state"]))
    elif not pushes <= st["sum"] - sum0 <= 2 * pushes or st["free"] != 16 - sum(c != "." for row in st["grid"] for c in row):
        bad.append("packer: %d pushes, size sum %d -> %d K, free %d" % (pushes, sum0, st["sum"], st["free"]))
    print("packer     ", {k: st[k] for k in ("score", "moves", "top", "free", "sum")})
    uart.cmd("chord 2 3", 2.0)
    st, _ = _packer_state(uart)
    if st["state"] != "off" or ui_screen(uart) != "menu":
        bad.append("packer B2+B3: game %s, screen %s" % (st["state"], ui_screen(uart)))
    return bad


def check_games(uart):
    """Games build (GAMES=ON): firewall moves, fires, steps on its own, pauses, quits with B2+B3, ends on a
    lock; the falling-blocks game starts and quits; defrag launches, steps, pauses and quits; worm turns, crawls,
    pauses and quits; packer pushes blocks and quits. Skipped on a build without games."""
    if "unknown" in uart.cmd("firewall state", 0.8).lower():
        print("games: not in this build (GAMES=OFF) - skipped")
        return 0
    ensure_unlocked(uart)
    bad = []
    if ui_screen(uart) not in ("list", "menu"):
        uart.cmd("press 3", 1.5)                       # most screens: B3 goes back towards the list
    uart.cmd("firewall start", 2.0)
    st, raw = _fw_state(uart)
    if not st or st["state"] != "running":
        print("firewall did not start:", raw[-300:])
        return 1
    print("start      ", {k: st[k] for k in ("score", "wave", "lives", "enemies", "cannon", "step")})
    if st["enemies"] != 24 or st["lives"] != 3 or len(st["grid"]) != 24:
        bad.append("start state %s" % {k: st[k] for k in ("enemies", "lives")})
    c0 = st["cannon"]
    uart.cmd("press 2", 1.3)
    uart.cmd("press 2", 1.3)
    st, _ = _fw_state(uart)
    if st["cannon"] != c0 - 2:
        bad.append("LEFT twice: cannon %d -> %d" % (c0, st["cannon"]))
    uart.cmd("press 3", 1.3)
    st, _ = _fw_state(uart)
    if st["cannon"] != c0 - 1:
        bad.append("RIGHT: cannon %d" % st["cannon"])
    # fire from a column without a wall brick and watch the shot or a hit
    while st["cannon"] > 0:
        uart.cmd("press 2", 1.1)
        st, _ = _fw_state(uart)
    s0 = st["step"]
    uart.cmd("press 4", 0.3)
    st, _ = _fw_state(uart)
    shot = any(row[0] == "|" for row in st["grid"]) or st["step"] > s0
    if not shot:
        bad.append("FIRE: no shot in column 0")
    time.sleep(4.0)
    st2, _ = _fw_state(uart)
    if st2["step"] <= st["step"]:
        bad.append("the game does not step on its own (%d -> %d)" % (st["step"], st2["step"]))
    uart.cmd("press 1", 2.0)                           # pause
    p1, _ = _fw_state(uart)
    time.sleep(3.0)
    p2, _ = _fw_state(uart)
    if not p1["paused"] or p2["step"] != p1["step"]:
        bad.append("PAUSE: paused %s, steps %d -> %d" % (p1["paused"], p1["step"], p2["step"]))
    uart.cmd("press 1", 1.5)
    uart.cmd("chord 2 3", 2.0)                         # quit
    st, _ = _fw_state(uart)
    scr = ui_screen(uart)
    if st["state"] != "off" or scr != "menu":
        bad.append("B2+B3: game %s, screen %s" % (st["state"], scr))
    # a lock ends a running game
    uart.cmd("firewall start", 2.0)
    lock(uart)
    time.sleep(1.5)
    st, _ = _fw_state(uart)
    if st["state"] != "off" or ui_screen(uart) != "lock":
        bad.append("lock during the game: game %s, screen %s" % (st["state"], ui_screen(uart)))
    unlock(uart)
    out = uart.cmd("stack start", 2.0) + uart.cmd("stack state", 0.8)
    if "stack: running" not in out:
        bad.append("stack did not start")
    out = uart.cmd("stack quit", 1.5)
    if "stack: off" not in out or ui_screen(uart) != "menu":
        bad.append("stack quit")
    bad += _check_defrag(uart)
    bad += _check_worm(uart)
    bad += _check_packer(uart)
    for b in bad:
        print("FAIL", b)
    print("games:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def _ui_list(uart):
    import re
    out = uart.cmd("ui list", 1.5)
    head = re.search(r"ui list: (\d+) entries, order (\S+), selected row (\d+)", out)
    rows = [(int(m.group(2)), m.group(3)) for m in re.finditer(r"^\s+\d+ (?:([* ]) )?#(\d+)\s+(.*?)\s*$", out, re.M)]
    pinned = {int(m.group(1)) for m in re.finditer(r"^\s+\d+ \* #(\d+)", out, re.M)}
    _ui_list.pinned = pinned
    return head, rows


def check_order(uart):
    """List order setting: `ui order az` sorts the list A-Z (case ignored, equal titles by id), the
    selection stays on its entry, hold B3 jumps to the next initial; `ui order added` restores the
    stored order. Leaves the setting as it found it."""
    ensure_unlocked(uart)
    head, rows = _ui_list(uart)
    if not head:
        print("ui list failed (old firmware?)")
        return 1
    before = head.group(2)
    bad = []
    uart.cmd("ui order added", 1.0)
    _, added = _ui_list(uart)
    pinned = _ui_list.pinned                           # pinned entries come first in either order
    if [i for i, _ in added] != sorted((i for i, _ in added), key=lambda i: (i not in pinned, i)):
        bad.append("added order is not pinned first, then by entry number")
    uart.cmd("ui open %d" % added[len(added) // 2][0], 1.5)
    uart.cmd("press 1", 1.5)                           # BACK to the list, that entry selected
    _, _ = _ui_list(uart)
    sel_id = added[len(added) // 2][0]
    uart.cmd("ui order az", 1.5)
    head, az = _ui_list(uart)
    key = [(i not in pinned, t.lower(), i) for i, t in az]
    if key != sorted(key):
        bad.append("A-Z order wrong: %s" % [t for _, t in az][:8])
    if sorted(az) != sorted(added):
        bad.append("A-Z list does not hold the same entries")
    sel_row = int(head.group(3)) - 1
    if az[sel_row][0] != sel_id:
        bad.append("selection did not follow entry #%d (row %d is #%d)" % (sel_id, sel_row + 1, az[sel_row][0]))
    # letter jump: hold B3 -> first row of the next initial
    if ui_screen(uart) == "list":
        cur = az[sel_row][1][:1].lower()
        initials = sorted({t[:1].lower() for _, t in az})
        nxt = next((c for c in initials if c > cur), initials[0])
        uart.cmd("long 3", 2.0)
        head2, _ = _ui_list(uart)
        row = int(head2.group(3)) - 1
        cand = [r for r, (i, t) in enumerate(az) if t[:1].lower() == nxt]
        want = next((r for r in cand if az[r][0] not in pinned), cand[0])
        if row != want:
            bad.append("hold B3 went to row %d (%r), expected row %d (%r)" % (row + 1, az[row][1], want + 1, az[want][1]))
    else:
        bad.append("not on the list after BACK (screen %s)" % ui_screen(uart))
    print("A-Z:", ", ".join(t for _, t in az[:6]), "...")
    uart.cmd("ui order %s" % ("az" if before == "A-Z" else "added"), 1.0)
    for b in bad:
        print("FAIL", b)
    print("list order:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_settings(uart):
    """Device settings over the link: SETTINGS_GET carries list order and theme; SETTINGS_SET changes each one
    after a hold of B4 on the device (and a refusal with B1 keeps it); restores what it found."""
    ensure_unlocked(uart)
    res, _, lines = remote_py('import json\nprint("@@RESULT " + json.dumps(dev.settings()))', uart)
    if not res or "theme" not in res:
        print("settings read failed:", (lines or [""])[-3:])
        return 1
    print("settings   ", res)
    bad = []
    t0, o0 = res["theme"], res["list_order"]
    t1, o1 = ("light" if t0 == "dark" else "dark"), ("added" if o0 == "az" else "az")
    body = ('import json\nr = {}\nr["theme"] = dev.set_setting("theme", %r)["theme"]\n'
            'r["list_order"] = dev.set_setting("list_order", %r)["list_order"]\nprint("@@RESULT " + json.dumps(r))')
    res, presses, lines = remote_py(body % (t1, o1), uart)
    if res != {"theme": t1, "list_order": o1} or presses != 2:
        bad.append("set: %s after %d confirmations" % (res, presses))
    st = uart.cmd("ui", 0.8)
    if ("theme %s" % t1) not in st or ("list order %s" % ("A-Z" if o1 == "az" else "added")) not in st:
        bad.append("console disagrees: %s" % st.strip().splitlines()[-1:])
    body = ('import json\ntry:\n    dev.set_setting("theme", %r)\n    print("@@RESULT " + json.dumps("changed"))\n'
            'except Exception as e:\n    print("@@RESULT " + json.dumps(str(e)))')
    res, _, _ = remote_py(body % t0, uart, approve=False)
    if res == "changed" or ("theme %s" % t1) not in uart.cmd("ui", 0.8):
        bad.append("a refused change was applied: %s" % res)
    body = ('import json\ndev.set_setting("theme", %r)\ndev.set_setting("list_order", %r)\n'
            'print("@@RESULT " + json.dumps(dev.settings()))')
    res, _, _ = remote_py(body % (t0, o0), uart)
    if not res or res.get("theme") != t0 or res.get("list_order") != o0:
        bad.append("restore: %s" % res)
    for b in bad:
        print("FAIL", b)
    print("settings over the link:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_pin(uart):
    """Pinned entries: `entry pin` puts two entries at the top of the list in both orders (A-Z among
    themselves), hold BACK on an open entry pins / unpins it, GET over the link reports the pin (field 14).
    Unpins everything it pinned and restores the list order."""
    ensure_unlocked(uart)
    head, rows = _ui_list(uart)
    if not head or len(rows) < 4:
        print("ui list failed (old firmware?)")
        return 1
    before = head.group(2)
    if _ui_list.pinned:
        print("entries are pinned already: %s; skipped" % sorted(_ui_list.pinned))
        return 0
    bad = []
    uart.cmd("ui order added", 1.0)
    _, added = _ui_list(uart)
    picked = []                                        # the last two entries that are not key records
    for i, _ in reversed(added):
        out = uart.cmd("entry pin %d on" % i, 1.5)
        if "cannot be pinned" in out:                  # the smart-card key: refused, the device keeps running
            continue
        if "entry pin: ok" not in out:
            bad.append("entry pin %d on: %s" % (i, out.strip().splitlines()[-1:]))
            continue
        picked.append(i)
        if len(picked) == 2:
            break
    if len(picked) < 2:
        print("not enough entries to pin")
        return 1
    a, b, c = picked[0], picked[1], added[len(added) // 2][0]
    if "screen boot" in uart.cmd("ui", 0.6):
        bad.append("the device restarted")
    _, rows = _ui_list(uart)
    if [i for i, _ in rows[:2]] != [b, a] or _ui_list.pinned != {a, b}:
        bad.append("added order: top rows %s, pinned %s (want #%d, #%d)" % (rows[:2], _ui_list.pinned, b, a))
    uart.cmd("ui order az", 1.5)
    _, rows = _ui_list(uart)
    top = sorted(((t.lower(), i) for i, t in rows if i in (a, b)))
    if [i for i, _ in rows[:2]] != [i for _, i in top]:
        bad.append("A-Z order: top rows %s" % rows[:2])
    # on the device: open an entry (one that opens on the entry screen, not 2FA), hold BACK -> pinned; again -> unpinned
    for k in range(len(added)):
        c = added[(len(added) // 2 + k) % len(added)][0]
        if c in (a, b):
            continue
        uart.cmd("ui open %d" % c, 2.0)
        if ui_screen(uart) == "entry":
            break
    uart.cmd("long 1", 2.0)
    time.sleep(2.0)
    _ui_list(uart)
    if c not in _ui_list.pinned:
        bad.append("hold BACK did not pin #%d (pinned %s)" % (c, sorted(_ui_list.pinned)))
    res, _, _ = remote_py('import json\ndev.session()\nprint("@@RESULT " + json.dumps({k: v.hex() for k, v in dev.get(%d)[2].items()}))' % c,
                          uart)
    if not res or res.get("14") != "01":
        bad.append("GET #%d does not report the pin: %s" % (c, res and sorted(res)))
    if ui_screen(uart) != "entry":
        uart.cmd("ui open %d" % c, 2.0)
    uart.cmd("long 1", 2.0)
    time.sleep(2.0)
    _ui_list(uart)
    if c in _ui_list.pinned:
        bad.append("hold BACK again did not unpin #%d" % c)
    for i in (a, b, c):
        uart.cmd("entry pin %d off" % i, 1.5)
    _ui_list(uart)
    if _ui_list.pinned:
        bad.append("still pinned at the end: %s" % sorted(_ui_list.pinned))
    uart.cmd("ui order %s" % ("az" if before == "A-Z" else "added"), 1.0)
    uart.cmd("press 1", 1.5)
    for x in bad:
        print("FAIL", x)
    print("pinned entries:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def _fb(uart, path, cmds=(), wait=0.5):
    """Frame buffer -> PNG (fb_png.py on the same UART: ours is closed meanwhile) -> PIL image."""
    from PIL import Image
    uart.s.close()
    try:
        args = [sys.executable, os.path.join(ROOT, "firmware", "tools", "fb_png.py"), path, "--wait", str(wait)]
        for c in cmds:
            args += ["--cmd", c]
        subprocess.run(args, capture_output=True, timeout=120, cwd=os.path.join(ROOT, "firmware", "tools"))
    finally:
        uart.s.open()
    return Image.open(path).convert("L")


def _check_long_note(uart):
    """A note longer than the screen (24 short lines): while SHOW stays held the pages turn every 4 s
    ("1/2", "2/2"); after the release the screen is back to the masked state."""
    note = "\\n".join("line %02d" % i for i in range(1, 25))          # 24 lines, 191 bytes
    body = ('import json\ndev.session()\neid = dev.put(0, 3, [(1, b"HIL long note"), (5, b"%s")])\n'
            'print("@@RESULT " + json.dumps(eid))' % note)
    eid, _, lines = remote_py(body, uart)
    if not isinstance(eid, int):
        return ["long note entry not added: %s" % lines[-3:]]
    bad = []
    try:
        uart.cmd("ui open %d" % eid, 2.5)
        tmp = "/tmp/ivhw_lnote_%s.png"
        before = _fb(uart, tmp % "before")
        p1 = _fb(uart, tmp % "page1", ["long 2 14000"], 2.0)
        time.sleep(max(0.0, 2.5))
        p2 = _fb(uart, tmp % "page2", [], 0.5)
        time.sleep(12.0)
        after = _fb(uart, tmp % "after")
        same = list(p1.getdata()) == list(p2.getdata())
        ink = lambda im: sum(1 for p in im.getdata() if p < 100)
        print("long note: dark pixels before %d, page A %d, page B %d, after %d, pages differ %s"
              % (ink(before), ink(p1), ink(p2), ink(after), not same))
        if ink(p1) < ink(before) + 300 or ink(p2) < ink(before) + 300:
            bad.append("long note: text missing while SHOW was held")
        if same:
            bad.append("long note: the page did not turn while SHOW was held")
        if list(after.getdata()) != list(before.getdata()):
            bad.append("long note: the screen after the release differs from before")
    finally:
        uart.cmd("press 1", 1.5)
        out = uart.cmd("entry del %d" % eid, 1.5)
        if "ok" not in out:
            bad.append("entry del %d: %s" % (eid, out.strip()[-60:]))
    return bad


def check_notes(uart):
    """Notes on the device: a synthetic note entry (link PUT, confirmed with B4) shows "hold SHOW to read";
    while B2 is held its text is on the screen, after the release the screen is back to the masked state;
    a note longer than the screen turns its pages while B2 stays held. The entries are deleted again."""
    ensure_unlocked(uart)
    body = ('import json\ndev.session()\neid = dev.put(0, 3, [(1, b"HIL note"), (5, b"first line\\n'
            'the second line is long enough to wrap twice on the e-paper")])\nprint("@@RESULT " + json.dumps(eid))')
    eid, _, lines = remote_py(body, uart)
    if not isinstance(eid, int):
        print("note entry not added:", lines[-3:])
        return 1
    bad = []
    try:
        uart.cmd("ui open %d" % eid, 2.5)
        if ui_screen(uart) != "entry":
            bad.append("the note opens on screen %s" % ui_screen(uart))
        tmp = "/tmp/ivhw_note_%s.png"
        before = _fb(uart, tmp % "before")
        held = _fb(uart, tmp % "held", ["long 2 9000"], 4.0)
        time.sleep(9.0)
        after = _fb(uart, tmp % "after")
        ink = lambda im: sum(1 for p in im.getdata() if p < 100)
        print("dark pixels: before %d, while held %d, after %d" % (ink(before), ink(held), ink(after)))
        if ink(held) < ink(before) + 300:
            bad.append("the note text did not appear while SHOW was held")
        if list(after.getdata()) != list(before.getdata()):
            bad.append("the screen after the release differs from before (note left on the screen?)")
        # another key while SHOW is held: the secret goes, and the key does nothing else (BACK, QR, TYPE)
        for key, name in (("over 2 1", "BACK"), ("over 2 1 1200", "hold BACK"), ("over 2 3", "QR"),
                          ("over 2 4", "TYPE")):
            uart.cmd(key, 0.5)                  # hold SHOW; 1.5 s later the other key on top; SHOW 2 s more
            time.sleep(6.5)
            scr = ui_screen(uart)
            again = _fb(uart, tmp % "again")
            print("SHOW + %-9s -> screen %s" % (name, scr))
            if scr != "entry":
                bad.append("SHOW + %s left the entry screen (%s)" % (name, scr))
                uart.cmd("ui open %d" % eid, 2.5)
            elif list(again.getdata()) != list(before.getdata()):
                bad.append("SHOW + %s: the screen differs from before" % name)
        pins = uart.cmd("ui list", 1.0)
        if re.search(r"\*\s+#%d\s" % eid, pins):
            bad.append("SHOW + hold BACK pinned the entry")
    finally:
        uart.cmd("press 1", 1.5)
        out = uart.cmd("entry del %d" % eid, 1.5)
        if "ok" not in out:
            bad.append("entry del %d: %s" % (eid, out.strip()[-60:]))
    bad += _check_long_note(uart)
    for x in bad:
        print("FAIL", x)
    print("notes:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_isolation(uart):
    """The display belongs to the kernel (app/epd_ssd1680.h, app/mpu.h): from the unprivileged main loop a write
    to the display SPI and a write to its D/C pin end in the fault trap (MemManage at the register), and a
    refresh call with a frame in kernel RAM is a rejected kernel call. Each test resets the device (the vault
    locks); the recorded fault is read back after the restart. The screen and the buttons keep working
    through the kernel (`btn`, the band check)."""
    bad = []
    want = {"spi": ("MemManage", "addr 0x40013000"), "gpio": ("MemManage", "addr 0x42020818"),
            "fbkernel": ("rejected kernel call", "")}
    for t, (kind, addr) in want.items():
        uart.cmd("mpu test %s" % t, 1.0)
        time.sleep(5.0)
        rec = ""
        for _ in range(10):
            out = uart.cmd("fault", 0.8)
            rec = " ".join(ln.strip() for ln in out.splitlines() if "last reset" in ln or "CFSR" in ln)
            if rec:
                break
            time.sleep(1.0)
        ok = kind in rec and addr in rec
        print("%-9s %s  %s" % (t, "ok  " if ok else "FAIL", rec[:110]))
        if not ok:
            bad.append("%s: %s" % (t, rec[:110] or "no fault record"))
    uart.cmd("fault clear", 0.8)
    ensure_unlocked(uart)
    out = uart.cmd("btn", 0.8)
    if "BTN4" not in out:
        bad.append("buttons after the tests: %s" % out.strip()[-80:])
    for x in bad:
        print("FAIL", x)
    print("display isolation:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


BOOTUPD_BODY = r"""
from inkvault_agent.link import LinkError
blob = open(FILE, "rb").read()
def attempt(b):
    try:
        r = dev.boot_update(b)
        return "installed %d" % r["version"]
    except LinkError as e:
        return str(e).replace("bootloader update: ", "")
res = {}
if MODE == "negative":
    t = bytearray(blob); t[2048 + 3000] ^= 0x01; res["image"] = attempt(bytes(t))
    t = bytearray(blob); t[40] ^= 0x01; res["manifest"] = attempt(bytes(t))
    res["firmware"] = attempt(open(IVFW, "rb").read()[:6144])
else:
    res["install"] = attempt(blob)
print("@@RESULT " + json.dumps(res))
"""


def _bootloader_build(version, build):
    """Build (or reuse) a development build whose bootloader carries `version`; returns its .ivbl path."""
    env = dict(os.environ, BUILD_DIR=build, **({"BOOT_VERSION": str(version)} if version else {}))
    p = subprocess.run([os.path.join(ROOT, "firmware", "tools", "build_flash.sh")], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        sys.exit("bootloader build failed:\n" + (p.stdout + p.stderr)[-800:])
    return os.path.join(build, "inkvault_boot.ivbl"), os.path.join(build, "inkvault.ivfw")


def _boot_version(uart):
    import re
    out = uart.cmd("dfu", 1.0)
    m = re.search(r"InkVault bootloader (\d+)", out)
    return (int(m.group(1)) if m else None), ("signature checked by the bootloader" in out)


def check_bootupd(uart):
    """Bootloader self-update (app/bootupd.h, link v8 BOOT_UPDATE): a signed .ivbl with a damaged image, a
    damaged manifest and a firmware file are refused before anything is written; B1 refuses a good one;
    a development bootloader with version 9 is installed after a B4 hold and starts the firmware (checked
    signature) after a reset; then the normal bootloader is installed back the same way. Needs the dev
    bootloader on the board (it trusts the development key). Builds the two bootloaders itself."""
    if board.LOCAL:
        new, ivfw = _bootloader_build(9, "/tmp/ivbootupd_v9")
        back, _ = _bootloader_build(None, "/tmp/ivbootupd_v3")
    else:
        sys.exit("bootupd runs on the computer with the board (PI_HOST=local)")
    bad = []
    ensure_unlocked(uart)
    v0, ok0 = _boot_version(uart)
    print("installed      bootloader %s (signature checked: %s)" % (v0, ok0))

    def run(path, mode, approve=True):
        body = "FILE = %r\nIVFW = %r\nMODE = %r\n" % (path, ivfw, mode) + BOOTUPD_BODY
        res, presses, lines = remote_py(body, uart, approve=approve, timeout=240)
        if res is None:
            print("\n".join(lines[-8:]))
        return res or {}, presses

    r, presses = run(new, "negative")
    print("refused        %s (prompts %d)" % (json.dumps(r), presses))
    if (r.get("image") != "hash differs" or r.get("manifest") != "bad signature" or
            not str(r.get("firmware", "")).startswith("not a bootloader") or presses > 1):   # 1: ALLOW HOST?
        bad.append("damaged files: %s, prompts %d" % (r, presses))
    r, presses = run(new, "install", approve=False)
    print("B1             %s (prompts %d)" % (json.dumps(r), presses))
    if "install" not in r or r["install"].startswith("installed") or presses != 1:
        bad.append("refused with B1: %s" % r)
    for path, want in ((new, 9), (back, 3)):
        ensure_unlocked(uart)
        r, presses = run(path, "install")
        print("install v%d     %s (prompts %d)" % (want, json.dumps(r), presses))
        if r.get("install") != "installed %d" % want or presses not in (1, 2):           # (+ ALLOW HOST?)
            bad.append("install %d: %s" % (want, r))
            break
        uart.cmd("reset", 1.0)
        time.sleep(4.0)
        v, ok = _boot_version(uart)
        print("after reset    bootloader %s, firmware signature checked: %s" % (v, ok))
        if v != want or not ok:
            bad.append("after reset: bootloader %s, checked %s" % (v, ok))
            break
    for x in bad:
        print("FAIL", x)
    print("bootloader self-update:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_listbuild(uart):
    """Entry list rebuild in slices (ui_vault.c): with 300 more entries ("entry bulk", development build) a
    rebuild ("ui refresh") runs in slices of a few ms from the main loop, so the loop's UI task never takes
    long; the list is complete afterwards. The test entries are deleted again."""
    import re
    ensure_unlocked(uart)
    bad = []
    out = uart.cmd("entry bulk 300", 40.0)
    m = re.search(r"entry bulk: (\d+) added in (\d+) ms", out)
    added = int(m.group(1)) if m else 0
    print("added          %d test entries%s" % (added, (" in %s ms" % m.group(2)) if m else ": " + out.strip()[-120:]))
    if added < 100:
        bad.append("could not add the test entries")
    try:
        for _ in range(3):
            uart.cmd("ui build", 0.5)                       # resets the longest slice
            uart.cmd("info", 1.0)                           # resets the loop maxima
            uart.cmd("ui refresh", 0.3)
            time.sleep(2.5)
            info = uart.cmd("info", 1.0)
            st = uart.cmd("ui build", 0.6)
            ml = re.search(r"loop +max (\d+) us.*?ui (\d+) display (\d+)", info.replace("\n", " "))
            mb = re.search(r"list build: (\d+) entries, last rebuild (\d+) ms in (\d+) slices, longest slice (\d+) us", st)
            if not ml or not mb:
                bad.append("no timing lines (old firmware?): %s | %s" % (info.strip()[-160:], st.strip()))
                break
            loop_us, ui_us, disp_us = map(int, ml.groups())
            n, ms, slices, slice_us = map(int, mb.groups())
            print("rebuild        %d entries in %d ms, %d slices, longest %d us; loop max %d us (ui %d, display %d)"
                  % (n, ms, slices, slice_us, loop_us, ui_us, disp_us))
            if n < added or slices < 3:
                bad.append("rebuild of %d entries in %d slices" % (n, slices))
            if slice_us > 6000 or ui_us > 8000:
                bad.append("a slice took %d us, the UI task %d us" % (slice_us, ui_us))
    finally:
        out = uart.cmd("entry bulk del", 60.0)
        print("removed       ", next((x.strip() for x in out.splitlines() if "entry bulk del:" in x), out.strip()[-100:]))
        if "removed" not in out:
            bad.append("test entries not removed: %s" % out.strip()[-120:])
    for x in bad:
        print("FAIL", x)
    print("list rebuild in slices:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


VDRIVE_PUT = r"""
dev.session()
eid = dev.put(0, 3, [(1, b"Drive check"), (4, b"file:iv-check.ovpn"), (5, CONTENT[:200])])
dev.append(eid, 5, CONTENT[200:])
print("@@RESULT " + json.dumps({"eid": eid}))
"""


def _drive_read(name, timeout=20.0, want=True):
    """The desktop's automount of the vault drive -> content of `name` (None if absent after timeout)."""
    end = time.time() + timeout
    while time.time() < end:
        d = drive()
        if d.get("mount"):
            got = ssh("cat %s 2>/dev/null; echo @@END" % shlex.quote(d["mount"] + "/" + name))
            body = got.rsplit("@@END", 1)[0]
            if bool(body) == want:
                return body if want else None
        time.sleep(1.0)
    return None if want else ""


def check_vdrive(uart):
    """The vault drive (vdrive.c): a note bound to file:iv-check.ovpn (1.3 KB, PUT + APPEND) makes FILES.TXT
    count one vault file but no file appears; after "msc files on" (what menu > drive files does after the
    B4 hold) the drive is re-inserted and iv-check.ovpn reads back byte for byte; "msc files off" removes it
    again. The entry is deleted at the end."""
    import random
    ensure_unlocked(uart)
    content = bytes(random.Random(7).choice(b"abcdefghijklmnopqrstuvwxyz0123456789 \n") for _ in range(1300))
    bad = []
    res, presses, lines = remote_py("CONTENT = %r\n" % content + VDRIVE_PUT, uart)
    eid = (res or {}).get("eid")
    print("entry          %s (holds %d)" % (eid, presses))
    if not eid:
        print("\n".join(lines[-8:]))
        return 1
    try:
        listing = _drive_read("FILES.TXT", 25.0) or ""
        print("FILES.TXT      %s" % " / ".join(x for x in listing.splitlines() if "vault file" in x)[:120])
        if "not shown" not in listing:
            bad.append("FILES.TXT does not say the vault file is hidden")
        if _drive_read("iv-check.ovpn", 2.0) is not None:
            bad.append("the vault file is on the drive before it was allowed")
        uart.cmd("msc files on", 1.0)
        time.sleep(2.0)
        got = _drive_read("iv-check.ovpn", 60.0)            # re-inserted, mounted again (10-20 s)
        same = got is not None and got.encode() == content
        print("shown          iv-check.ovpn %s bytes, same: %s" % (len(got) if got is not None else None, same))
        if not same:
            bad.append("iv-check.ovpn differs or is missing")
            d = drive()
            print("debug          %s | %s | %s" % (" / ".join(x[9:] for x in uart.cmd("msc", 1.0).splitlines()
                                                              if x.startswith("msc ")), d,
                                                   files(d["mount"]) if d.get("mount") else "-"))
            if d.get("mount"):
                print("debug cat      %s" % ssh("ls %s; sed -n 4p %s; journalctl -n 40 --no-pager -o short-monotonic "
                                                  "| grep -E 'udisks|INKVAULT' | tail -6; dmesg | tail -6"
                                                  % (shlex.quote(d["mount"]), shlex.quote(d["mount"] + "/FILES.TXT"))).strip())
        uart.cmd("msc files off", 1.0)
        time.sleep(3.0)                                    # re-inserted: the desktop mounts it again (10-20 s)
        end = time.time() + 60.0
        while time.time() < end and "not shown" not in (_drive_read("FILES.TXT", 5.0) or ""):
            time.sleep(1.0)
        if _drive_read("iv-check.ovpn", 2.0) is not None:
            bad.append("the vault file stays after msc files off")
        print("hidden         %s" % (uart.cmd("msc", 0.6).strip().splitlines()[-1][:120]))
    finally:
        out = uart.cmd("entry del %d" % eid, 2.0)
        if "ok" not in out:
            bad.append("entry not deleted: %s" % out.strip()[-80:])
    for x in bad:
        print("FAIL", x)
    print("vault drive:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


DURESS_BACKUP = r"""
import base64
from inkvault_app.vault import link as vlink
dev.session()
ents = dev.entries()
n = sum(1 for e in ents if e[1] not in (4, 7))      # smart-card keys and passkeys never go into a backup
hdr, recs = vlink.backup(dev)
open("/tmp/iv_duress_backup.json", "w").write(json.dumps({"hdr": base64.b64encode(hdr).decode(),
                                                         "recs": [base64.b64encode(r).decode() for r in recs]}))
print("@@RESULT " + json.dumps({"entries": n, "device_keys": len(ents) - n, "records": len(recs)}))
"""

DURESS_RESTORE = r"""
import base64
from inkvault_app.vault import link as vlink
b = json.load(open("/tmp/iv_duress_backup.json"))
dev.session()
before = len(dev.entries())
vlink.restore(dev, base64.b64decode(b["hdr"]), [base64.b64decode(r) for r in b["recs"]])
print("@@RESULT " + json.dumps({"before": before, "entries": len(dev.entries())}))
"""


def check_duress(uart):
    """Duress PIN (vault.c), DESTRUCTIVE: the board's vault is backed up first (test backup key), a duress PIN
    is set (the PIN itself refused, the PIN cannot become it), the PIN still opens the same vault, then the
    duress PIN opens an empty vault with a new key and the duress PIN gone; the PIN is set back to IV_PIN and
    the backup restored: the new vault has no backup key, so the six test words are entered on the word picker
    with emulated buttons (entry count compared; smart-card keys and passkeys are never in a backup). Runs only
    with hil.py --wipe."""
    import re
    nums = [1234, 2345, 3456, 4567, 5678, 6789]
    pin, dpin = os.environ["IV_PIN"], "D0D0D1" if os.environ["IV_PIN"].upper() != "D0D0D1" else "E1E1E2"
    ensure_unlocked(uart)
    bad = []

    def key_id():
        m = re.search(r"key id +([0-9a-f]{8})", uart.cmd("vault", 1.0))
        return m.group(1) if m else None

    out = uart.cmd("backup testkey " + " ".join(map(str, nums)), 8.0)
    if "stored" not in out:
        print("FAIL backup testkey: %s" % out.strip()[-120:])
        return 1
    res, presses, lines = remote_py(DURESS_BACKUP, uart, timeout=600)
    if not res:
        print("\n".join(lines[-10:]))
        return 1
    print("backup         %d entries (+%d device keys, not in a backup), %d records (holds %d)"
          % (res["entries"], res["device_keys"], res["records"], presses))
    n0, k0 = res["entries"], key_id()
    out = uart.cmd("vault duress %s" % pin, 2.0)
    if "same as the other PIN" not in out:
        bad.append("the PIN itself accepted as duress PIN: %s" % out.strip()[-80:])
    out = uart.cmd("vault duress %s" % dpin, 2.0)
    if "duress PIN on" not in out:
        print("FAIL duress PIN not set: %s" % out.strip()[-120:])
        return 1
    if "same as the other PIN" not in uart.cmd("vault pin %s" % dpin, 2.0):
        bad.append("the PIN could become the duress PIN")
    uart.cmd("vault lock", 1.0)
    out = uart.cmd("vault unlock %s" % pin, 3.0)
    print("PIN            %s, key %s" % ("opens" if "vault unlock: ok" in out else out.strip()[-60:], key_id()))
    if "vault unlock: ok" not in out or key_id() != k0:
        bad.append("the PIN does not open the same vault with a duress PIN set")
    uart.cmd("vault lock", 1.0)
    out = uart.cmd("vault unlock %s" % dpin, 15.0)
    k1 = key_id()
    st = uart.cmd("vault", 1.0)
    count = uart.cmd("entry stats", 2.0)
    print("duress PIN     %s, key %s, %s" % ("opens" if "vault unlock: ok" in out else out.strip()[-60:], k1,
                                             "duress off" if "duress PIN off" in st else "duress still on"))
    if "vault unlock: ok" not in out or k1 in (None, k0) or "duress PIN off" not in st:
        bad.append("the duress PIN did not open a new, empty vault")
    m = re.search(r"log +(\d+) records", count)
    if m and int(m.group(1)) != 0:
        bad.append("the new vault is not empty: %s" % m.group(0))
    # back to the test vault: the PIN first (the board must always open with IV_PIN), then the backup
    out = uart.cmd("vault pin %s" % pin, 3.0)
    if "vault pin: ok" not in out:
        print("FAIL PIN not set back (the vault opens with %s now): %s" % (dpin, out.strip()[-80:]))
        return 1
    uart.cmd("ui refresh", 1.0)

    def words(n):                      # the new vault has no backup key: the restore asks for the six words
        if n == 2:
            time.sleep(4.0)
            enter_words(uart, nums)

    res, presses, lines = remote_py(DURESS_RESTORE, uart, timeout=900, after_hold=words)
    print("restore        %s (holds %d)" % (json.dumps(res), presses))
    if not res or res.get("entries") != n0:
        bad.append("restore: %s entries, expected %d (backup kept in /tmp/iv_duress_backup.json)" %
                   ((res or {}).get("entries"), n0))
        print("\n".join(lines[-10:]))
    for x in bad:
        print("FAIL", x)
    print("duress PIN:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_kconfirm(uart):
    """Approvals seen by the kernel: the button pins' configuration is locked, and the application alone
    (the console runs in it) can neither delete nor change an entry, move the clock by a day nor enter the
    USB update mode without a B4 hold the kernel saw (`kc test`)."""
    import re
    ensure_unlocked(uart)
    out = uart.cmd("kc", 0.8)
    print(" ".join(out.split())[:120])
    bad = [] if "pins locked" in out else ["button pins not locked: %s" % out.strip()[:120]]
    out = uart.cmd("kc test", 4.0)
    for ln in out.splitlines():
        if ln.startswith("kc test"):
            print(ln.strip())
    m = re.search(r"kc test: (\d+) of (\d+) refused", out)
    if not m or m.group(1) != m.group(2) or int(m.group(2)) < 5:
        bad.append("kc test: %s" % (m.group(0) if m else out.strip()[-200:]))
    print("FAIL " + "; ".join(bad) if bad else "kernel confirmations: ok")
    return 1 if bad else 0


def check_band(uart):
    """The kernel's band (app/kband.h): while a confirmation is armed the kernel writes its own two lines over
    the top of every refresh, and counts a B4 hold only once the refresh with the band has finished. A hold
    that ends right after the band appears does not count, one after it does. Settings that protect less (a
    later auto-lock, usb lock off) are stored only after such a hold: B3 on the confirmation keeps the stored
    values, a hold on the band stores them; a stricter value needs nothing."""
    import re
    bad = []

    def kc():
        return uart.cmd("kc", 0.4)

    def wait_kc(want, timeout=30.0):
        t0 = time.time()
        while time.time() - t0 < timeout:
            out = kc()
            if all(w in out for w in want):
                return time.time() - t0
            time.sleep(0.3)
        return None

    def stored():
        m = re.search(r"stored\s+autolock (\d+) s, usb lock (on|off)", uart.cmd("ui", 0.6))
        return (int(m.group(1)), m.group(2)) if m else None

    def to_list():
        ensure_unlocked(uart)
        for _ in range(6):                                    # long presses on the list open other screens
            scr = ui_screen(uart)
            if scr == "list":
                return True
            uart.cmd("press 3" if scr in ("menu", "settings") else "press 4" if scr == "message" else "press 1", 1.2)
        return wait_screen(uart, "list")

    def to_settings():
        if not to_list():
            bad.append("entry list not reached (%s)" % ui_screen(uart))
            return False
        uart.cmd("press 3", 1.2)                              # entry list -> menu
        if not wait_screen(uart, "menu"):
            bad.append("menu not reached (%s)" % ui_screen(uart))
            return False
        for _ in range(20):
            uart.cmd("press 2", 0.25)                         # menu: the last row
        uart.cmd("press 1", 0.4)
        uart.cmd("press 1", 0.4)                              # "about", then "settings"
        uart.cmd("press 4", 1.5)
        if not wait_screen(uart, "settings"):
            bad.append("settings not reached (%s)" % ui_screen(uart))
            return False
        uart.cmd("press 2", 0.4)                              # row 2: auto-lock
        return True

    to_list()
    before = stored()
    print("stored before:", before)
    # 1. a hold that ends just after the band appears does not count; one after it does
    uart.cmd("kc band 1", 0.05)
    uart.cmd("long 4 700", 0.1)
    t = wait_kc(["band shown"])
    out = kc()
    print("band shown after %.1f s; early hold: %s" % (t or -1, "counted" if "held" in out and "no hold" not in out
                                                          else "not counted"))
    if t is None:
        bad.append("band never reported shown: %s" % out.strip()[:120])
    if "no hold" not in out:
        bad.append("a hold that started before the band counted: %s" % out.strip()[:120])
    uart.cmd("long 4", 1.2)
    out = kc()
    if " held" not in out.replace("no hold", ""):
        bad.append("hold on the shown band not counted: %s" % out.strip()[:120])
    uart.cmd("kc cancel", 1.5)
    if "not armed" not in kc():
        bad.append("kc cancel left it armed")
    to_list()
    # the band as the owner sees it, over the entry list: DELETE + the first entry's title (screenshot only)
    m = re.search(r"^\s+1\s+\*?\s*#(\d+)", uart.cmd("ui list", 0.8), re.M)
    if m:
        uart.cmd("kc band 4 %s" % m.group(1), 0.1)
        if wait_kc(["band shown"]) is not None:
            shot = os.environ.get("IV_BAND_SHOT", "/tmp/iv_band_delete.png")
            img = _fb(uart, shot)
            dark = sum(1 for x in range(128) for y in range(34) if img.getpixel((x * img.width // 128,
                                                                                  y * img.height // 296)) < 100)
            print("band screenshot %s (%d of %d band pixels dark)" % (shot, dark, 128 * 34))
            if dark < 128 * 34 // 2:
                bad.append("the fb dump shows no band over the screen")
        uart.cmd("kc cancel", 1.5)
    # 2. settings: auto-lock 60 s stored, then a later one needs the band and a hold
    uart.cmd("ui autolock 60", 0.6)
    if stored() != (60, "on") and stored() != (60, "off"):
        bad.append("console autolock 60 not stored: %s" % (stored(),))
    usb = (stored() or (0, "on"))[1]
    if to_settings():
        uart.cmd("press 4", 0.6)                              # CHANGE: 60 s -> 120 s (weaker)
        uart.cmd("press 3", 0.6)                              # BACK: the confirmation, not the menu
        t = wait_kc(["armed op 8", "band shown"])
        print("weaker settings: confirmation armed, band after %s s" % ("%.1f" % t if t else "never"))
        if t is not None:
            _fb(uart, os.environ.get("IV_BAND_SHOT2", "/tmp/iv_band_settings.png"))
        if t is None or ui_screen(uart) != "settings":
            bad.append("no confirmation for a later auto-lock (%s, %s)" % (ui_screen(uart), kc().strip()[:80]))
        uart.cmd("press 3", 1.0)                              # UNDO
        if not wait_screen(uart, "menu", 10) or stored() != (60, usb):
            bad.append("UNDO: %s, stored %s" % (ui_screen(uart), stored()))
        if "autolock 60 s" not in uart.cmd("ui", 0.6):
            bad.append("UNDO did not put the stored auto-lock back in effect")
    if to_settings():
        uart.cmd("press 4", 0.6)
        uart.cmd("press 3", 0.6)
        if wait_kc(["armed op 8", "band shown"]) is None:
            bad.append("second confirmation not armed / shown")
        uart.cmd("long 4", 1.5)                               # SAVE on the band
        if not wait_screen(uart, "menu", 10) or stored() != (120, usb):
            bad.append("SAVE with the hold: %s, stored %s" % (ui_screen(uart), stored()))
        print("held on the band: stored", stored())
    if to_settings():
        for _ in range(4):
            uart.cmd("press 4", 0.5)                          # 120 -> 300 -> 600 -> off -> 30 s: stricter
        uart.cmd("press 3", 1.0)
        if not wait_screen(uart, "menu", 10) or stored() != (30, usb):
            bad.append("stricter auto-lock: %s, stored %s" % (ui_screen(uart), stored()))
    if before:
        uart.cmd("ui autolock %d" % before[0], 0.6)           # as before (the console grants on a development build)
    for x in bad:
        print("FAIL", x)
    print("kernel band:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_fp(uart):
    """Device fingerprint: `fp` prints a Crockford base32 code XXXX-XXXX and a mirrored 5 x 5 picture; the lock
    screen draws it; the same code after a hardware reset (it comes from the hardware unique key)."""
    import re
    alpha = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    bad = []

    def read():
        out = uart.cmd("fp", 0.8)
        m = re.search(r"fp\s+([%s]{4}-[%s]{4})" % (alpha, alpha), out)
        rows = [ln.strip() for ln in out.splitlines() if re.fullmatch(r"[.#]{10}", ln.strip())]
        return (m.group(1) if m else None), rows, out

    ensure_unlocked(uart)
    code, rows, out = read()
    print("fp", code)
    if not code:
        bad.append("no code in: %r" % out[-200:])
    if len(rows) != 5:
        bad.append("picture: %d rows, expected 5" % len(rows))
    for r in rows:
        cells = [r[i:i + 2] for i in range(0, 10, 2)]
        if cells != cells[::-1]:
            bad.append("picture row not mirrored: %s" % r)
    if rows and not 4 <= sum(r[i:i + 2] == "##" for r in rows for i in (0, 2, 4)) <= 11:
        bad.append("picture fill out of range: %s" % rows)
    uart.cmd("ui lock", 1.0)
    time.sleep(4.0)
    if ui_screen(uart) != "lock":
        bad.append("lock screen not shown (%s)" % ui_screen(uart))
    r = subprocess.run(["firmware/tools/build_flash.sh", "reset"], cwd=ROOT, capture_output=True, text=True,
                       timeout=300, env=dict(os.environ, BUILD_DIR="/tmp/ivhil_dev", GAMES="ON"))
    if r.returncode != 0:
        bad.append("reset failed: %s" % r.stderr.strip()[-120:])
    time.sleep(3.0)
    ensure_unlocked(uart)
    code2, rows2, _ = read()
    print("after the reset", code2)
    if code2 != code or rows2 != rows:
        bad.append("fingerprint changed over a reset: %s -> %s" % (code, code2))
    for x in bad:
        print("FAIL", x)
    print("device fingerprint:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


FIDO_PRELUDE = r"""
import hashlib, json, os, sys
from fido2.hid import CtapHidDevice, CTAPHID
from fido2.ctap2 import Ctap2
from fido2.ctap import CtapError
from fido2.attestation import PackedAttestation
dev = next(iter(CtapHidDevice.list_devices()), None)
if dev is None:
    print("@@RESULT " + json.dumps({"error": "no FIDO device"}))
    sys.exit(0)
c = Ctap2(dev)
R = {}
def ka(answer):
    sent = [False]
    def cb(status):
        if status == 2 and not sent[0]:
            sent[0] = True
            print("@@PENDING " + answer, flush=True)
    return cb
def code(e):
    return getattr(e.code, "name", str(e.code))
def cdh():
    return os.urandom(32)
ES256 = [{"type": "public-key", "alg": -7}]
"""

FIDO_UNLOCKED = r"""
info = c.get_info()
R["info"] = [info.versions, str(info.aaguid), info.options]
before = None
h = cdh()
a = c.make_credential(h, {"id": "inkvault.test", "name": "InkVault test"}, {"id": b"u-0", "name": "plain"}, ES256,
                      on_keepalive=ka("yes"))
PackedAttestation().verify(a.att_stmt, a.auth_data, h)
cred = a.auth_data.credential_data
pk = cred.public_key
R["make"] = [a.fmt, a.auth_data.flags, len(cred.credential_id)]
h = cdh()
g = c.get_assertion("inkvault.test", h, [{"type": "public-key", "id": cred.credential_id}], on_keepalive=ka("yes"))
pk.verify(bytes(g.auth_data) + h, g.signature)
R["get"] = [g.auth_data.flags, g.credential["id"] == cred.credential_id, g.auth_data.counter]
keys = {}
for uid, name in ((b"user-1", "vix"), (b"user-2", "fox")):
    h = cdh()
    a = c.make_credential(h, {"id": "passkey.inkvault.test"}, {"id": uid, "name": name, "displayName": name.upper()},
                          ES256, options={"rk": True}, on_keepalive=ka("yes"))
    PackedAttestation().verify(a.att_stmt, a.auth_data, h)
    keys[a.auth_data.credential_data.credential_id] = a.auth_data.credential_data.public_key
h = cdh()
g = c.get_assertion("passkey.inkvault.test", h, on_keepalive=ka("yes"))
got = [g]
for _ in range(1, g.number_of_credentials or 1):
    got.append(c.get_next_assertion())
users, ok = [], True
for x in got:
    keys[x.credential["id"]].verify(bytes(x.auth_data) + h, x.signature)
    users.append(x.user["id"].decode())
R["discover"] = [g.number_of_credentials, sorted(users), [x.auth_data.flags for x in got]]
try:
    c.make_credential(cdh(), {"id": "inkvault.test"}, {"id": b"u-9", "name": "refused"}, ES256, on_keepalive=ka("no"))
    R["refuse"] = "made"
except CtapError as e:
    R["refuse"] = code(e)
h = cdh()
g = c.get_assertion("inkvault.test", h, [{"type": "public-key", "id": cred.credential_id}], options={"up": False})
pk.verify(bytes(g.auth_data) + h, g.signature)
R["silent"] = g.auth_data.flags
try:
    c.make_credential(cdh(), {"id": "inkvault.test"}, {"id": b"u-0", "name": "again"}, ES256,
                      exclude_list=[{"type": "public-key", "id": cred.credential_id}], on_keepalive=ka("yes"))
    R["exclude"] = "made"
except CtapError as e:
    R["exclude"] = code(e)
try:
    c.get_assertion("other.inkvault.test", cdh(), [{"type": "public-key", "id": cred.credential_id}])
    R["foreign"] = "signed"
except CtapError as e:
    R["foreign"] = code(e)
R["bad_cbor"] = dev.call(CTAPHID.CBOR, b"\x01\xff\x00")[0]
R["client_pin"] = dev.call(CTAPHID.CBOR, b"\x06\xa1\x01\x01")[0]
R["ping"] = dev.call(CTAPHID.PING, bytes(range(200))) == bytes(range(200))
open("/tmp/ivfido_cred.json", "w").write(json.dumps({"id": cred.credential_id.hex()}))
print("@@RESULT " + json.dumps(R, default=str))
"""

FIDO_LOCKED = r"""
cid = bytes.fromhex(json.load(open("/tmp/ivfido_cred.json"))["id"])
R["info"] = c.get_info().versions
for k, f in (("make", lambda: c.make_credential(cdh(), {"id": "inkvault.test"}, {"id": b"u-1", "name": "x"}, ES256)),
             ("get", lambda: c.get_assertion("inkvault.test", cdh(), [{"type": "public-key", "id": cid}]))):
    try:
        f()
        R[k] = "answered"
    except CtapError as e:
        R[k] = code(e)
print("@@RESULT " + json.dumps(R, default=str))
"""


def fido_run(uart, body, timeout=180):
    """Run a python-fido2 script on the host with the board's USB; "@@PENDING yes|no" -> hold B4 / press B1."""
    code = FIDO_PRELUDE + body
    cmd = "cd $HOME/%s/host && python3 -u -c %s" % (PI, shlex.quote(code))
    p = subprocess.Popen(SSH + [cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines, presses = [], []
    end = time.time() + timeout
    for ln in p.stdout:
        ln = ln.rstrip("\n")
        if ln.startswith("@@PENDING"):
            yes = ln.split()[-1] == "yes"
            time.sleep(1.5)
            uart.cmd("long 4" if yes else "press 1", 1.6)
            presses.append(yes)
        else:
            lines.append(ln)
        if time.time() > end:
            p.kill()
            break
    p.wait()
    res = next((json.loads(x[9:]) for x in reversed(lines) if x.startswith("@@RESULT ")), None)
    if res is None:
        print("\n".join(lines[-12:]))
    return res or {}, presses


def check_fido(uart):
    """FIDO2 security key (build option FIDO): getInfo; a credential made and used with B4 holds (packed self
    attestation and signatures verified with python-fido2); two passkeys of one site found without a list
    (getNextAssertion), stored as vault entries; B1 refuses; a silent check has no UP flag; an excluded key
    and another site's credential are refused; bad CBOR and clientPIN answered with errors; while locked
    getInfo works and make / get are refused. The passkeys are deleted afterwards. Skipped on a build without
    FIDO (the release binaries)."""
    import re
    bad = []
    ensure_unlocked(uart)
    ans = uart.cmd("fido", 0.8)
    if "passkeys" not in ans:                          # no "fido" console command: FIDO=OFF
        print("fido: not in this build (FIDO=OFF) - skipped: %s" % ans.strip()[:60])
        return 0
    m = re.search(r"passkeys (\d+)", ans)
    before = int(m.group(1)) if m else None
    r, presses = fido_run(uart, FIDO_UNLOCKED)
    print("unlocked       %s" % json.dumps(r))
    print("B4 / B1        %s" % presses)
    want = {
        "make": lambda v: v == ["packed", 0x45, 50],
        "get": lambda v: v == [0x05, True, 0],
        "discover": lambda v: v and v[0] == 2 and v[1] == ["user-1", "user-2"] and v[2] == [0x05, 0x05],
        "refuse": lambda v: v == "OPERATION_DENIED",
        "silent": lambda v: v == 0x04,
        "exclude": lambda v: v == "CREDENTIAL_EXCLUDED",
        "foreign": lambda v: v == "NO_CREDENTIALS",
        "bad_cbor": lambda v: v == 0x12,
        "client_pin": lambda v: v == 0x01,
        "ping": lambda v: v is True,
    }
    if r.get("error"):
        bad.append(r["error"])
    for k, ok in want.items():
        if not ok(r.get(k)):
            bad.append("%s: %r" % (k, r.get(k)))
    if not r.get("info") or r["info"][0] != ["FIDO_2_0"]:
        bad.append("getInfo: %r" % r.get("info"))
    if presses != [True, True, True, True, True, False, True]:
        bad.append("owner prompts: %s" % presses)
    out = uart.cmd("entry list", 1.5)
    pk = [int(x) for x in re.findall(r"#(\d+)\s+passkey\s+\d+ B\s+passkey\.inkvault\.test", out)]
    m = re.search(r"passkeys (\d+)", uart.cmd("fido", 0.8))
    after = int(m.group(1)) if m else None
    print("passkeys       %s -> %s, entries %s" % (before, after, pk))
    if len(pk) != 2 or before is None or after != before + 2:
        bad.append("passkey entries: %s, count %s -> %s" % (pk, before, after))
    lock(uart)
    time.sleep(2.0)
    r, presses = fido_run(uart, FIDO_LOCKED, timeout=60)
    print("locked         %s" % json.dumps(r))
    if r.get("info") != ["FIDO_2_0"] or r.get("make") != "OPERATION_DENIED" or r.get("get") != "OPERATION_DENIED" or presses:
        bad.append("while locked: %s, prompts %s" % (r, presses))
    unlock(uart)
    for eid in pk:
        out = uart.cmd("entry del %d" % eid, 1.5)
        if "ok" not in out:
            bad.append("entry del %d: %s" % (eid, out.strip()[-60:]))
    for x in bad:
        print("FAIL", x)
    print("FIDO2 security key:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_webauthn(uart):
    """A real browser: Firefox (test profile, desktop session) opens the local WebAuthn site
    (host/e2e/webauthn_site.py, python-fido2's Fido2Server on http://localhost), registers a passkey and signs
    in with it without a credential list; each step waits for the device's prompt and holds B4. The server
    checks origin, challenge, signatures and flags. The passkey entry ("localhost") is deleted afterwards."""
    import re
    bad = []
    ensure_unlocked(uart)
    port = 8793
    srv = subprocess.Popen(SSH + ["cd $HOME/%s && python3 -u host/e2e/webauthn_site.py --port %d --timeout 150"
                                  % (PI, port)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(2.0)
    desk = ("export XDG_RUNTIME_DIR=/run/user/$(id -u) WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-0} "
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus DISPLAY=${DISPLAY:-:0}; ")
    prof = board.FF_PROFILE
    os.makedirs(prof, exist_ok=True)
    with open(os.path.join(prof, "user.js"), "w", encoding="utf-8") as f:
        f.write("\n".join(board.FF_PREFS) + "\n")
    subprocess.run(["pkill", "-f", "--", "--profile " + prof], capture_output=True)
    time.sleep(1.0)
    subprocess.Popen(["sh", "-c", desk + "exec firefox --profile %s --new-instance http://localhost:%d/" % (prof, port)],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
    presses, t0 = 0, time.time()
    while srv.poll() is None and time.time() - t0 < 150:
        st = uart.cmd("fido", 0.5)
        if "waiting for the owner" in st:
            time.sleep(1.5)
            uart.cmd("long 4", 1.6)
            presses += 1
            time.sleep(2.0)
        time.sleep(0.5)
    out = srv.communicate(timeout=30)[0]
    res = next((json.loads(x[9:]) for x in reversed(out.splitlines()) if x.startswith("@@RESULT ")), {})
    print("site           %s" % json.dumps(res))
    print("B4 holds       %d" % presses)
    subprocess.run(["pkill", "-f", "--", "--profile " + prof], capture_output=True)
    reg, login = res.get("register") or {}, res.get("login") or {}
    if res.get("error"):
        bad.append("site: %s" % res["error"])
    if reg.get("flags") != 0x45 or reg.get("cred_len") != 50:      # attestation "none": the browser zeroes the AAGUID
        bad.append("registration: %s" % reg)
    if login.get("same_credential") is not True or not login.get("user_handle"):
        bad.append("login: %s" % login)
    if presses != 2:
        bad.append("%d B4 holds, expected 2" % presses)
    out = uart.cmd("entry list", 1.5)
    for eid in re.findall(r"#(\d+)\s+passkey\s+\d+ B\s+localhost\s*$", out, re.M):
        r = uart.cmd("entry del %s" % eid, 1.5)
        if "ok" not in r:
            bad.append("entry del %s: %s" % (eid, r.strip()[-60:]))
    for x in bad:
        print("FAIL", x)
    print("WebAuthn in Firefox:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_proof(uart):
    """Device proof (link v7, DEVICE_PROOF): the device signs a challenge with a key derived from its hardware
    unique key. Over the link while the vault is locked (before the PIN) and unlocked: the signature verifies,
    the key is the one `fp proof` prints on the console, a second challenge gives a new signature with the same
    key; the key stays the same over a hardware reset."""
    import re
    sys.path.insert(0, os.path.join(ROOT, "host"))
    from inkvault_agent.link import wire
    bad = []

    def console(chal):
        out = uart.cmd("fp proof " + chal.hex(), 1.5)
        f = dict(re.findall(r"^(chal|key|sig)\s+([0-9a-f]+)\s*$", out, re.M))
        ms = re.search(r"proof\s+(\d+) ms", out)
        if set(f) != {"chal", "key", "sig"} or bytes.fromhex(f["chal"]) != chal:
            bad.append("console: no proof in %r" % out[-200:])
            return None, None
        key, ok = wire.verify_device_proof(chal, bytes.fromhex(f["key"] + f["sig"]))
        if not ok:
            bad.append("console: the signature does not verify")
        return key, int(ms.group(1)) if ms else None

    def link(tag):
        res, _, lines = remote_py("""
import os
out = []
for i in range(2):
    c = os.urandom(32)
    st, d = dev.exchange(0x34, c + (b"\\x01" if i else b""))   # the second one asks for the fingerprint (v10)
    out.append([c.hex(), st, d.hex()])
st, _ = dev.exchange(0x34, bytes(31))
print("@@RESULT " + json.dumps({"tries": out, "short": st, "info": dev.info()["unlocked"]}))
""", uart, timeout=60)
        if res is None:
            bad.append("%s: no result from the link: %s" % (tag, lines[-3:]))
            return None
        keys = set()
        for i, (c, st, d) in enumerate(res["tries"]):
            if st != 0:
                bad.append("%s: status %d" % (tag, st))
                continue
            ans = bytes.fromhex(d)
            if len(ans) != (134 if i else 129):            # plain: as before v10 (older apps); flag 0x01: + fingerprint
                bad.append("%s: answer %d bytes, expected %d" % (tag, len(ans), 134 if i else 129))
            key, ok = wire.verify_device_proof(bytes.fromhex(c), ans[:129])
            keys.add(key)
            if not ok:
                bad.append("%s: the signature does not verify" % tag)
        if len({d[130:258] for _, _, d in res["tries"]}) != 2:
            bad.append("%s: two challenges, the same signature" % tag)
        if res["short"] != 2:
            bad.append("%s: a 31-byte challenge gave status %d, expected 2 (length)" % (tag, res["short"]))
        print("%s: unlocked=%s, %d answers, keys %s" % (tag, res["info"], len(res["tries"]),
                                                       sorted(k.hex()[:16] for k in keys)))
        return keys.pop() if len(keys) == 1 else None

    ensure_unlocked(uart)
    k_con, ms = console(bytes(range(32)))
    print("console key", k_con.hex()[:16] if k_con else None, "in", ms, "ms")
    k_unl = link("link, unlocked")
    uart.cmd("ui lock", 1.0)
    time.sleep(2.0)
    k_lck = link("link, locked")
    if not (k_con and k_con == k_unl == k_lck):
        bad.append("keys differ: console %s, unlocked %s, locked %s"
                   % tuple(k.hex()[:16] if k else None for k in (k_con, k_unl, k_lck)))
    r = subprocess.run(["firmware/tools/build_flash.sh", "reset"], cwd=ROOT, capture_output=True, text=True,
                       timeout=300, env=dict(os.environ, BUILD_DIR="/tmp/ivhil_dev", GAMES="ON"))
    if r.returncode != 0:
        bad.append("reset failed: %s" % r.stderr.strip()[-120:])
    time.sleep(3.0)
    ensure_unlocked(uart)                                  # waits out the boot screen
    k_rst, ms2 = console(os.urandom(32))
    print("after the reset", k_rst.hex()[:16] if k_rst else None, "in", ms2, "ms")
    if k_rst != k_con:
        bad.append("the proof key changed over a reset")
    for x in bad:
        print("FAIL", x)
    print("device proof:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def wait_screen(uart, want, timeout=45.0):
    """Keys pressed during a FULL refresh (~21 s) are handled after it: poll until the screen is `want`."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        if ui_screen(uart) == want:
            return True
        time.sleep(1.0)
    return False


def check_signed(uart):
    """Signed firmware (InkVault bootloader): the running image was checked at this start. In update mode
    (`dfu enter`) the bootloader refuses a file with a broken signature and one signed with an unknown key
    and keeps the installed image (BOOT starts it again); a damaged page is refused (the old image is gone
    by then: the device stays in update mode); an interrupted transfer is abandoned; a good file installs and
    starts. The vault and the clock are kept. IV_UPDATE_IVFW: the file (default: the development build)."""
    sys.path.insert(0, os.path.join(ROOT, "host"))
    sys.path.insert(0, os.path.join(ROOT, "firmware", "tools"))
    from inkvault_agent.link import fwupdate
    import fw_sign
    ivfw = _ivfw()
    if not ivfw:
        print("FAIL no signed update file (IV_UPDATE_IVFW)")
        return 1
    blob = open(ivfw, "rb").read()
    bad = []

    def storage():
        out = uart.cmd("ui", 0.8)
        return next((ln.split("storage", 1)[1].strip() for ln in out.splitlines() if ln.startswith("storage")), "?")

    def checked():
        return "signature checked by the bootloader at this start" in uart.cmd("dfu", 1.0)

    def enter():
        uart.cmd("dfu enter", 2.0)
        return fwupdate.wait_port(20.0)

    def refused(port, data, want):
        with fwupdate.Bootloader(port) as bl:
            try:
                bl.write(data)
                return "installed"
            except fwupdate.UpdateError as e:
                msg = str(e)
            info = bl.info()
        ok = want in msg
        print("  %-28s -> %s; installed image valid: %s" % (want, msg, info["valid"]))
        if not ok:
            bad.append("expected '%s', got: %s" % (want, msg))
        return info["valid"]

    ensure_unlocked(uart)
    before = storage()
    if not checked():
        bad.append("the running image was not checked by the bootloader")
    port = enter()
    if not port:
        bad.append("update mode: no serial port")
    else:
        sig = bytearray(blob)
        sig[fw_sign.MAN_SIGNED + 5] ^= 1
        if not refused(port, bytes(sig), "bad signature"):
            bad.append("a bad signature erased the installed image")
        for name, val in (("r = s = 0", 0), ("r = s = n", fw_sign.N)):      # out of range: refused before the PKA
            z = bytearray(blob)
            z[fw_sign.MAN_SIGNED:fw_sign.MAN_SIZE] = val.to_bytes(32, "big") * 2
            print("  signature %s:" % name, end="")
            if not refused(port, bytes(z), "bad signature"):
                bad.append("a signature with %s erased the installed image" % name)
        d = fw_sign.secrets.randbelow(fw_sign.N - 1) + 1
        image = blob[fw_sign.MAN_SIZE:]
        other = fw_sign.make_manifest(image, d, "9.9.9") + image
        if not refused(port, other, "unknown signing key"):
            bad.append("an unknown key erased the installed image")
        with fwupdate.Bootloader(port) as bl:
            print("  BOOT:", bl.boot())
        time.sleep(6.0)
        if fwupdate.find_port() or not checked():
            bad.append("BOOT did not start the kept image")
        port = enter()
        dmg = bytearray(blob)
        dmg[fw_sign.MAN_SIZE + 3 * fw_sign.PAGE + 100] ^= 0x40
        if refused(port, bytes(dmg), "page hash differs"):
            bad.append("a damaged page left a valid image")
        with fwupdate.Bootloader(port) as bl:            # interrupted: 100 KB, then the port closes
            assert bl.cmd("WRITE %d" % len(blob)) == "OK"
            for i in range(0, 100 * 1024, 1024):
                bl.s.write(blob[i:i + 1024])
                bl.s.readline()
        time.sleep(0.5)
        with fwupdate.Bootloader(port) as bl:
            info = bl.info()
            print("  after an interrupted transfer: answers INFO, valid %s" % info["valid"])
            if info["valid"]:
                bad.append("an interrupted transfer left a valid image")
            t0 = time.time()
            v = bl.write(blob)
            print("  good file: DONE %s in %.1f s" % (v, time.time() - t0))
        t0 = time.time()
        while time.time() - t0 < 20 and fwupdate.find_port():
            time.sleep(0.3)
        time.sleep(5.0)
        if not checked():
            bad.append("the new image did not start checked")
    ensure_unlocked(uart)
    after = storage()
    out = uart.cmd("time", 0.8)
    m = re.search(r"unix (\d+)", out)
    drift = (int(m.group(1)) - time.time()) if m else None
    print("storage %s -> %s; clock %s s off" % (before, after, "%.0f" % drift if drift is not None else "?"))
    if after != before:
        bad.append("the vault changed: %s -> %s" % (before, after))
    if drift is None or abs(drift) > 5:
        bad.append("the clock was not kept")
    for x in bad:
        print("FAIL", x)
    print("signed firmware:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def _ivfw():
    """The signed update file the USB checks send: IV_UPDATE_IVFW, else the hil.py build, else the default build."""
    for f in (os.environ.get("IV_UPDATE_IVFW"), "/tmp/ivhil_dev/inkvault.ivfw",
              os.path.join(ROOT, "firmware", "inkvault_cmake", "build", "debug_GCC_NUCLEO-C5A3ZG", "inkvault.ivfw")):
        if f and os.path.isfile(f):
            return f
    return None


def _usb_ids():
    """Which USB devices are there: the firmware, the InkVault bootloader (same VID:PID, its own product name),
    ST's ROM DFU."""
    sys.path.insert(0, os.path.join(ROOT, "host"))
    from inkvault_agent.link import fwupdate
    out = subprocess.run(["lsusb"], capture_output=True, text=True).stdout
    boot = fwupdate.find_port() is not None
    return {"app": "1209:0001" in out and not boot, "boot": boot, "dfu": "0483:df11" in out}


def check_update(uart):
    """Firmware update from the device: settings -> update asks the PIN (cancel goes back), then the vault locks,
    the update screen stays and the chip restarts into the InkVault bootloader's update mode (USB serial port
    "InkVault update"); build_flash.sh flash-usb sends the signed development build (.ivfw), the bootloader
    checks and installs it and starts it; the vault is kept (same storage line, unlocks with the same PIN).
    `ui update show` draws the screen without restarting."""
    bad = []
    ivfw = _ivfw()
    if not ivfw:
        print("FAIL no signed update file to send over USB (IV_UPDATE_IVFW)")
        return 1

    def storage():
        out = uart.cmd("ui", 0.8)
        return next((ln.split("storage", 1)[1].strip() for ln in out.splitlines() if ln.startswith("storage")), "?")

    ensure_unlocked(uart)
    before = storage()
    print("storage before:", before)
    uart.cmd("ui update show", 1.0)
    if not wait_screen(uart, "update"):
        bad.append("ui update show: screen %s" % ui_screen(uart))
    uart.cmd("press 1", 1.5)
    if not wait_screen(uart, "lock"):
        bad.append("a key did not leave the shown update screen (%s)" % ui_screen(uart))

    def to_update_pin():
        ensure_unlocked(uart)
        if not wait_screen(uart, "list"):
            bad.append("entry list not reached (%s)" % ui_screen(uart))
            return False
        uart.cmd("press 3", 1.2)                              # entry list -> menu
        if not wait_screen(uart, "menu"):
            bad.append("menu not reached (%s)" % ui_screen(uart))
            return False
        for _ in range(20):
            uart.cmd("press 2", 0.25)                         # to the last row ("lock now")
        uart.cmd("press 1", 0.4)
        uart.cmd("press 1", 0.4)                              # "about", then "settings"
        uart.cmd("press 4", 1.5)
        if not wait_screen(uart, "settings"):
            bad.append("settings not reached (%s)" % ui_screen(uart))
            return False
        for _ in range(20):
            uart.cmd("press 2", 0.25)                         # the last row: update
        uart.cmd("press 4", 1.5)                              # a click is not enough (the hint says "hold")
        if ui_screen(uart) != "settings":
            bad.append("a click on UPDATE left the settings (%s); it needs a hold the kernel sees" % ui_screen(uart))
            return False
        for _ in range(60):                                   # armed when the row is drawn; the hold counts once
            k = uart.cmd("kc", 0.5)                           # the kernel's band is on the panel
            if "armed op 1" in k and "band shown" in k:
                break
            time.sleep(0.5)
        out = uart.cmd("long 4", 2.0)                         # hold UPDATE: the kernel sees it, then the PIN
        if not wait_screen(uart, "pin"):
            info = [ln.strip() for ln in (out + uart.cmd("kc", 0.6)).splitlines() if "[ui]" in ln or "kconfirm" in ln]
            print("hold on UPDATE: " + " | ".join(info))
            bad.append("UPDATE did not ask the PIN (%s)" % ui_screen(uart))
            return False
        return True

    if to_update_pin():
        uart.cmd("chord 3 4", 1.5)                            # cancel: back to the settings, still unlocked
        if not wait_screen(uart, "settings"):
            bad.append("cancel on the PIN screen: %s" % ui_screen(uart))
        uart.cmd("press 3", 1.5)                              # settings -> menu
        wait_screen(uart, "menu")
        uart.cmd("press 3", 1.5)                              # menu -> entry list
    if not bad and to_update_pin():
        subprocess.run([sys.executable, os.path.join(ROOT, "firmware", "tools", "ui_pin.py"), os.environ["IV_PIN"]],
                       capture_output=True, timeout=120)
        t0 = time.time()
        while time.time() - t0 < 40 and not _usb_ids()["boot"]:
            time.sleep(0.5)
        ids = _usb_ids()
        print("after the PIN: bootloader %s, InkVault %s (%.0f s)" % (ids["boot"], ids["app"], time.time() - t0))
        if not ids["boot"] or ids["app"]:
            bad.append("the chip did not restart into the update mode: %s" % ids)
        else:
            r = subprocess.run(["firmware/tools/build_flash.sh", "flash-usb"], cwd=ROOT, capture_output=True,
                               text=True, timeout=600, env=dict(os.environ, FLASH_ELF=ivfw))
            last = [ln for ln in (r.stdout + r.stderr).splitlines() if "installed" in ln.lower()]
            print("flash-usb rc %d: %s" % (r.returncode, last[-1] if last else (r.stdout + r.stderr)[-200:]))
            if r.returncode != 0:
                bad.append("flash-usb failed: %s" % (r.stdout + r.stderr)[-300:])
            t0 = time.time()
            while time.time() - t0 < 30 and not _usb_ids()["app"]:
                time.sleep(0.5)
            if not _usb_ids()["app"] or _usb_ids()["boot"]:
                bad.append("the new firmware did not start: %s" % _usb_ids())
            time.sleep(2.0)
            ensure_unlocked(uart)
            after = storage()
            print("storage after:", after)
            if after != before:
                bad.append("the vault changed over the update: %s -> %s" % (before, after))
    for x in bad:
        print("FAIL", x)
    print("firmware update over USB:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def check_clean(uart):
    """Screen cleaning from the settings (row "screen clean", then "clean time", above "firmware"): "clean time"
    picks how long it runs (stored); START cycles FULL refreshes in colours and patterns for that long; any button
    stops it and does nothing else (the selection stays, so START again starts it again); locking the vault does
    not stop it; a screen the owner must see (a message) does."""
    bad = []
    uart.cmd("ui cleantime 600", 1.0)

    def to_clean_row():
        ensure_unlocked(uart)
        if ui_screen(uart) in ("menu", "focus"):                     # an earlier check left the menu up
            uart.cmd("press 3", 1.5)
        if not wait_screen(uart, "list"):
            bad.append("entry list not reached (%s)" % ui_screen(uart))
            return False
        uart.cmd("press 3", 1.2)                              # entry list -> menu
        if not wait_screen(uart, "menu"):
            bad.append("menu not reached (%s)" % ui_screen(uart))
            return False
        for _ in range(20):
            uart.cmd("press 2", 0.25)                         # menu: the last row
        uart.cmd("press 1", 0.4)
        uart.cmd("press 1", 0.4)                              # "about", then "settings"
        uart.cmd("press 4", 1.5)
        if not wait_screen(uart, "settings"):
            bad.append("settings not reached (%s)" % ui_screen(uart))
            return False
        for _ in range(20):
            uart.cmd("press 2", 0.25)                         # the last row: update
        uart.cmd("press 1", 0.4)
        uart.cmd("press 1", 0.4)                              # firmware, then clean time
        uart.cmd("press 4", 1.0)                              # 10 h -> 30 min (stored when the settings close;
                                                              # START below already runs 30 min)
        uart.cmd("press 1", 0.4)                              # screen clean
        return True

    def started(out, wait=8.0, minutes=30):
        t0 = time.time()
        while "[restore] " not in out and time.time() - t0 < wait:
            out += uart.cmd("", 1.0)
        return ("[restore] %d min, frames 'all'" % minutes) in out

    def stopped(out, wait=60.0):                              # a FULL refresh in progress finishes first
        t0 = time.time()
        while "[restore] stopped" not in out and time.time() - t0 < wait:
            out += uart.cmd("", 1.0)
        return "[restore] stopped" in out

    if not to_clean_row():
        for b in bad:
            print("FAIL", b)
        return 1
    out = uart.cmd("press 4", 2.0)
    if not started(out):
        bad.append("START did not start the cleaning: %s" % out.strip()[-160:])
    out = uart.cmd("", 25.0)                                  # at least one cleaning frame
    steps = out.count("[restore] step")
    print("frames in 25 s:", steps)
    if steps < 1:
        bad.append("no cleaning frame in 25 s")
    out = uart.cmd("press 1", 2.0)                            # B1 stops it; it must not move the selection
    if not stopped(out):
        bad.append("B1 did not stop the cleaning: %s" % out.strip()[-160:])
    if "(stopped the cleaning)" not in out:
        bad.append("the stopping press was not marked as swallowed")
    time.sleep(2.0)
    if ui_screen(uart) != "settings":
        bad.append("after the stop the screen is %s, expected settings" % ui_screen(uart))
    out = uart.cmd("press 4", 2.0)                            # still on "screen clean": starts again
    if not started(out):
        bad.append("the stopping press moved the selection (START again did nothing): %s" % out.strip()[-120:])
    uart.cmd("ui lock", 2.0)                                  # a lock is passive: the cleaning goes on
    out = uart.cmd("", 3.0)
    if "[restore] stopped" in out:
        bad.append("locking stopped the cleaning")
    out = uart.cmd("press 2", 2.0)
    if not stopped(out):
        bad.append("B2 on the lock screen did not stop the cleaning")
    time.sleep(2.0)
    if ui_screen(uart) not in ("lock", "pin"):
        bad.append("after the stop on the lock screen: %s" % ui_screen(uart))
    out = uart.cmd("epd restore 1", 2.0)                      # a screen the owner must see stops it
    if not started(out, minutes=1):
        bad.append("epd restore 1 did not start")
    out = uart.cmd("ui update show", 2.0)
    if not stopped(out):
        bad.append("a screen for the owner (update) did not stop the cleaning")
    uart.cmd("press 1", 1.5)                                  # leave the shown update screen
    ensure_unlocked(uart)
    if "clean time 30 min" not in uart.cmd("ui", 0.8):
        bad.append("clean time was not kept")
    uart.cmd("ui cleantime 600", 1.0)
    for b in bad:
        print("FAIL", b)
    print("screen cleaning:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


FILES_PUT = r"""
dev.session()
eid = dev.put(0, 3, [(1, b"File manager check"), (4, b"file:iv-fm-check.txt"), (5, b"line one\nline two\n" * 10)])
print("@@RESULT " + json.dumps({"eid": eid}))
"""


def _drive_rows(uart):
    """`ui drive` -> (state line, [(row, id, name)])."""
    out = uart.cmd("ui drive", 0.8)
    state, rows = "", []
    for ln in out.splitlines():
        if ln.strip().startswith("drive "):
            state = ln.strip()
        m = re.match(r"\s+(\d+) #(\d+)\s+\d+ B (\S+)", ln)
        if m:
            rows.append((int(m.group(1)), int(m.group(2)), m.group(3)))
    return state, rows


def check_files(uart):
    """File manager on the device (menu > drive files, ui_drive.c): a vault file appears in the list; B4 opens it;
    DELETE then B3 keeps it; DELETE then a hold of B4 on the kernel's band deletes it; the list no longer has it.
    The file's content never shows on the screen (only name, size, title)."""
    bad = []
    ensure_unlocked(uart)
    res, presses, lines = remote_py(FILES_PUT, uart)
    eid = (res or {}).get("eid")
    print("entry          %s (holds %d)" % (eid, presses))
    if not eid:
        print("\n".join(lines[-8:]))
        return 1
    try:
        uart.cmd("ui drive open", 1.0)
        if not wait_screen(uart, "drive"):
            bad.append("drive screen not reached (%s)" % ui_screen(uart))
        rows, end = [], time.time() + 20.0
        while time.time() < end:
            state, rows = _drive_rows(uart)
            if any(r[1] == eid for r in rows):
                break
            time.sleep(1.0)
        row = next((r[0] for r in rows if r[1] == eid), None)
        print("list           %s" % ", ".join("%d:%s" % (r[0], r[2]) for r in rows))
        if row is None:
            bad.append("the vault file is not in the list")
            return 1
        for _ in range(len(rows)):
            uart.cmd("press 1", 0.3)                          # to the top
        for _ in range(row - 1):
            uart.cmd("press 2", 0.3)
        uart.cmd("press 4", 1.5)                              # OPEN
        state, _ = _drive_rows(uart)
        print("opened         %s" % state)
        if "mode file" not in state or "iv-fm-check.txt" not in state:
            bad.append("OPEN did not open the file: %s" % state)
        uart.cmd("press 4", 1.5)                              # DELETE: the kernel's band
        state, _ = _drive_rows(uart)
        if "mode delete" not in state:
            bad.append("DELETE did not ask: %s" % state)
        uart.cmd("press 3", 1.5)                              # KEEP
        state, rows = _drive_rows(uart)
        if "mode file" not in state or not any(r[1] == eid for r in rows):
            bad.append("KEEP did not keep the file: %s" % state)
        uart.cmd("press 4", 1.5)
        time.sleep(1.0)
        out = uart.cmd("long 4", 3.0)                         # hold B4 on the band: deleted
        end, rows = time.time() + 20.0, [(0, eid, "")]
        while time.time() < end and any(r[1] == eid for r in rows):
            time.sleep(1.0)
            _, rows = _drive_rows(uart)
        print("after hold     %s" % ", ".join("%d:%s" % (r[0], r[2]) for r in rows))
        if any(r[1] == eid for r in rows):
            bad.append("the hold did not delete the file: %s" % out.strip()[-120:])
        else:
            eid = None
        if "line one" in uart.cmd("ui", 0.6):
            bad.append("file content on the console")
    finally:
        uart.cmd("press 3", 1.0)
        uart.cmd("press 3", 1.0)
        if eid:
            uart.cmd("entry del %d" % eid, 2.0)
        ensure_unlocked(uart)
    for x in bad:
        print("FAIL", x)
    print("file manager:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def _msc_new(uart):
    m = re.search(r"new file (\S+)( too big)? \((\d+) B\)", uart.cmd("msc", 1.0))
    return (m.group(1), bool(m.group(2)), int(m.group(3))) if m and m.group(1) != "-" else None


def check_drivewrite(uart):
    """Files from the computer (vdrive.c): the desktop copies iv-in-check.txt (1.1 KB) onto the mounted drive;
    when the writes stop the device offers it (msc: new file, the drive screen in mode incoming); B3 drops it and
    the drive comes back without it; copied again, a hold of B4 keeps it as a vault file bound to
    file:iv-in-check.txt with the same bytes (read back from the drive after "msc files on"). A 5 KB file is
    offered only to drop. The entry is deleted at the end."""
    import random
    bad, eid = [], None
    ensure_unlocked(uart)
    content = bytes(random.Random(11).choice(b"abcdefghijklmnopqrstuvwxyz0123456789 \n") for _ in range(1100))

    def copy(name, data, timeout=60.0):
        end = time.time() + timeout
        while time.time() < end:
            d = drive()
            if d.get("mount"):
                out = ssh("printf %%s %s | base64 -d > %s && sync -f %s && echo @@OK" % (
                    shlex.quote(base64.b64encode(data).decode()), shlex.quote(d["mount"] + "/" + name),
                    shlex.quote(d["mount"])))
                return "@@OK" in out, out.strip()[-120:]
            time.sleep(1.0)
        return False, "drive not mounted"

    def offered(timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            n = _msc_new(uart)
            if n:
                return n
            time.sleep(1.0)
        return None

    try:
        uart.cmd("ui list", 1.0)
        ok, why = copy("iv-in-check.txt", content)
        print("copied         %s %s" % (ok, why if not ok else ""))
        if not ok:
            bad.append("the desktop could not write the drive: %s" % why)
            return 1
        n = offered()
        print("offered        %s; %s" % (n, _drive_rows(uart)[0]))
        if not n or n[0] != "iv-in-check.txt" or n[2] != len(content):
            bad.append("not offered as iv-in-check.txt / %d B: %s" % (len(content), n))
        time.sleep(3.0)
        if "mode incoming" not in _drive_rows(uart)[0]:
            bad.append("the drive screen did not take over: %s / %s" % (ui_screen(uart), _drive_rows(uart)[0]))
        uart.cmd("press 3", 1.5)                                  # DROP
        if _msc_new(uart):
            bad.append("B3 did not drop the file")
        got = _drive_read("iv-in-check.txt", 40.0, want=False)    # re-inserted, mounted again: gone (None)
        if got is not None:
            bad.append("the dropped file is still on the drive")
        ok, why = copy("iv-in-check.txt", content)
        n = offered()
        print("again          %s %s" % (ok, n))
        time.sleep(3.0)
        out = uart.cmd("long 4", 3.0)                             # hold B4: kept
        time.sleep(1.0)
        _, rows = _drive_rows(uart)
        mine = [r for r in rows if r[2] == "iv-in-check.txt"]
        if not mine:
            uart.cmd("ui drive open", 1.0)
            time.sleep(2.0)
            _, rows = _drive_rows(uart)
            mine = [r for r in rows if r[2] == "iv-in-check.txt"]
        eid = mine[0][1] if mine else None
        print("kept           entry %s (%s)" % (eid, out.strip()[-60:]))
        if not eid:
            bad.append("the hold did not keep the file")
        else:
            uart.cmd("msc files on", 1.0)
            time.sleep(2.0)
            got = _drive_read("iv-in-check.txt", 60.0)
            same = got is not None and got.encode() == content
            print("read back      %s bytes, same: %s" % (len(got) if got is not None else None, same))
            if not same:
                bad.append("the vault file differs from what was copied")
            uart.cmd("msc files off", 1.0)
            time.sleep(3.0)
        ok, why = copy("iv-big.bin", bytes(5000))
        n = offered()
        print("too big        %s" % (n,))
        if not n or not n[1]:
            bad.append("a 5000-byte file was not marked too big: %s" % (n,))
        out = uart.cmd("long 4", 2.0)
        if _msc_new(uart) is None:
            bad.append("a hold took a file that is too big")
        uart.cmd("press 3", 1.5)
        if _msc_new(uart):
            bad.append("the big file was not dropped")
        if any(x in uart.cmd("ui", 0.6) for x in ("abcdefgh",)):
            bad.append("file content on the console")
    finally:
        uart.cmd("msc drop", 1.0)
        uart.cmd("press 3", 1.0)
        if eid:
            uart.cmd("entry del %d" % eid, 2.0)
        ensure_unlocked(uart)
    for x in bad:
        print("FAIL", x)
    print("drive write:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


PAGE_RUN = r'''
import time
r = {}
def st(f):
    try:
        f()
        return "ok"
    except Exception as e:
        return getattr(e, "status", None) or str(e)
g = [("cpu", 17, "17%"), ("ram", 41, "6.1G"), ("5h", 63, "2h10"), ("week", 28, "3d")]
r["plain"] = st(lambda: dev.host_page(g, note="plain"))
def sas(code):
    print("@@PENDING", flush=True)
r["pair"] = dev.pair(show_sas=sas)
r["code"] = dev.check_device().get("code")          # v10: the fingerprint learned at the pairing
time.sleep(2.2)
r["off"] = st(lambda: dev.host_page(g))
print("@@HOSTTEXT", flush=True)
time.sleep(5)
r["sent"] = st(lambda: dev.host_page(g, note="Build finished: 0 warnings. The test run is still going, 31 of 40 "
                                             "checks done so far. Next: the browser tests."))
r["busy"] = st(lambda: dev.host_page(g))
time.sleep(2.2)
r["bad"] = dev.exchange(0x36, bytes([1, 0, 1, 50, 2]) + b"a\n" + bytes([0]))[0]
time.sleep(2.2)
r["again"] = st(lambda: dev.host_page(g + [("disk", 90, "10G fr")]))
print("@@SHOW", flush=True)
time.sleep(14)
print("@@RESULT " + json.dumps(r))
'''


def check_vix(uart):
    """Vix by the time of day and the season (ui_vix.c, geek theme): for each forced time of day and season the fox
    area of the idle screen looks different (day and evening may only differ by the face); the hat is on in winter
    and at New Year, and the lock screen gets its snow; "ui vix auto" follows the clock again. E-paper PNGs in ~/iv-tmp/vix_<name>.png. Ends in the
    theme it found."""
    bad = []
    uart.cmd("focus stop", 0.6)
    ensure_unlocked(uart)
    if ui_screen(uart) == "focus":
        uart.cmd("press 3", 1.5)                                      # the focus screen never turns idle: leave it
    was_geek = "mode geek" in uart.cmd("ui", 0.6)
    uart.cmd("ui geek", 2.0)
    uart.cmd("ui mood good", 0.6)                                      # her mood (check_vixmood) would hide it
    shots = {}
    cases = [(t, "plain") for t in ("night", "morning", "day", "evening")] + [("day", "winter"), ("evening", "newyear")]
    for tod, season in cases:
        ensure_unlocked(uart)                                         # the auto-lock may come during the run
        out = uart.cmd("ui vix %s %s" % (tod, season), 0.8)
        if "%s (forced), %s (forced)" % (tod, season) not in out:
            bad.append("ui vix %s %s: %s" % (tod, season, out.strip()[-120:]))
        want_hat = "hat on" if season != "plain" else "hat off"
        if want_hat not in out:
            bad.append("%s %s: expected %s (%s)" % (tod, season, want_hat, out.strip()[-80:]))
        uart.cmd("ui idle now", 1.0)
        if not wait_screen(uart, "idle", 20):
            bad.append("idle screen not reached (%s)" % ui_screen(uart))
            continue
        time.sleep(2.0)
        name = "%s_%s" % (tod, season)
        img = _fb(uart, os.path.expanduser("~/iv-tmp/vix_%s.png" % name), wait=1.0)
        k = img.width // 128                                          # fb_png scales the panel up
        shots[name] = img.crop((0, 56 * k, 128 * k, 96 * k)).tobytes()  # the fox with its props and hat
        uart.cmd("press 4", 1.0)                                      # back to the list (the idle screen ends)
        wait_screen(uart, "list", 20)
    names = list(shots)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            if shots[names[i]] == shots[names[j]] and {names[i], names[j]} != {"day_plain", "evening_plain"}:
                bad.append("the fox looks the same for %s and %s" % (names[i], names[j]))
    uart.cmd("ui vix day winter", 0.8)                                 # the lock screen: snow beside the dozing fox
    uart.cmd("ui lock", 1.5)
    if wait_screen(uart, "lock", 30):
        time.sleep(2.0)
        _fb(uart, os.path.expanduser("~/iv-tmp/vix_lock_winter.png"), wait=1.0)
    ensure_unlocked(uart)
    uart.cmd("ui mood auto", 0.6)
    out = uart.cmd("ui vix auto", 0.8)
    if "forced" in out:
        bad.append("ui vix auto left it forced: %s" % out.strip()[-80:])
    print("vix after auto %s" % out.strip().splitlines()[-1] if out.strip() else "?")
    if not was_geek:
        uart.cmd("ui strict", 2.0)
    print("vix by time and season:", "ok" if not bad else "%d problem(s)" % len(bad))
    for b in bad:
        print("FAIL", b)
    return 1 if bad else 0


def _vix_line(uart):
    out = uart.cmd("ui vix", 0.8)
    return next((x for x in out.splitlines() if x.startswith("vix ")), out.strip()[-160:])


def check_vixmood(uart):
    """Vix's mood, the poke and the status page (ui_vix.c, geek theme). Mood: one wrong PIN before an unlock makes
    her say so (console unlock, only with all 3 attempts left; the right PIN follows at once); the USB-loss lock off is
    "weaker settings"; every forced mood looks different. Poke: B1 on the idle screen keeps it up and changes her
    face, six pokes make her dizzy, a few seconds later she is herself again; B2 still continues. Page: beside the
    clock she is calm on the demo page and alert when a gauge is over 90 %. PNGs in ~/iv-tmp/mood_*.png."""
    bad = []
    v = uart.cmd("vault", 0.8)
    if "UNLOCKED" not in v and "attempts left 3" not in v:
        print("FAIL the vault is locked with an attempt used (%s): no PIN typed" % v.strip()[-80:])
        return 1
    uart.cmd("focus stop", 0.6)
    ensure_unlocked(uart)
    if ui_screen(uart) in ("focus", "menu"):
        uart.cmd("press 3", 1.5)
    info = uart.cmd("ui", 0.8)
    was_geek = "mode geek" in info
    uart.cmd("ui geek", 2.0)
    uart.cmd("ui mood auto", 0.6)
    uart.cmd("ui vix auto", 0.6)

    def idle():
        v = uart.cmd("vault", 0.6)
        if "UNLOCKED" not in v:
            if "attempts left 3" not in v:                       # never type a PIN once an attempt is used
                return False
            ensure_unlocked(uart)
        elif ui_screen(uart) in ("lock", "sleep"):                # unlocked on the console: B4 goes to the list
            uart.cmd("press 4", 1.5)
        if ui_screen(uart) != "idle":
            uart.cmd("ui idle now", 1.0)
        return wait_screen(uart, "idle", 20)

    def shot(name, box=None):
        img = _fb(uart, os.path.expanduser("~/iv-tmp/mood_%s.png" % name), wait=1.0)
        kk = img.width // 128
        x0, y0, x1, y1 = box or (0, 56, 128, 112)               # the fox, its props and the line under it
        return img.crop((x0 * kk, y0 * kk, x1 * kk, y1 * kk)).tobytes()

    # 1. the facts: wrong PIN, weaker settings. The wrong PIN goes through the console, never the PIN pad, and only
    # with all 3 attempts left; the right PIN follows on the console at once. Anything unexpected ends the check
    # before any other PIN is tried (a third wrong PIN would wipe the vault).
    pin = os.environ.get("IV_PIN", "")
    v = uart.cmd("vault", 0.8)
    if pin and "UNLOCKED" in v and "attempts left 3" in v:
        wrong = pin[:-1] + ("1" if pin[-1] != "1" else "2")
        uart.cmd("ui lock", 2.0)
        uart.cmd("vault unlock " + wrong, 3.0)
        v = uart.cmd("vault", 0.8)
        if "attempts left 2" not in v or "UNLOCKED" in v:
            print("FAIL one wrong PIN: %s; stopped, no more PINs tried" % v.strip()[-90:])
            return 1
        uart.cmd("vault unlock " + pin, 3.0)
        v = uart.cmd("vault", 0.8)
        if "UNLOCKED" not in v or "attempts left 3" not in v:
            print("FAIL the right PIN after the wrong one: %s; stopped, no more PINs tried" % v.strip()[-90:])
            return 1
        time.sleep(1.0)
        if idle():
            line = _vix_line(uart)
            if "mood pins" not in line:
                bad.append("after a wrong PIN: %s" % line)
            time.sleep(2.0)
            shot("pins")
    else:
        print("wrong PIN step skipped (%s)" % ("no IV_PIN" if not pin else v.strip()[-60:]))
    usb_was_on = "usb lock on" in uart.cmd("ui", 0.8)
    uart.cmd("ui usblock off", 1.0)
    if idle():
        line = _vix_line(uart)
        if "mood pins" not in line and "mood weaker" not in line and "mood blocked" not in line:
            bad.append("usb lock off: %s" % line)
    uart.cmd("ui usblock %s" % ("on" if usb_was_on else "off"), 1.0)
    print("mood now  %s" % _vix_line(uart))

    # 2. every mood looks different
    shots = {}
    for m in ("good", "old", "expires", "passwords", "backup", "weaker", "pins", "stranger", "blocked", "tamper"):
        if not idle():
            bad.append("idle screen not reached for mood %s" % m)
            continue
        out = uart.cmd("ui mood %s" % m, 0.8)
        if "mood %s (forced)" % m not in out:
            bad.append("ui mood %s: %s" % (m, out.strip()[-100:]))
        time.sleep(2.5)
        shots[m] = shot(m)
    names = list(shots)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            if shots[names[i]] == shots[names[j]]:
                bad.append("moods %s and %s look the same" % (names[i], names[j]))
    uart.cmd("ui mood good", 0.8)

    # 3. poke
    if idle():
        time.sleep(1.5)
        calm = shot("calm")
        uart.cmd("press 1", 1.5)
        line = _vix_line(uart)
        if ui_screen(uart) != "idle" or "pokes 1 (showing)" not in line:
            bad.append("one poke: screen %s, %s" % (ui_screen(uart), line))
        time.sleep(1.0)
        p1 = shot("poke1")
        if p1 == calm:
            bad.append("a poke changed nothing on the screen")
        for _ in range(5):
            uart.cmd("press 1", 1.3)
        line = _vix_line(uart)
        if "pokes 6 (showing)" not in line:
            bad.append("six pokes: %s" % line)
        time.sleep(1.0)
        p6 = shot("poke6")
        if p6 == p1:
            bad.append("the sixth poke looks like the first")
        time.sleep(7.0)
        line = _vix_line(uart)
        if "showing" in line or ui_screen(uart) != "idle":
            bad.append("after the poke: screen %s, %s" % (ui_screen(uart), line))
        uart.cmd("press 2", 1.5)
        if not wait_screen(uart, "list", 20):
            bad.append("B2 on the idle screen did not continue (%s)" % ui_screen(uart))

    # 4. the status page
    uart.cmd("ui hostinfo on", 0.6)
    uart.cmd("ui hosttext on", 1.0)
    uart.cmd("ui page demo", 0.8)
    if idle():
        time.sleep(3.0)
        line = _vix_line(uart)
        if "page worry 0" not in line:
            bad.append("demo page: %s" % line)
        head = (84, 13, 124, 45)
        h0 = shot("page_calm", head)
        uart.cmd("ui page alert", 0.8)
        time.sleep(13.0)                                          # changed gauges redraw at most every 10 s
        line = _vix_line(uart)
        if "page worry 2" not in line:
            bad.append("page with a gauge at 93 %%: %s" % line)
        h1 = shot("page_alert", head)
        if h1 == h0:
            bad.append("Vix beside the page looks the same at 93 %")
        uart.cmd("press 1", 1.5)
        time.sleep(1.0)
        shot("page_poke", (0, 224, 128, 240))
    uart.cmd("ui hosttext off", 0.8)
    uart.cmd("ui mood auto", 0.6)
    idle()
    if ui_screen(uart) == "idle":
        uart.cmd("press 4", 1.0)
    if not was_geek:
        uart.cmd("ui strict", 2.0)
    print("vix mood, poke and page:", "ok" if not bad else "%d problem(s)" % len(bad))
    for b in bad:
        print("FAIL", b)
    return 1 if bad else 0


def check_focus(uart):
    """Focus timer (ui_focus.c) with "focus fast on" (a minute lasts 5 s): it opens on "ready"; START runs a
    1-minute work part; when it ends the break starts by itself, then work round 2; PAUSE keeps the time, RESUME
    goes on; BACK leaves it running (the idle screen's status bar shows it); SKIP ends a part; skipping through the
    rounds ends in "done"; STOP goes back to "ready", round 1. E-paper PNGs in ~/iv-tmp/focus_*.png."""
    bad = []
    ensure_unlocked(uart)
    was_geek = "mode geek" in uart.cmd("ui", 0.6)
    uart.cmd("ui geek", 2.0)
    uart.cmd("focus stop", 0.6)

    def info():
        out = uart.cmd("focus", 0.5)
        return next((ln[9:] for ln in out.splitlines() if ln.startswith("focus    ")), out.strip()[-120:])

    def wait_info(want, timeout):
        t0, last = time.time(), ""
        while time.time() - t0 < timeout:
            last = info()
            if last.startswith(want):
                return last
            time.sleep(0.5)
        bad.append("focus: expected %r, got %r" % (want, last))
        return last

    def done_count():
        m = re.search(r"done (\d+)", info())
        return int(m.group(1)) if m else -1

    uart.cmd("focus fast on", 0.5)
    done0 = done_count()
    if not info().startswith("ready") or "fast" not in info():
        bad.append("focus fast: %s" % info())
    uart.cmd("focus open", 1.5)
    if not wait_screen(uart, "focus", 20):
        bad.append("focus screen not reached (%s)" % ui_screen(uart))
    _fb(uart, os.path.expanduser("~/iv-tmp/focus_ready.png"), wait=1.0)
    uart.cmd("focus start 1 1 2", 0.6)
    i = info()
    if not i.startswith("focus,") or "round 1 of 4" not in i:
        bad.append("after start: %s" % i)
    time.sleep(1.5)
    _fb(uart, os.path.expanduser("~/iv-tmp/focus_work.png"), wait=1.0)
    i = wait_info("break", 12)
    if done_count() != done0 + 1:
        bad.append("work part ended without counting it: %s" % i)
    time.sleep(1.0)
    _fb(uart, os.path.expanduser("~/iv-tmp/focus_break.png"), wait=1.0)
    i = wait_info("focus", 12)
    if "round 2 of 4" not in i:
        bad.append("after the break: %s" % i)
    uart.cmd("focus stop", 0.6)                                       # longer parts for the steps below
    uart.cmd("focus start 12 1 2", 0.6)                               # 60 s of work
    uart.cmd("press 4", 1.0)                                          # PAUSE
    a = info()
    _fb(uart, os.path.expanduser("~/iv-tmp/focus_paused.png"), wait=1.0)
    b = info()
    if "(paused)" not in a or a != b:
        bad.append("pause: %r then %r" % (a, b))
    uart.cmd("press 4", 1.0)                                          # RESUME
    if "(paused)" in info():
        bad.append("resume: %s" % info())
    uart.cmd("press 3", 1.5)                                          # BACK: it keeps going
    uart.cmd("ui idle now", 1.0)
    if wait_screen(uart, "idle", 20):
        time.sleep(1.5)
        img = _fb(uart, os.path.expanduser("~/iv-tmp/focus_idle.png"), wait=1.0)
        if img.crop((64, 0, 128, 14)).getextrema()[0] == 255:
            bad.append("idle status bar: nothing drawn on the right")
    else:
        bad.append("idle screen not reached (%s)" % ui_screen(uart))
    st = uart.cmd("sleep", 0.6)
    uart.cmd("ui lock", 1.5)                                          # the lock screen shows the timer too
    if wait_screen(uart, "lock", 30):
        time.sleep(2.0)
        _fb(uart, os.path.expanduser("~/iv-tmp/focus_lock.png"), wait=1.0)
    ensure_unlocked(uart)
    uart.cmd("focus skip", 0.8)                                       # end round 2 now: a break
    if not info().startswith("break"):
        bad.append("skip: %s" % info())
    for _ in range(8):                                                # on to round 4's long break
        if info().startswith("long break"):
            break
        uart.cmd("focus skip", 0.6)
    if not info().startswith("long break") or "round 4 of 4" not in info():
        bad.append("after skipping to round 4's end: %s" % info())
    uart.cmd("focus open", 1.0)
    uart.cmd("focus skip", 1.0)
    i = info()
    if not i.startswith("done"):
        bad.append("after the long break: %s" % i)
    wait_screen(uart, "focus", 20)
    time.sleep(1.0)
    _fb(uart, os.path.expanduser("~/iv-tmp/focus_done.png"), wait=1.0)
    uart.cmd("focus stop", 0.8)
    i = info()
    if not i.startswith("ready") or "round 1 of 4" not in i:
        bad.append("stop: %s" % i)
    uart.cmd("focus fast off", 0.5)
    ensure_unlocked(uart)
    if not was_geek:
        uart.cmd("ui strict", 2.0)
    print("sleep status while running: %s" % (st.strip().splitlines()[-1] if st.strip() else "?"))
    print("focus timer:", "ok" if not bad else "%d problem(s)" % len(bad))
    for b in bad:
        print("FAIL", b)
    return 1 if bad else 0


def check_page(uart):
    """Status page (HOST_PAGE, v9): the pairing stores the device's fingerprint code (v10, the app's unlock gate shows
    it), refused plain (17), refused with "pc text" off (4), accepted over the encrypted
    link once the owner switched it on; rate limit (6), a control character refused (5); the idle screen shows it in
    the FROM COMPUTER frame (e-paper PNG in ~/iv-tmp/page.png), a long note turns its page; locking drops it. Uses
    a pair store in /tmp, forgets the pairing and restarts the device afterwards (plain link again)."""
    bad = []
    ensure_unlocked(uart)
    uart.cmd("pair forget", 1.5)
    uart.cmd("ui hostinfo on", 0.8)
    uart.cmd("ui hosttext off", 0.8)
    code = PRELUDE + PAGE_RUN + "\ndev.close()\n"
    cmd = "cd $HOME/%s/host && INKVAULT_PAIR_STORE=%s python3 -u -c %s" % (PI, HW_STORE, shlex.quote(code))
    subprocess.run(SSH + ["rm -f %s" % HW_STORE], timeout=30)
    p = subprocess.Popen(SSH + [cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines, shown, flipped = [], "", ""
    for ln in p.stdout:
        ln = ln.rstrip("\n")
        if ln.startswith("@@PENDING"):
            time.sleep(1.5)
            for _ in range(20):                       # the kernel's band must be up before the hold counts
                k = uart.cmd("kc", 0.4)
                if "not armed" in k or "band shown" in k:
                    break
                time.sleep(0.3)
            uart.cmd("long 4", 1.6)
        elif ln.startswith("@@HOSTTEXT"):
            out = uart.cmd("ui hosttext on", 1.0) + uart.cmd("ui", 0.8)
            if "pc text on" not in out:
                bad.append("console could not switch pc text on: %s" % out.strip().splitlines()[-1:])
        elif ln.startswith("@@SHOW"):
            uart.cmd("ui idle now", 6.0)
            shown = uart.cmd("ui page", 0.8)
            uart.s.close()
            subprocess.run([sys.executable, os.path.join(ROOT, "firmware", "tools", "fb_png.py"),
                            os.path.expanduser("~/iv-tmp/page.png")], capture_output=True, timeout=120,
                           cwd=os.path.join(ROOT, "firmware", "tools"))
            uart.s.open()
            shown2 = uart.cmd("ui page", 0.8)
            time.sleep(6.5)
            flipped = uart.cmd("ui page", 0.8)
            m1, m2 = re.search(r"page (\d+)/(\d+)", shown2), re.search(r"page (\d+)/(\d+)", flipped)
            if not (m1 and m2 and int(m1.group(2)) >= 2 and m1.group(1) != m2.group(1)):
                bad.append("the long note did not turn its page: %s -> %s" % (shown2.strip()[-60:], flipped.strip()[-60:]))
        else:
            lines.append(ln)
    p.wait()
    r = next((json.loads(x[9:]) for x in reversed(lines) if x.startswith("@@RESULT ")), None) or {}
    print("page run     %s" % json.dumps(r))
    def page_line(out):
        return next((x.strip() for x in out.splitlines() if x.strip().startswith("page ")), "-")
    print("page shown   %s" % page_line(shown))
    print("page later   %s" % page_line(flipped))
    want = {"plain": 17, "pair": True, "off": 4, "sent": "ok", "busy": 6, "bad": 5, "again": "ok"}
    m = re.search(r"fp\s+([0-9A-Z]{4}-[0-9A-Z]{4})", uart.cmd("fp", 0.8))
    want["code"] = m.group(1) if m else "?"              # what the device shows = what the pairing stored
    for k, v in want.items():
        if r.get(k) != v:
            bad.append("%s: %r, expected %r" % (k, r.get(k), v))
    if r == {}:
        print("\n".join(lines[-8:]))
    if "5 gauges" not in shown or "note yes" not in shown or "shown yes" not in shown:
        bad.append("idle screen does not show the page: %s" % shown.strip()[-160:])
    lock(uart)
    if "page     none" not in uart.cmd("ui page", 0.8):
        bad.append("the page survived the lock")
    ensure_unlocked(uart)
    uart.cmd("ui hosttext off", 0.8)
    uart.cmd("pair forget", 1.5)
    subprocess.run(SSH + ["rm -f %s" % HW_STORE], timeout=30)
    rr = subprocess.run(["firmware/tools/build_flash.sh", "reset"], cwd=ROOT, capture_output=True, text=True,
                        timeout=300, env=dict(os.environ, BUILD_DIR=os.environ.get("BUILD_DIR", "/tmp/ivhil_dev"),
                                              GAMES=os.environ.get("GAMES", "ON")))
    if rr.returncode != 0:
        bad.append("reset after the check failed: %s" % rr.stderr.strip()[-120:])
    time.sleep(3.0)
    ensure_unlocked(uart)
    for b in bad:
        print("FAIL", b)
    print("status page:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0


def _unlock_console(uart):
    """Unlock on the console, only with all 3 attempts left (never the PIN pad); True when unlocked."""
    v = uart.cmd("vault", 0.8)
    if "UNLOCKED" in v:
        return True
    pin = os.environ.get("IV_PIN", "")
    if not pin or "attempts left 3" not in v:
        return False
    uart.cmd("vault unlock " + pin, 3.0)
    return "UNLOCKED" in uart.cmd("vault", 0.8)


def check_vixscene(uart):
    """Vix's new moments (geek theme): a computer the device does not know asking to resume the link turns her mood
    to "unknown PC" for the session (gone after a lock); the scared scene (first unlock after a tamper event) and the
    fox-fire after a backup (a still picture in colour, FULL refresh) show up. PNGs in ~/iv-tmp/scene_*.png."""
    from inkvault_agent.link import wire
    from inkvault_agent.link.device import Device
    bad = []
    if not _unlock_console(uart):
        print("FAIL the vault is locked with an attempt used, or no IV_PIN: no PIN typed")
        return 1
    was_geek = "mode geek" in uart.cmd("ui", 0.8)
    uart.cmd("ui geek", 2.0)
    uart.cmd("ui mood auto", 0.6)
    if ui_screen(uart) in ("lock", "sleep"):
        uart.cmd("press 4", 1.5)
    wait_screen(uart, "list", 25)
    with Device.open(auto_resume=False) as d:
        st, _ = d._raw_exchange(wire.CMD_PAIR_RESUME, os.urandom(8 + 16))
    if st != wire.NOT_FOUND:
        bad.append("resume of an unknown pairing: status %s, expected %s" % (st, wire.NOT_FOUND))
    time.sleep(1.0)
    uart.cmd("ui idle now", 1.0)
    wait_screen(uart, "idle", 25)
    line = _vix_line(uart)
    if "mood stranger" not in line:
        bad.append("after an unknown computer: %s" % line)
    time.sleep(2.0)
    _fb(uart, os.path.expanduser("~/iv-tmp/scene_stranger.png"), wait=1.0)
    uart.cmd("ui lock", 2.0)
    if not _unlock_console(uart):
        print("FAIL unlock after the lock")
        return 1
    if "mood stranger" in _vix_line(uart):
        bad.append("the unknown computer outlived the lock")
    if ui_screen(uart) in ("lock", "sleep"):
        uart.cmd("press 4", 1.5)
    wait_screen(uart, "list", 25)
    out = uart.cmd("ui scene scared", 1.0)
    if ui_screen(uart) != "message":
        bad.append("ui scene scared: screen %s (%s)" % (ui_screen(uart), out.strip()[-80:]))
    time.sleep(2.0)
    _fb(uart, os.path.expanduser("~/iv-tmp/scene_scared.png"), wait=1.0)
    uart.cmd("press 4", 1.5)
    wait_screen(uart, "list", 30)
    out = uart.cmd("ui scene foxfire", 1.0)
    if "FULL asked" not in out:
        bad.append("the fox-fire asked no FULL refresh (%s)" % out.strip()[-80:])
    time.sleep(24.0)                                              # the three-colour FULL refresh
    if ui_screen(uart) != "message":
        bad.append("fox-fire: screen %s" % ui_screen(uart))
    from PIL import Image
    path = os.path.expanduser("~/iv-tmp/scene_foxfire.png")
    _fb(uart, path, wait=1.0)
    img = Image.open(path).convert("RGB")                         # _fb gives grey levels: the red needs the PNG
    k = img.width // 128
    reds = sum(1 for x in range(0, 128 * k, k) for y in range(20 * k, 120 * k, k)
               if img.getpixel((x, y))[0] > 150 and img.getpixel((x, y))[1] < 80)
    if reds < 200:
        bad.append("fox-fire: only %d red pixels" % reds)
    uart.cmd("press 4", 1.5)
    wait_screen(uart, "list", 30)
    uart.cmd("ui lock", 1.5)
    if not was_geek:
        uart.cmd("ui strict", 2.0)
    print("vix scenes:", "ok" if not bad else "%d problem(s)" % len(bad))
    for b in bad:
        print("FAIL", b)
    return 1 if bad else 0


def _power(uart):
    out = uart.cmd("power", 0.8)
    m = re.search(r"cpu load (\d+)\.(\d) %.*light sleep (on|off) \((\d+)\); stop (on|off): (\d+), (\d+)\.(\d+) s"
                  r".*timer (\d+), a key (\d+), the console (\d+)", out)
    if not m:
        return None, out.strip()[-200:]
    g = m.groups()
    return {"load": int(g[0]) * 10 + int(g[1]), "sleeps": int(g[3]), "stops": int(g[5]),
            "stop_ms": int(g[6]) * 1000 + int(g[7]), "by_timer": int(g[8]), "by_console": int(g[10])}, out


def check_power(uart):
    """Low-power idle (idle.c, power.c). Light sleep: the loop waits for interrupts when idle, so the CPU is far from
    100 % busy; with 'power sleep off' it is 100 %. Stop 0: unlocked, USB-loss lock off, USB stopped and the console
    quiet for a minute, the chip stops a second at a time; the console's RX line wakes it (the first byte may be lost:
    an empty line goes first). Afterwards USB enumerates again and every setting is back."""
    bad = []
    p0, raw = _power(uart)
    if p0 is None:
        print("FAIL 'power' output: %s" % raw)
        return 1
    time.sleep(5.0)
    p1, _ = _power(uart)
    if p1["sleeps"] <= p0["sleeps"] or p1["load"] >= 900:
        bad.append("light sleep: %d -> %d WFIs, load %d.%d %%" % (p0["sleeps"], p1["sleeps"], p1["load"] // 10,
                                                                  p1["load"] % 10))
    uart.cmd("power sleep off", 0.6)
    time.sleep(2.0)
    p2, _ = _power(uart)
    uart.cmd("power sleep on", 0.6)
    if p2["load"] < 990:
        bad.append("sleep off: load %d.%d %%, expected 100 %%" % (p2["load"] // 10, p2["load"] % 10))
    print("light sleep: load %d.%d %% idle, %d.%d %% without" % (p1["load"] // 10, p1["load"] % 10,
                                                                 p2["load"] // 10, p2["load"] % 10))
    uart.cmd("ui lock", 1.5)                                      # a fresh unlock: the auto-lock counts from it
    if not _unlock_console(uart):
        print("FAIL the vault is locked with an attempt used, or no IV_PIN: no PIN typed")
        return 1
    usb_was_on = "usb lock on" in uart.cmd("ui", 0.8)
    try:
        uart.cmd("ui usblock off", 1.0)
        uart.cmd("usb stop", 1.0)
        time.sleep(75.0)                                          # a quiet minute, then Stop slices
        uart.cmd("", 0.5)
        uart.cmd("", 0.5)                                         # the first byte after a Stop may be lost
        p3, raw = _power(uart)
        if p3 is None:
            bad.append("no 'power' answer after the quiet minute: %s" % raw)
        else:
            print("stop: %d times, %d.%03d s, woken by the timer %d, the console %d" % (
                p3["stops"] - p2["stops"], (p3["stop_ms"] - p2["stop_ms"]) // 1000, (p3["stop_ms"] - p2["stop_ms"]) % 1000,
                p3["by_timer"], p3["by_console"]))
            if p3["stops"] - p2["stops"] < 5 or p3["by_console"] < 1:
                bad.append("stop: %s" % raw.strip()[-200:])
        if "UNLOCKED" not in uart.cmd("vault", 0.8):
            bad.append("the vault locked during the quiet minute (auto-lock 2 min)")
    finally:
        uart.cmd("", 0.5)
        uart.cmd("usb start", 1.0)
        time.sleep(5.0)
        if "CONFIGURED" not in uart.cmd("usb", 0.8):
            time.sleep(5.0)
        if "CONFIGURED" not in uart.cmd("usb", 0.8):
            bad.append("USB not configured again after the Stop test")
        if _unlock_console(uart):
            uart.cmd("ui usblock %s" % ("on" if usb_was_on else "off"), 1.0)
        else:
            bad.append("could not unlock to set the USB-loss lock back (now off)")
        uart.cmd("ui lock", 1.0)
    print("power:", "ok" if not bad else "%d problem(s)" % len(bad))
    for b in bad:
        print("FAIL", b)
    return 1 if bad else 0


MERGE_BODY = r"""
import json
from inkvault_app.vault import link as vlink
import os
dev.session()
for e in dev.entries():                                   # left over from an interrupted run
    if e[3] == "HIL merge note":
        dev.delete(e[0])
r = {"before": len(dev.entries())}
print("step put", flush=True)
eid = dev.put(0, 3, [(1, b"HIL merge note"), (5, b"comes back with a merge " + os.urandom(6).hex().encode())])
print("step backup", flush=True)
hdr, recs = vlink.backup(dev)
print("step delete", flush=True)
dev.delete(eid)
print("step merge", flush=True)
r["after_delete"] = len(dev.entries())
r["added"] = vlink.restore(dev, hdr, recs, merge=True)
ents = dev.entries()
r["after_merge"] = len(ents)
r["back"] = [e[0] for e in ents if e[3] == "HIL merge note"]
r["added_again"] = vlink.restore(dev, hdr, recs, merge=True)
r["after_again"] = len(dev.entries())
for x in r["back"]:
    dev.delete(x)
r["end"] = len(dev.entries())
print("@@RESULT " + json.dumps(r))
"""


def check_merge(uart):
    """Restore with merge (link v10): a test note is added, the vault backed up (needs backup words on the device),
    the note deleted; merging the backup adds exactly that note again under a new id and deletes nothing; merging
    the same backup again adds nothing (identical entries are skipped). The note is deleted at the end."""
    ensure_unlocked(uart)
    if "backup words: set" not in uart.cmd("backup", 0.8):
        print("FAIL no backup words on the device (device menu -> backup words)")
        return 1
    res, presses, lines = remote_py(MERGE_BODY, uart, timeout=300)
    print("merge       %s (holds %d)" % (res, presses))
    bad = []
    if not res:
        bad.append("no result: %s" % (lines or [""])[-8:])
    else:
        n = res["before"]
        if res["after_delete"] != n or res["added"] != 1 or res["after_merge"] != n + 1 or len(res["back"]) != 1:
            bad.append("first merge: %s" % res)
        if res["added_again"] != 0 or res["after_again"] != n + 1:
            bad.append("second merge added something: %s" % res)
        if res["end"] != n:
            bad.append("entries at the end %d, at the start %d" % (res["end"], n))
    for b in bad:
        print("FAIL", b)
    print("restore merge:", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0



CCID_RAW = "cd $HOME/%s/firmware/tools && python3 -u ccid_raw.py" % PI


def _ccid_iface():
    """CCID interface number of the board (class 0x0B), None = no smart-card interface."""
    num = None
    for ln in ssh("lsusb -v -d 1209:0001 2>/dev/null | grep -E 'bInterfaceNumber|bInterfaceClass'").splitlines():
        if "bInterfaceNumber" in ln:
            num = int(ln.split()[1])
        elif "bInterfaceClass" in ln and ln.split()[1] == "11":
            return num
    return None


def _ccid_run(uart, args, timeout=120):
    """Run ccid_raw.py on the uConsole; hold B4 (console `long 4`) when it asks. -> (rc, output lines)."""
    p = subprocess.Popen(SSH + ["%s %s" % (CCID_RAW, args)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = []
    end = time.time() + timeout
    for ln in p.stdout:
        ln = ln.rstrip("\n")
        lines.append(ln)
        if "hold B4 on the device" in ln:
            time.sleep(2.5)                               # the screen is up
            uart.cmd("long 4", 1.6)
        if time.time() > end:
            p.kill()
            break
    p.wait()
    return p.returncode, lines


def _ccid_gen(uart, slot, curve):
    """New key in a slot made on the device (`ccid gen`, B4); True when `ccid status` shows it."""
    uart.cmd("ccid gen %s %s" % (slot, curve), 1.2)
    time.sleep(1.5)
    uart.cmd("long 4", 1.6)
    want = "key %s %s" % (slot.upper(), "P-384" if curve == "p384" else "P-256")
    st = ""
    for _ in range(30):                                   # a full e-paper refresh holds the console ~20 s
        time.sleep(2.0)
        st = uart.cmd("ccid status", 2.0)
        if want in st and "pending no" in st:
            return True, ""
    return False, next((x for x in st.splitlines() if x.startswith("ccid:")), "no answer")


def check_piv(uart):
    """Smart card (build option CCID): the PKA self-test for P-256 and P-384; new keys in slots 9C (P-384) and 9D
    (P-256, then P-384) made on the device with B4; a 9C signature (SHA-384, PIN right before it) and 9D key
    agreements over the real USB CCID interface, each with B4, checked against the slot certificates with the
    computer's own crypto; with the default PIV PIN, the PIN blocked by three wrong tries and unblocked with the
    default PUK (RESET RETRY COUNTER, B4). Slot 9A is not touched. Skipped without CCID."""
    bad = []
    st = uart.cmd("ccid status", 2.0)
    if "ccid:" not in st:
        print("piv: not in this build (CCID=OFF) - skipped")
        return 0
    if not _unlock_console(uart):
        print("piv: device locked and the console PIN is not usable - FAIL")
        return 1
    iface = _ccid_iface()
    if iface is None:
        print("piv: no CCID interface on USB - FAIL")
        return 1
    for _ in range(40):                                   # pcscd holds the reader while a PC/SC client runs
        if ssh("systemctl is-active pcscd 2>/dev/null || true").strip() != "active":
            break
        time.sleep(3.0)
    out = uart.cmd("ccid selftest", 20.0)
    print("selftest       %s" % " | ".join(x.strip() for x in out.splitlines() if "ccid selftest" in x))
    if "ECDSA P-256" not in out or "ECDSA P-384" not in out or "ccid selftest: PASS" not in out:
        bad.append("selftest: %s" % out.strip()[-200:])
    for slot, curve in (("9c", "p384"), ("9d", "p256")):
        ok, line = _ccid_gen(uart, slot, curve)
        print("gen %s %s    %s" % (slot, curve, "ok" if ok else line))
        if not ok:
            bad.append("gen %s %s: %s" % (slot, curve, line))
    rc, lines = _ccid_run(uart, "sign --slot 9c --interface %d" % iface)
    print("sign 9C        %s" % " | ".join(x for x in lines if x.startswith(("key:", "GENERAL AUTHENTICATE ", "signature"))))
    if rc != 0 or not any("P-384" in x for x in lines) or not any("VERIFIED" in x for x in lines):
        bad.append("9C signature: %s" % lines[-3:])
    for curve in ("p256", "p384"):
        if curve == "p384":
            ok, line = _ccid_gen(uart, "9d", "p384")
            if not ok:
                bad.append("gen 9d p384: %s" % line)
        rc, lines = _ccid_run(uart, "ecdh --slot 9d --interface %d" % iface)
        print("ecdh 9D %s   %s" % (curve, " | ".join(x for x in lines if x.startswith(("key:", "GENERAL AUTHENTICATE ", "shared")))))
        if rc != 0 or not any("MATCHES" in x for x in lines):
            bad.append("9D key agreement %s: %s" % (curve, lines[-3:]))
    rc, lines = _ccid_run(uart, "apdu --interface %d 00A4040009A00000030800001000 0020008008313233343536FFFF" % iface)
    if not (lines and lines[-1].endswith("9000")):          # VERIFY with the published default PIN 123456
        print("unblock        skipped: the PIV PIN is not the default (left as it is)")
    else:
        rc, lines = _ccid_run(uart, "unblock --interface %d" % iface)
        print("unblock        %s" % " | ".join(x for x in lines if x.startswith(("three", "RESET RETRY COUNTER ", "VERIFY with", "PIN UNBLOCKED"))))
        if rc != 0 or not any("PIN UNBLOCKED" in x for x in lines):
            bad.append("PUK unblock: %s" % lines[-3:])
    st = uart.cmd("ccid status", 2.0)
    print("status         %s" % next((x for x in st.splitlines() if x.startswith("ccid:")), "no answer"))
    if "PIN tries 3" not in st or "PUK tries 3" not in st:
        bad.append("tries after the run: %s" % st.strip()[:160])
    for x in bad:
        print("FAIL", x)
    print("smart card (9C / 9D, P-384, PUK):", "ok" if not bad else "%d problem(s)" % len(bad))
    return 1 if bad else 0

CHECKS = {"piv": check_piv, "merge": check_merge, "vix": check_vix, "vixscene": check_vixscene, "power": check_power, "focus": check_focus, "vixmood": check_vixmood, "page": check_page, "files": check_files, "drivewrite": check_drivewrite, "clean": check_clean, "band": check_band, "usb": check_usb, "msc": check_msc, "lockcycle": check_lockcycle, "enroll": check_enroll,
          "gate": check_gate, "usbloss": check_usbloss, "idle": check_idle, "secure": check_secure,
          "put": check_put, "import": check_import, "pwcheck": check_pwcheck, "games": check_games,
          "order": check_order, "settings": check_settings, "pin": check_pin, "notes": check_notes,
          "pwage": check_pwage, "fp": check_fp, "proof": check_proof, "fido": check_fido, "webauthn": check_webauthn, "kconfirm": check_kconfirm, "isolation": check_isolation, "bootupd": check_bootupd, "listbuild": check_listbuild, "vdrive": check_vdrive, "duress": check_duress, "migrate": check_migrate,
          "signed": check_signed, "update": check_update}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("check", choices=sorted(CHECKS))
    ap.add_argument("--shot", help="secure: PNG of the e-paper while it shows the pairing code")
    a = ap.parse_args()
    board.require_lock(os.environ.get("IV_LOCK_OWNER", "qa"))
    uart = board.Uart()
    try:
        info = uart.cmd("info", 0.8)
        print("device:", next((x.strip() for x in info.splitlines() if "InkVault v" in x), "?"))
        if a.check == "secure":
            return check_secure(uart, shot=a.shot)
        return CHECKS[a.check](uart)
    finally:
        uart.close()


if __name__ == "__main__":
    sys.exit(main())
