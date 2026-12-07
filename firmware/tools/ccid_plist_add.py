#!/usr/bin/env python3
"""Let pcscd / libccid bind the InkVault smart-card reader (USB 1209:0001).

libccid only opens readers whose VID:PID is listed in its Info.plist; the pid.codes test PID of
InkVault is not (yet) there. Run ONCE on the test host, as root:

  sudo python3 ccid_plist_add.py            add 1209:0001 "InkVault Smart Card" (backup next to it)
  sudo python3 ccid_plist_add.py --undo     put the backup back
  then: sudo systemctl stop pcscd           (socket activation starts it again on the next use)

A libccid package upgrade overwrites the file (run it again then).
"""
import argparse
import os
import plistlib
import shutil
import sys

PLIST = "/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist"
BACKUP = PLIST + ".inkvault-backup"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--undo", action="store_true")
    ap.add_argument("--plist", default=PLIST)
    a = ap.parse_args()
    backup = a.plist + ".inkvault-backup"
    if a.undo:
        if not os.path.exists(backup):
            sys.exit("no backup found: nothing to undo")
        shutil.copy2(backup, a.plist)
        os.remove(backup)
        print("restored", a.plist)
        return
    with open(a.plist, "rb") as f:
        d = plistlib.load(f)
    v, p, n = d["ifdVendorID"], d["ifdProductID"], d["ifdFriendlyName"]
    if not (len(v) == len(p) == len(n)):
        sys.exit("unexpected Info.plist layout: nothing changed")
    for a_, b_ in zip(v, p):
        if a_.lower() == "0x1209" and b_.lower() == "0x0001":
            print("already listed: nothing to do")
            return
    if not os.path.exists(backup):
        shutil.copy2(a.plist, backup)
    v.append("0x1209")
    p.append("0x0001")
    n.append("InkVault Smart Card")
    tmp = a.plist + ".tmp"
    with open(tmp, "wb") as f:
        plistlib.dump(d, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, a.plist)
    print(f"added 1209:0001 to {a.plist} (backup: {backup}); now: sudo systemctl stop pcscd")


if __name__ == "__main__":
    main()
