"""Command line for the link library (run from host/):

    python3 -m inkvault_agent.link info [--mock]
    python3 -m inkvault_agent.link verify            is it the device this computer paired with? (also locked)
    python3 -m inkvault_agent.link fill PLAN.json [--mock] [--delay S] [--yes]
    python3 -m inkvault_agent.link load-vault [--vault host/demo_vault.json] [--base demo.example]
    python3 -m inkvault_agent.link import-csv EXPORT.csv [--dry-run]
    python3 -m inkvault_agent.link import-ssh [DIR] [--dry-run]
    python3 -m inkvault_agent.link backup-info BACKUP.ivb
    python3 -m inkvault_agent.link export BACKUP.ivb --format browser|bitwarden|keepassxc|txt|json|totp-qr -o OUT
    python3 -m inkvault_agent.link export-ssh BACKUP.ivb -o DIR
    python3 -m inkvault_agent.link update FIRMWARE.ivfw
    python3 -m inkvault_agent.link boot-update BOOTLOADER.ivbl

`import-csv` adds the logins of a browser or password manager CSV export (Chrome, Edge, Firefox, Safari,
Bitwarden, KeePassXC, 1Password, Proton Pass, Dashlane, LastPass) with one confirmation on the device per 250 entries; entries whose title is already
on the device are skipped. Delete the export file afterwards: it holds every password in plain text.

`import-ssh` stores the private keys of DIR (default ~/.ssh) as notes "ssh <file>", with one confirmation;
the key files stay where they are. `export` and `export-ssh` open an encrypted backup made by the device
(desktop app or `inkvault_link.py backup`) with the six backup words, typed here, and write its entries
for a browser or another password manager, or its SSH keys back as key files. Both write clear-text
secrets (mode 0600): delete them when done. `--words-stdin` reads the words from standard input.

`update` installs a signed firmware file: the running firmware is asked for update mode (hold B4 on the
device), then the device's bootloader checks the signature and takes the file over USB; the vault stays.
A device that does not start any more: hold B1 and B4 while plugging it in (update mode without firmware).

`boot-update` replaces the bootloader itself (firmware 1.5 and later): the signed .ivbl file goes to the device,
which checks it against the keys of its installed bootloader and asks "NEW BOOTLOADER?" (hold B4). Keep the
device powered: the copy takes about 0.2 s, and a power cut in that time leaves no bootloader (ST-LINK needed).

`fill` sends the plan, waits for the owner's decision on the device and then types every
non-"other" field in plan order, waiting --delay seconds before each one (time to focus the
field by hand; the real host agent focuses it itself).
"""
import argparse
import json
import sys
import time

from . import Device, LinkError, MockDevice, Refused, wire


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m inkvault_agent.link")
    ap.add_argument("cmd", choices=["info", "fill", "load-vault", "import-csv", "import-ssh", "backup-info", "export",
                                    "export-ssh", "update", "verify", "boot-update"])
    ap.add_argument("plan", nargs="?", help="fill plan v1 JSON file ('-' = stdin) / import-csv: the CSV file / "
                                            "import-ssh: the key directory / export: the backup file")
    ap.add_argument("-o", "--output", help="export: the file to write / export-ssh: the directory")
    ap.add_argument("--format", default="browser", help="export: browser, bitwarden, keepassxc, txt, json or totp-qr (QR codes of the 2FA secrets, HTML)")
    ap.add_argument("--force", action="store_true", help="export: overwrite existing files")
    ap.add_argument("--words-stdin", action="store_true", help="export: read the six backup words from stdin")
    ap.add_argument("--mock", action="store_true", help="MockDevice with host/demo_vault.json")
    ap.add_argument("--vault", help="mock vault file")
    ap.add_argument("--yes", action="store_true", help="mock: allow without asking")
    ap.add_argument("--port", help="serial port of the device (default: find it)")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds before each field")
    ap.add_argument("--base", help="load-vault: demo domain for the *.localhost URLs (e.g. a public demo domain)")
    ap.add_argument("--dry-run", action="store_true", help="import-csv: list what would be added, change nothing")
    a = ap.parse_args(argv)

    if a.cmd in ("backup-info", "export", "export-ssh"):          # files only, no device
        return backup_cmd(ap, a)
    if a.cmd == "update":
        return update_cmd(ap, a)
    if a.cmd == "import-ssh":
        from . import ssh_keys
        try:
            keys = ssh_keys.scan(a.plan)
        except OSError as e:
            print("error: %s" % e)
            return 1
        for k in keys:
            print("key    %-22s %-12s %s%s" % (k["file"], k["kind"], k["fingerprint"] or "-",
                                             "  (passphrase)" if k["encrypted"] else ""))
        if not keys:
            print("no private keys in %s" % (a.plan or "~/.ssh"))
            return 0
    if a.cmd == "import-csv":
        if not a.plan or a.mock:
            ap.error("import-csv needs a CSV file and the device")
        from . import csv_import
        try:
            fmt, entries, skipped = csv_import.read(a.plan)
        except (OSError, UnicodeDecodeError, csv_import.ImportError_) as e:
            print("error: %s" % e)
            return 1
        print("%s export: %d logins, %d rows skipped" % (fmt, len(entries), len(skipped)))
        for n, title, why in skipped:
            print("skip   row %d %s: %s" % (n, title, why))

    dev = MockDevice(vault=a.vault, approve=True if a.yes else "ask") if a.mock else Device.open(a.port)
    try:
        if a.cmd == "verify":                      # also while locked: check the device before the PIN
            r = dev.check_device()
            msg = {"verified": "verified: the same device this computer paired with (fresh signature checked)",
                   "different": "DIFFERENT DEVICE: not the one this computer paired with (%s). Do not type the PIN."
                                % r.get("why", "?"),
                   "unknown": "not checked: this computer has no proof key for this device (pair it, or unlock "
                              "once so a pairing from before firmware 1.5 learns it)",
                   "unsupported": "not checked: firmware %s has no device proof (1.5 and later)" % r.get("firmware")}
            print(msg.get(r["state"], r["state"]))
            return {"verified": 0, "different": 3}.get(r["state"], 2)
        if a.cmd == "boot-update":
            if not a.plan or a.mock:
                ap.error("boot-update needs a .ivbl file and the device")
            blob = open(a.plan, "rb").read()
            try:
                r = dev.boot_update(blob, on_pending=lambda: print("  confirm on the device: hold B4", flush=True))
            except LinkError as e:
                print("not installed: %s" % e)
                return 1
            print("bootloader %d installed (was %d, %s key%s); it runs from the next restart" % (
                r["version"], r["current"], r["key"], ", development bootloader" if r["dev_boot"] else ""))
            return 0
        if a.cmd == "info":
            for k, v in dev.info().items():
                print("%-14s %s" % (k, v))
            return 0
        if a.cmd == "import-csv":
            added, dup = csv_import.import_entries(
                dev, entries, dry_run=a.dry_run,
                on_pending=lambda: print("  confirm on the device: hold B4", flush=True))
            print("%d entries added, %d already there or too long" % (added, len(dup)))
            if not a.dry_run:
                print("now delete %s: it holds the passwords in plain text" % a.plan)
            return 0
        if a.cmd == "import-ssh":
            added, dup = ssh_keys.import_keys(
                dev, keys, dry_run=a.dry_run,
                on_pending=lambda: print("  confirm on the device: hold B4", flush=True))
            print("%d keys added, %d already there" % (added, len(dup)))
            return 0
        if a.cmd == "load-vault":
            if a.mock:
                ap.error("load-vault needs the device")
            from .vault_loader import load
            n = load(dev, a.vault, on_pending=lambda: print("  confirm on the device: hold B4", flush=True),
                     base=a.base)
            print("%d entries added" % n)
            return 0
        if not a.plan:
            ap.error("fill needs a plan file")
        plan = json.load(sys.stdin if a.plan == "-" else open(a.plan, encoding="utf-8"))
        try:
            fs = dev.fill_begin(plan, on_pending=lambda: print("confirm on the device: hold B4 (B1 refuses)",
                                                               flush=True))
        except Refused as e:
            print("refused: %s (reason %d)" % (e, e.reason))
            return 2
        print("allowed: entry %r, %d fields" % (fs.entry_title, fs.n))
        with fs:
            for i, t in enumerate(fs.types):
                if not t:
                    continue
                time.sleep(a.delay)
                last = i == max(j for j, x in enumerate(fs.types) if x)
                submit = plan.get("submit") == "enter" and last
                ok = fs.type_field(i, after="none" if submit else None)
                print("  field %d %-16s %s" % (i, wire.FIELD_NAMES[t], "typed" if ok else "empty on the device"))
                if submit:
                    fs.submit()                        # Enter only after the last value (focus checked by the agent)
                    print("  submit (Enter)")
        return 0
    except (LinkError, wire.PlanError) as e:
        print("error: %s" % e)
        return 1
    finally:
        dev.close()


def update_cmd(ap, a):
    from . import fwupdate
    if not a.plan:
        ap.error("update needs a firmware file (.ivfw)")
    try:
        blob = open(a.plan, "rb").read()
        last = [0]

        def progress(sent, total):
            pct = 100 * sent // total
            if pct >= last[0] + 10 or sent == total:
                last[0] = pct
                print("  %3d%%  %d of %d bytes" % (pct, sent, total), flush=True)
        fwupdate.update(blob, open_device=lambda: Device.open(a.port), progress=progress,
                        on_pending=lambda: print("  confirm on the device: hold B4", flush=True))
        return 0
    except (fwupdate.UpdateError, LinkError, OSError) as e:
        print("error: %s" % e)
        return 1


def backup_cmd(ap, a):
    import getpass
    from . import backupfile, export, ssh_keys
    if not a.plan:
        ap.error("%s needs a backup file" % a.cmd)
    try:
        blob = open(a.plan, "rb").read()
        if a.cmd == "backup-info":
            hdr, recs = backupfile.split(blob)
            h = backupfile.header(hdr)
            made = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(h["created"])) if h["created"] else "unknown"
            print("InkVault backup, made %s by firmware %s: %d entries, %d records" % (made, h["firmware"],
                                                                                      h["entries"], len(recs)))
            return 0
        if not a.output:
            ap.error("%s needs -o" % a.cmd)
        if a.cmd == "export" and a.format not in export.FORMATS:
            ap.error("--format: one of %s" % ", ".join(export.FORMATS))
        words = sys.stdin.readline() if a.words_stdin else getpass.getpass(
            "the six backup words (hidden; they are typed on this computer): ")
        info, entries = backupfile.decrypt(blob, words)
        if a.cmd == "export-ssh":
            n = len(ssh_keys.export_keys(entries, a.output, force=a.force))
            print("%d keys written into %s" % (n, a.output))
            return 0
        text, skipped = export.render(entries, a.format, info)
        export.write_private(a.output, text, force=a.force)
        for t in skipped:
            print("skip   %s (not in this format)" % t)
        print("%d entries written into %s (%s, clear text: delete it when done)" % (
            len(entries) - len(skipped), a.output, a.format))
        return 0
    except FileExistsError as e:
        print("error: %s exists (--force overwrites)" % e.filename)
    except (LinkError, OSError) as e:
        print("error: %s" % e)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
