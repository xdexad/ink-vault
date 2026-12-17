"""Device operations started from the UI: agent session, vault list / change / delete, TOTP import,
lock, pairing. One at a time, each in its own thread, with progress on the event bus:

    op {"id", "kind", "state": "running" | "device" | "done" | "failed", "message", ...}

"device" means the request is on the device screen: the UI says "Confirm on the device…".
The vault list cache holds public fields only (titles, user names, sites, TOTP parameters,
identity profile fields the device itself returns).
"""
import itertools
import json
import os
import re
import threading
import time

from inkvault_agent.link import LinkError, wire

from .devicemgr import NotConnected
from .vault import VaultError, link, parse_otpauth, put_request, url_to_site

OP_KINDS = ("session", "refresh", "put", "delete", "totp", "lock", "pair", "demo", "backup", "restore",
            "settings_restore", "settings", "setting", "audit", "import", "import_ssh", "export", "firmware")
OFFLINE = ("export",)          # files only: no device needed
SETTING_NAMES = ("mode", "autolock_s", "sleep_s", "tz_min", "full_refresh", "leds", "idle_s", "host_info",
                 "usb_lock", "list_order", "theme")
BACKUP_NAME = re.compile(r"^inkvault-backup-\d{8}-\d{6}\.(ivbak|pbbak)$")   # .pbbak: older app versions
EXPORT_FORMATS = {"browser": ".csv", "bitwarden": ".csv", "keepassxc": ".csv", "txt": ".txt", "json": ".json",
                  "totp-qr": ".html", "ssh": ""}


def export_dir():
    """Where exports go: ~/Downloads when it exists, else the home directory."""
    home = os.path.expanduser("~")
    d = os.path.join(home, "Downloads")
    return d if os.path.isdir(d) else home


def backup_dir():
    """Encrypted backup files (made by the device; the app cannot read them)."""
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "inkvault", "backups")


SETTINGS_SUFFIX = ".settings.json"   # next to a backup: the device settings when it was made (nothing secret)


def settings_path(name):
    return os.path.join(backup_dir(), name + SETTINGS_SUFFIX)


def backup_settings(dev):
    """The device settings the app can set again over the link (SETTINGS_SET), or None."""
    if not hasattr(dev, "settings"):
        return None
    try:
        cur = dev.settings()
    except (LinkError, ValueError):
        return None
    out = {}
    for k in SETTING_NAMES:
        v = cur.get(k)
        if v is None or v == "?":
            continue
        try:
            wire.encode_setting(k, v)
        except (wire.PlanError, AttributeError):  # device-only values (usb lock off, auto-lock off): not kept
            continue
        out[k] = v
    return out or None


def list_backups():
    from .vault import VaultError, backup_info, backup_split
    out = []
    try:
        names = sorted((n for n in os.listdir(backup_dir()) if BACKUP_NAME.match(n)), reverse=True)
    except OSError:
        return out
    for n in names[:50]:
        try:
            with open(os.path.join(backup_dir(), n), "rb") as f:
                hdr, recs = backup_split(f.read())
            out.append(dict(backup_info(hdr), name=n, records=len(recs), settings=os.path.exists(settings_path(n))))
        except (OSError, VaultError) as e:
            out.append({"name": n, "error": str(e)})
    return out


class Ops:
    def __init__(self, bus, devices):
        self.bus, self.devices = bus, devices
        self.entries = []             # public view of the vault (after a refresh)
        self.loaded = None
        self.current = None           # the running op (dict) or None
        self.pair_result = None
        self.device_settings = None   # dev.settings() after the last read / change
        self.audit = []               # device log records, oldest first (never a secret; newest 64 on the device)
        self.audit_loaded = None
        self._ids = itertools.count(1)
        self._mu = threading.Lock()

    def clear_caches(self):
        """Security: the public metadata of one InkVault (titles, sites, device log, device settings)
        does not stay in the app after it lost that device (another one, or forgotten)."""
        self.entries, self.loaded = [], None
        self.audit, self.audit_loaded = [], None
        self.device_settings = None
        self.devices.known_titles = []

    def state(self):
        with self._mu:
            cur = dict(self.current) if self.current else None
        return {"entries": self.entries, "loaded": self.loaded, "current": cur,
                "device_settings": self.device_settings,
                "audit": self.audit[-100:], "audit_loaded": self.audit_loaded,
                "backups": list_backups(), "backup_dir": _home_relative(backup_dir())}

    # -- start -----------------------------------------------------------------------

    def start(self, kind, body):
        """-> (ok, message). Input errors are reported before anything goes to the device."""
        if kind not in OP_KINDS:
            return False, "unknown operation"
        try:
            job = getattr(self, "_prep_" + kind)(body or {})
        except VaultError as e:
            return False, str(e)
        with self._mu:
            if self.current:
                return False, "busy: %s" % self.current["kind"]
            self.current = {"id": next(self._ids), "kind": kind, "state": "running", "message": ""}
        threading.Thread(target=self._run, args=(kind, job), name="op-" + kind, daemon=True).start()
        return True, "started"

    def _emit(self, **kw):
        with self._mu:                            # copy-on-write, /api/state may be reading the old dict
            self.current = dict(self.current, **kw)
            cur = dict(self.current)
        self.bus.publish("op", cur)

    def _on_pending(self):
        self._emit(state="device", message="Confirm on the device: hold B4 to allow, B1 to cancel.")

    def _run(self, kind, job):
        self._emit(state="running")
        try:
            msg = job(None) if kind in OFFLINE or self._in_bootloader(kind) else self.devices.use(kind, job)
            self._emit(state="done", message=msg or "done")
        except VaultError as e:
            self._emit(state="failed", message=str(e))
        except NotConnected as e:
            self._emit(state="failed", message="Device not connected: %s." % e)
        except LinkError as e:
            self._emit(state="failed", message=_plain(e))
        except wire.PlanError as e:               # refused by the library before anything was sent
            self._emit(state="failed", message=str(e))
        except Exception as e:                    # an op must never kill the daemon
            self._emit(state="failed", message="%s: %s" % (e.__class__.__name__, e))
        finally:
            self.current = None

    @staticmethod
    def _in_bootloader(kind):
        """A firmware update to a device that waits in its bootloader's update mode needs no firmware link."""
        if kind != "firmware":
            return False
        from inkvault_agent.link import fwupdate
        try:
            return fwupdate.find_port() is not None
        except ImportError:
            return False

    # -- jobs (prepared outside the device lock, run inside it) -------------------------------

    def _prep_session(self, body):
        def job(dev):
            link.session(dev, on_pending=self._on_pending)
            self._load(dev)
            return "Access allowed: %d entries." % len(self.entries)
        return job

    def _prep_refresh(self, body):
        def job(dev):
            self._load(dev)
            return "%d entries." % len(self.entries)
        return job

    def _prep_put(self, body):
        eid, etype, fields = put_request(body)

        def job(dev):
            new = link.put(dev, eid, etype, fields, on_pending=self._on_pending)
            self._load(dev)
            return ("Saved on the device." if eid else "Added on the device (id %d)." % new)
        return job

    def _prep_delete(self, body):
        try:
            eid = int(body.get("id"))
        except (TypeError, ValueError):
            raise VaultError("bad id")

        def job(dev):
            link.delete(dev, eid, on_pending=self._on_pending)
            self._load(dev)
            return "Deleted on the device."
        return job

    def _prep_totp(self, body):
        fields, label = parse_otpauth(body.get("uri"))
        body = {k: v for k, v in body.items() if k != "uri"}     # the URI is not kept anywhere
        try:
            eid = int(body.get("id") or 0)
        except (TypeError, ValueError):
            raise VaultError("bad id")
        if not eid:
            title = (body.get("title") or label["issuer"] or label["account"] or "2FA").strip()[:64]
            fields = [(1, title.encode("utf-8"))] + fields
            if body.get("site"):
                from .vault import T_URL, site_to_url
                fields.append((T_URL, site_to_url(str(body["site"])).encode()))
            etype = wire.ENTRY_TOTP
        else:
            etype = 0

        def job(dev):
            link.put(dev, eid, etype, fields, on_pending=self._on_pending)
            self._load(dev)
            return "2FA saved on the device."
        return job

    def _prep_import(self, body):
        """CSV export of a browser or password manager: new entries with one confirmation on the device per
        250 (IMPORT, firmware 0.14). The text is parsed here and dropped; only titles reach the log."""
        from inkvault_agent.link import csv_import
        text = body.get("csv")
        if not isinstance(text, str) or not text.strip():
            raise VaultError("no CSV text")
        try:
            fmt, entries, skipped = csv_import.parse(text)
        except (csv_import.ImportError_, ValueError) as e:
            raise VaultError(str(e))
        finally:
            body.pop("csv", None)
        if not entries:
            raise VaultError("no logins to import (%d rows skipped)" % len(skipped))
        for n, title, why in skipped:
            self.bus.publish("log", {"msg": "import: row %d %s skipped: %s" % (n, title, why)})

        def out(line):
            self.bus.publish("log", {"msg": "import: " + line})
            if line.startswith("added"):
                self._emit(state="running", message="Importing: " + line[7:])

        def pending():
            self._emit(state="device", message="Confirm on the device: IMPORT? hold B4 (B1 cancels).")

        def job(dev):
            added, dup = csv_import.import_entries(dev, entries, out=out, on_pending=pending)
            entries.clear()
            self._load(dev)
            msg = "%s export: %d new entries added" % (fmt.capitalize(), added)
            if dup or skipped:
                msg += ", %d already on the device, %d rows skipped (see the log)" % (len(dup), len(skipped))
            return msg + ". Delete the CSV file now: it holds the passwords in plain text."
        return job

    def _prep_import_ssh(self, body):
        """The private keys in ~/.ssh (or body "dir") as notes "ssh <file>", one confirmation; the key files
        stay where they are. Needs long notes (firmware 1.3, link v6)."""
        from inkvault_agent.link import ssh_keys
        d = body.get("dir") or "~/.ssh"
        if not isinstance(d, str):
            raise VaultError("bad directory")
        try:
            keys = ssh_keys.scan(d)
        except OSError as e:
            raise VaultError("cannot read %s: %s" % (d, e.strerror or e))
        if not keys:
            raise VaultError("no private keys in %s" % d)
        for k in keys:
            self.bus.publish("log", {"msg": "ssh import: %s %s %s%s" % (k["file"], k["kind"], k["fingerprint"],
                                                                      " (passphrase)" if k["encrypted"] else "")})

        def out(line):
            self.bus.publish("log", {"msg": "ssh import: " + line})

        def pending():
            self._emit(state="device", message="Confirm on the device: IMPORT? hold B4 (B1 cancels).")

        def job(dev):
            added, dup = ssh_keys.import_keys(dev, keys, out=out, on_pending=pending)
            keys.clear()
            self._load(dev)
            return "SSH keys: %d added, %d already on the device. The key files in %s are unchanged." % (
                added, len(dup), d)
        return job

    def _prep_firmware(self, body):
        """Firmware update (.ivfw, base64): the device's bootloader checks the signature before it erases
        anything (firmware/UPDATE_FORMAT.md). The running firmware is asked for update mode (hold B4); a
        device already in update mode (B1 + B4 at power-up, a cut-off update) is written directly."""
        import base64
        import binascii
        from inkvault_agent.link import fwupdate
        data = body.pop("ivfw_b64", None)
        if not isinstance(data, str) or not data:
            raise VaultError("no firmware file")
        try:
            blob = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError):
            raise VaultError("the firmware file did not arrive whole")
        try:
            m = fwupdate.parse(blob)
        except fwupdate.UpdateError as e:
            raise VaultError(str(e))
        what = "firmware %s (git %s, key %s%s)" % (m["version_str"], m["git"] or "-", m["key_id"],
                                                  ", development build" if m["dev"] else "")
        self.bus.publish("log", {"msg": "update: " + what})

        def out(line):
            self.bus.publish("log", {"msg": "update: " + line})

        last = [-1]

        def progress(done, total):
            pct = done * 100 // total
            if pct // 10 != last[0]:
                last[0] = pct // 10
                self._emit(state="running", message="Writing the firmware: %d%%" % pct)

        def pending():
            self._emit(state="device", message="Confirm on the device: UPDATE FIRMWARE? hold B4 (B1 cancels).")

        def job(dev):
            port = fwupdate.find_port()
            if not port:
                if dev is None:
                    raise VaultError("no device")
                try:
                    dev.enter_update(on_pending=pending)
                except LinkError as e:
                    raise VaultError("update mode refused on the device (%s)" % _plain(e))
                self.devices.gone("restarting into its update mode")
                self.clear_caches()
                self._emit(state="running", message="The device restarts into its update mode…")
                port = fwupdate.wait_port(40.0)
                if not port:
                    raise VaultError("the device's update mode did not appear (USB serial port \"%s\")"
                                     % fwupdate.PRODUCT)
            try:
                version = fwupdate.send(port, blob, m, progress=progress, out=out)
            except (fwupdate.UpdateError, OSError) as e:
                raise VaultError("update failed: %s. The device stays in update mode; the firmware it had "
                                 "is kept if the file was refused before writing." % e)
            self.devices.kick()
            return "Firmware %s installed; the device restarted. Unlock it with your PIN." % version
        return job

    def _prep_export(self, body):
        """Open one of the encrypted backups with the six words typed here, and write its entries for a browser
        or another password manager (or its SSH keys as files) into ~/Downloads. Clear text, mode 0600."""
        from inkvault_agent.link import LinkError as LErr, backupfile, export, ssh_keys
        name, fmt = str(body.get("name") or ""), str(body.get("format") or "")
        words = body.pop("words", None)
        if not BACKUP_NAME.match(name):
            raise VaultError("pick a backup from the list")
        if fmt not in EXPORT_FORMATS:
            raise VaultError("pick a format")
        if not isinstance(words, str):
            raise VaultError("the six backup words are needed")
        try:
            with open(os.path.join(backup_dir(), name), "rb") as f:
                blob = f.read()
        except OSError:
            raise VaultError("that backup file is gone")

        def job(_dev):
            nonlocal words
            self._emit(state="running", message="Opening the backup (a few seconds)…")
            try:
                info, entries = backupfile.decrypt(blob, words)
            except LErr as e:
                raise VaultError(str(e))
            finally:
                words = None
            stamp = time.strftime("%Y%m%d-%H%M%S")
            if fmt == "ssh":
                path = os.path.join(export_dir(), "inkvault-ssh-" + stamp)
                n = len(ssh_keys.export_keys(entries, path, out=lambda line: self.bus.publish(
                    "log", {"msg": "export: " + line})))
                entries.clear()
                if not n:
                    raise VaultError("no SSH keys in this backup")
                return "%d SSH keys written into %s (private keys, mode 0600). Copy them to ~/.ssh as needed." % (
                    n, _home_relative(path))
            text, skipped = export.render(entries, fmt, info)
            path = os.path.join(export_dir(), "inkvault-%s-%s%s" % (fmt, stamp, EXPORT_FORMATS[fmt]))
            export.write_private(path, text)
            n = len(entries) - len(skipped)
            entries.clear()
            return "%d %s written into %s (%s%s). It holds the secrets in clear text: import it, then delete " \
                   "it." % (n, "entry" if n == 1 else "entries", _home_relative(path), fmt,
                            ", %d not in this format" % len(skipped) if skipped else "")
        return job

    def _prep_lock(self, body):
        def job(dev):
            link.lock(dev)
            self.entries, self.loaded = [], None
            self.bus.publish("vault", self.state())
            return "Device locked."
        return job

    def _prep_pair(self, body):
        def show(sas):
            self._emit(state="device", sas=str(sas),
                       message="Compare the code with the device screen. Same: hold B4 there. Different: press B1.")

        def job(dev):
            if not dev.pair(show_sas=show):
                raise VaultError("This device firmware has no encrypted link yet. Pairing comes with the next firmware.")
            return "Paired: the link is encrypted."
        return job

    def _prep_demo(self, body):
        """First run: put the synthetic demo vault (host/demo_vault.json) on the device. Every new
        entry is confirmed on the device; entries already there are skipped."""
        from inkvault_agent.link import vault_loader
        count = [0]

        def pending():
            count[0] += 1
            self._emit(state="device", step=count[0],
                       message="Confirm on the device (%d): hold B4 to allow, B1 to skip." % count[0])

        def out(line):
            self.bus.publish("log", {"msg": "demo vault: " + " ".join(str(line).split())})

        def job(dev):
            added = vault_loader.load(dev, out=out, on_pending=pending)
            self._load(dev)
            return "Demo entries: %d added, %d on the device now." % (added, len(self.entries))
        return job

    def _prep_settings(self, body):
        def job(dev):
            if not hasattr(dev, "settings"):
                raise VaultError("This link library cannot read device settings yet.")
            try:
                self.device_settings = dev.settings()
            except LinkError as e:
                if getattr(e, "status", None) == 1:
                    raise VaultError("This device firmware cannot share its settings yet.")
                raise
            self.bus.publish("vault", self.state())
            return "Device settings read."
        return job

    def _prep_setting(self, body):
        name, value = body.get("name"), body.get("value")
        if name not in SETTING_NAMES:
            raise VaultError("unknown setting (PIN and wipe are device-only)")
        if name in ("leds", "host_info", "usb_lock"):
            if not isinstance(value, bool):
                raise VaultError("%s: on or off" % name)
        elif name in ("mode", "full_refresh", "list_order", "theme"):
            if not isinstance(value, str):
                raise VaultError("%s: text value" % name)
        elif not isinstance(value, int) or isinstance(value, bool):
            raise VaultError("%s: a number" % name)
        try:
            wire.encode_setting(name, value)          # the library's own check, before the device
        except (wire.PlanError, AttributeError) as e:
            raise VaultError(str(e) if isinstance(e, wire.PlanError) else "settings are not in this link library")

        def job(dev):
            new = dev.set_setting(name, value, on_pending=lambda: self._emit(
                state="device", message="Confirm on the device: hold B4 to change %s." % name.replace("_", " ")))
            self.device_settings = new if isinstance(new, dict) else dev.settings()
            self.bus.publish("vault", self.state())
            return "Changed on the device."
        return job

    def _prep_audit(self, body):
        """The device's own fill log. Needs the session (the device asks once per unlock)."""
        def job(dev):
            if not hasattr(dev, "audit"):
                raise VaultError("This link library cannot read the device log yet.")
            if not (self.devices.info or {}).get("session"):
                link.session(dev, on_pending=self._on_pending)
            after = self.audit[-1]["no"] if self.audit else 0
            try:
                recs = dev.audit(after=after)
            except LinkError as e:
                if getattr(e, "status", None) == 1:
                    raise VaultError("This device firmware has no fill log yet.")
                raise
            known = {r["no"] for r in self.audit}
            new = [_audit_public(r) for r in recs if r.get("no") not in known]
            if after and recs and min(r["no"] for r in recs) < after:      # device log restarted (wipe)
                self.audit = []
            self.audit = (self.audit + new)[-200:]
            self.audit_loaded = time.time()
            self.bus.publish("vault", self.state())
            return "%d new record%s from the device log." % (len(new), "" if len(new) == 1 else "s")
        return job

    def _prep_backup(self, body):
        def job(dev):
            hdr, recs = link.backup(dev, on_pending=lambda: self._emit(
                state="device", message="Confirm on the device: hold B4 to export the encrypted backup."))
            self._emit(state="running", message="Saving…")
            d = backup_dir()
            os.makedirs(d, mode=0o700, exist_ok=True)
            name = time.strftime("inkvault-backup-%Y%m%d-%H%M%S.ivbak")
            tmp = os.path.join(d, "." + name + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(hdr + b"".join(recs))
            os.replace(tmp, os.path.join(d, name))
            st = backup_settings(dev)
            if st:
                tmp = settings_path("." + name + ".tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump({"version": 1, "settings": st}, f, indent=1, sort_keys=True)
                os.replace(tmp, settings_path(name))
            self.bus.publish("vault", self.state())
            from .vault import backup_info
            return "Backup saved: %s (%d entries, encrypted by the device)." % (name, backup_info(hdr)["entries"])
        return job

    def _prep_settings_restore(self, body):
        """Put the device settings saved with a backup back: each setting that differs is changed with
        SETTINGS_SET, so the device shows old -> new and the owner holds B4 for every one."""
        name = str(body.get("name") or "")
        if not BACKUP_NAME.match(name):
            raise VaultError("pick a backup from the list")
        try:
            with open(settings_path(name), encoding="utf-8") as f:
                saved = json.load(f)["settings"]
        except (OSError, ValueError, KeyError, TypeError):
            raise VaultError("no settings were saved with that backup")
        if not isinstance(saved, dict):
            raise VaultError("no settings were saved with that backup")
        want = {}
        for k, v in saved.items():
            if k not in SETTING_NAMES:
                continue
            try:
                wire.encode_setting(k, v)
            except (wire.PlanError, AttributeError, TypeError, ValueError):
                continue
            want[k] = v

        def job(dev):
            if not hasattr(dev, "settings"):
                raise VaultError("This link library cannot read device settings yet.")
            cur = dev.settings()
            todo = [k for k in SETTING_NAMES if k in want and cur.get(k) is not None and cur.get(k) != want[k]]
            done = []
            for i, k in enumerate(todo):
                v = want[k]
                new = dev.set_setting(k, v, on_pending=lambda k=k, v=v, i=i: self._emit(
                    state="device", message="Confirm on the device: hold B4 to set %s to %s (%d of %d)." % (
                        k.replace("_", " "), v, i + 1, len(todo))))
                self.device_settings = new if isinstance(new, dict) else dev.settings()
                done.append(k.replace("_", " "))
            self.bus.publish("vault", self.state())
            if not done:
                return "The device settings are already as saved with the backup."
            return "Settings put back: %s." % ", ".join(done)
        return job

    def _prep_restore(self, body):
        from .vault import backup_split
        name = str(body.get("name") or "")
        merge = body.get("merge") is True
        if not BACKUP_NAME.match(name):
            raise VaultError("pick a backup from the list")
        try:
            with open(os.path.join(backup_dir(), name), "rb") as f:
                hdr, recs = backup_split(f.read())
        except OSError:
            raise VaultError("that backup file is gone")

        def progress(p, i, n):
            self._emit(state="running", message="%s %d/%d…" % ("Checking" if p == 0 else "Writing", i, n))

        def job(dev):
            count = link.restore(dev, hdr, recs, progress=progress, merge=merge, on_pending=lambda: self._emit(
                state="device", message="Confirm on the device: hold B4. If it asks, enter the six backup words "
                                        "there (never on this computer)."))
            try:
                self._load(dev)
            except LinkError:
                pass
            if merge:
                return "Merged: %d new entr%s added, nothing deleted." % (count, "y" if count == 1 else "ies")
            return "Restored: %d entries on the device." % count
        return job

    # -- helpers ---------------------------------------------------------------------------

    def _load(self, dev):
        out = []
        for eid, etype, flags, title in link.entries(dev):
            item = {"id": eid, "type": _tname(etype), "flags": flags, "title": title,
                    "password": bool(flags & 1), "has_note": bool(flags & 16), "totp": None}
            try:
                g = link.get(dev, eid)
            except LinkError:
                g = {}
            for k, v in g.items():
                if k in ("id", "type", "flags"):
                    continue
                item[k] = v
            item["site"] = url_to_site(item.pop("url", "")) if etype != wire.ENTRY_IDENTITY else ""
            if flags & 2 and not item.get("totp"):
                item["totp"] = {}
            out.append(item)
        self.entries, self.loaded = out, time.time()
        self.devices.known_titles = [e["title"] for e in out if e["type"] == "password"]
        self.bus.publish("vault", self.state())


AUDIT_KEYS = ("no", "time", "result", "reason", "kind", "step", "types", "done", "domain", "title", "note")


def _audit_public(r):
    out = {k: r.get(k) for k in AUDIT_KEYS}
    out["reason_text"] = wire.REASONS.get(r.get("reason")) if r.get("reason") else None
    return out


def _home_relative(p):
    home = os.path.expanduser("~")
    return "~" + p[len(home):] if p.startswith(home + os.sep) else p


def _tname(etype):
    from .vault import TYPE_NAMES
    return TYPE_NAMES.get(etype, str(etype))


def _plain(e):
    st = getattr(e, "status", None)
    return {wire.DENIED: "Refused on the device (or no answer within 60 s). Nothing was changed.",
            6: "The device is busy (another request, PIN entry or typing). Try again.",
            8: "The vault is locked: unlock it on the device.",
            9: "No access yet: allow the app on the device first.",
            10: "That entry is no longer on the device.",
            11: "The vault is full.",
            14: "No backup words on the device yet: set them up in the device menu (backup words) first.",
            15: "The device says this backup does not match (damaged, or other words).",
            12: "The device has no request waiting (it was cancelled or timed out)."}.get(st, "Device: %s." % e)
