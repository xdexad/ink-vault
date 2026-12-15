"""App settings: a small JSON file, written only when the user changes something in the app.

    $XDG_CONFIG_HOME/inkvault/settings.json   (default ~/.config/inkvault/settings.json, mode 0600)

Nothing secret is ever stored here (no PIN, password, token or vault content): only choices such as
the local model. Device settings live on the device and are not mirrored here. The status page's sources
(pagesources.py) keep only where to look: a repository name, a calendar file or address, a Maildir path or
an IMAP user and host (its password stays in ~/.netrc), and a command line. A calendar address with a secret
in it (a "private address") is kept here as given; the file is readable by its owner only.
"""
import json
import os
import shutil
import subprocess
import threading

import re

from .pagesources import REPO_RE, parse_mail

DEFAULTS = {
    "model": "1.7b",          # "1.7b" | "0.6b" | "off" (rules only)
    "model_autostart": False,  # start llama-server together with the daemon
    "device_uid": None,        # the owner's InkVault (GET_INFO uid); not a secret
    "open_on_connect": True,   # open the app window when this app's InkVault is plugged in
    "host_stats": True,        # CPU / RAM numbers on the device's idle screen
    "notify_fill": True,       # fixed notification codes on the idle screen, per kind
    "notify_clock": True,
    "notify_expiry": True,
    "notify_backup": True,
    "tz_follow": True,         # the device's time zone follows this computer's (asked on the device once)
    "host_page": True,         # the status page (protocol 9; the device shows it only with "pc text" on)
    "page_gauges": "cpu,ram,temp,limits",   # its gauges, in order (hostpage.GAUGES)
    "limits_file": None,       # usage-limits JSON (None = $XDG_CONFIG_HOME/inkvault/limits.json)
    "page_ci_repo": "",        # gauge "ci": GitHub repository "owner/name" (through gh's own login)
    "page_ics": "",            # gauge "next": an .ics file path or an https:// (webcal://) address
    "page_mail": "",           # gauge "mail": a Maildir path or imaps://user@host[:port][/mailbox]
    "page_cmd": "",            # gauge "cmd": a command line (settings file only, never through the app API)
    "device_tofu": True,       # remember the first InkVault seen; off after "forget" (set up by hand)
}
CHOICES = {"model": ("1.7b", "0.6b", "off"), "model_autostart": (True, False), "device_tofu": (True, False),
           "open_on_connect": (True, False), "host_stats": (True, False), "notify_fill": (True, False),
           "notify_clock": (True, False), "notify_expiry": (True, False), "notify_backup": (True, False),
           "tz_follow": (True, False), "host_page": (True, False)}
PAGE_GAUGES = ("cpu", "ram", "temp", "disk", "limits", "ci", "next", "mail", "cmd")
UID_RE = re.compile(r"^(MOCK|[0-9A-F]{8}-[0-9A-F]{8}-[0-9A-F]{8})$")


def _valid(k, v):
    if k == "device_uid":
        return v is None or (isinstance(v, str) and bool(UID_RE.match(v)))
    if k == "page_gauges":
        return isinstance(v, str) and all(n in PAGE_GAUGES for n in v.split(",") if n) and len(v) <= 64
    if k == "limits_file":
        return v is None or (isinstance(v, str) and 0 < len(v) <= 4096 and "\0" not in v)
    if k in ("page_ci_repo", "page_ics", "page_mail", "page_cmd"):
        return isinstance(v, str) and (not v.strip() or _valid_source(k, v.strip()))
    return k in CHOICES and v in CHOICES[k]


def _plain(v, n):
    return len(v) <= n and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in v)


def _valid_source(k, v):
    if k == "page_ci_repo":
        return bool(REPO_RE.match(v))
    if k == "page_ics":
        if "://" in v:
            low = v.lower()
            return (low.startswith("https://") or low.startswith("webcal://")) and _plain(v, 4096) and " " not in v
        return _plain(v, 4096)
    if k == "page_mail":
        try:
            parse_mail(v)
            return _plain(v, 4096)
        except ValueError:
            return False
    return _plain(v, 1024)                       # page_cmd


def path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "inkvault", "settings.json")


class Settings:
    def __init__(self, bus=None):
        self.bus = bus
        self.values = dict(DEFAULTS)
        self.error = None
        self.system = system_state()
        self._mu = threading.Lock()
        self._load()

    def _load(self):
        try:
            with open(path(), encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as e:
            self.error = "settings file ignored: %s" % e.__class__.__name__
            return
        for k, v in (data.items() if isinstance(data, dict) else ()):
            if k in DEFAULTS and _valid(k, v):
                self.values[k] = v

    def get(self, key):
        return self.values[key]

    def update(self, changes):
        """-> (ok, message). Unknown keys or values are refused; the file is written atomically."""
        if not isinstance(changes, dict) or not changes:
            return False, "nothing to change"
        for k, v in changes.items():
            if k not in DEFAULTS or not _valid(k, v):
                return False, "bad setting %s" % k
        with self._mu:
            new = dict(self.values)
            new.update(changes)
            p = path()
            os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
            tmp = p + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(new, f, indent=1)
            os.replace(tmp, p)
            self.values = new
        self.system = system_state()
        if self.bus:
            self.bus.publish("settings", self.state())
        return True, "saved"

    def state(self):
        return {"values": dict(self.values), "file": _home_relative(path()), "error": self.error,
                "system": self.system}


def _home_relative(p):
    home = os.path.expanduser("~")
    return "~" + p[len(home):] if p.startswith(home + os.sep) else p


def system_state():
    """Read-only facts the Settings page shows (changing them is done outside the app)."""
    out = {"autostart": None, "hotkeys": []}
    if shutil.which("systemctl"):
        try:
            r = subprocess.run(["systemctl", "--user", "is-enabled", "inkvaultd"], capture_output=True,
                               text=True, timeout=3)
            out["autostart"] = r.stdout.strip() or "not installed"
        except Exception:
            pass
    rc = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config"),
                      "labwc", "rc.xml")
    try:
        import re
        with open(rc, encoding="utf-8") as f:
            text = f.read()
        for key, cmd in re.findall(r'<keybind key="([^"]+)">\s*<action name="Execute" command="([^"]*inkvault_app[^"]*)"', text):
            what = "fill" if cmd.rstrip("'\" ").endswith("fill") else "open" if "open" in cmd else "?"
            out["hotkeys"].append({"key": _pretty_key(key), "action": what})
    except OSError:
        pass
    out["hotkeys"].sort(key=lambda h: (h["action"] != "fill", not h["key"].startswith("Ctrl")))
    return out


def _pretty_key(k):
    names = {"W": "Super", "C": "Ctrl", "A": "Alt", "S": "Shift"}
    parts = k.split("-")
    return "+".join([names.get(p, p) for p in parts[:-1]] + [parts[-1].upper()])
