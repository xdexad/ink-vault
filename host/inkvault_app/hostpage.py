"""The computer's status page on the device's idle screen (HOST_PAGE, link protocol 9).

Unlike HOST_STATUS (numbers and fixed codes only), the page carries this computer's own words: up to six
gauges (label, percent, short text) and one note. The device shows them only inside an inverted
"FROM COMPUTER" frame on the idle screen, only from a paired computer over the encrypted link, only while
unlocked, and only after the owner switched "pc text" on with a hold. Locking drops the page on the device.

Gauges, in the order of the setting "page_gauges":
    cpu    CPU load since the last sample
    ram    memory in use (text: GiB in use)
    temp   the hottest thermal zone (/sys/class/thermal; bar 0..100 C)
    disk   the root file system (text: free space)
    limits usage-limit windows from a JSON file (below), one gauge per window
    ci     the latest GitHub Actions run of a repository (pagesources.py; through `gh`)
    next   the next calendar event of the next 24 h from an .ics file or address (pagesources.py)
    mail   unread mail in a Maildir or an IMAP mailbox (pagesources.py; password only from ~/.netrc)
    cmd    gauges printed by a command the owner configured (pagesources.py); as many as are left free

The device shows at most six gauges; the rest are left out. A source that fails shows a short reason
(pagesources.py) and never stops the page.

Usage-limits file ($XDG_CONFIG_HOME/inkvault/limits.json, or the setting "limits_file"); any tool can write it:

    {"updated": 1765750000,
     "windows": [{"label": "5h", "used_pct": 23.5, "resets_at": 1765760000},
                 {"label": "week", "used_pct": 41.2, "resets_at": 1766300000}]}

    label      up to 8 characters
    used_pct   0..100
    resets_at  unix seconds (optional): the gauge text says when the window resets
    updated    unix seconds (optional): a file older than LIMITS_STALE_S is ignored

Windows whose reset time has passed are left out. The note comes from `ctl note "text"` or POST /api/page/note.
"""
import json
import os
import shutil
import threading
import time

from .devicemgr import NotConnected
from .hoststatus import Load
from .pagesources import MAX_GAUGES, PageSources

SEND_EVERY_S = 30
LIMITS_STALE_S = 6 * 3600
GAUGES = ("cpu", "ram", "temp", "disk", "limits", "ci", "next", "mail", "cmd")
DEFAULT_GAUGES = "cpu,ram,temp,limits"
UNKNOWN_COMMAND, DENIED, VALUE, BUSY, LOCKED, NOT_PAIRED = 1, 4, 5, 6, 8, 17
RETRY_S = 300              # switched off on the device / not paired: ask again after this long


def limits_path(settings=None):
    p = settings.get("limits_file") if settings else None
    if p:
        return os.path.expanduser(p)
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "inkvault", "limits.json")


def until(t, now=None):
    """'45m', '2h10', '3d' until t; '' if unknown."""
    if not t:
        return ""
    s = int(t - (now if now is not None else time.time()))
    if s <= 0:
        return "now"
    if s < 3600:
        return "%dm" % max(1, s // 60)
    if s < 86400:
        return "%dh%02d" % (s // 3600, (s % 3600) // 60)
    return "%dd" % (s // 86400) if s < 10 * 86400 else ">9d"


def read_limits(path, now=None):
    """[(label, pct, text)] from the limits file; [] when missing, unreadable or stale."""
    now = time.time() if now is None else now
    try:
        with open(path) as f:
            d = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(d, dict):
        return []
    upd = d.get("updated")
    if isinstance(upd, (int, float)) and now - upd > LIMITS_STALE_S:
        return []
    out = []
    for w in d.get("windows") or []:
        if not isinstance(w, dict):
            continue
        label = str(w.get("label") or "")[:8]
        pct = w.get("used_pct")
        if not label or not isinstance(pct, (int, float)):
            continue
        reset = w.get("resets_at")
        if isinstance(reset, (int, float)) and reset <= now:
            continue                              # the window is over: its numbers no longer hold
        out.append((label, max(0, min(100, round(pct))), until(reset, now) if isinstance(reset, (int, float)) else ""))
    return out


def temp_c():
    best = None
    try:
        zones = os.listdir("/sys/class/thermal")
    except OSError:
        return None
    for z in zones:
        if not z.startswith("thermal_zone"):
            continue
        try:
            with open("/sys/class/thermal/%s/temp" % z) as f:
                v = int(f.read().strip()) / 1000.0
        except (OSError, ValueError):
            continue
        if -40 < v < 150 and (best is None or v > best):
            best = v
    return best


def ram_used_gib():
    m = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, _, rest = line.partition(":")
            m[k] = int(rest.split()[0])
    return (m["MemTotal"] - m["MemAvailable"]) / 1048576.0, m["MemTotal"] / 1048576.0


def size_str(b):
    for unit, n in (("T", 1 << 40), ("G", 1 << 30), ("M", 1 << 20)):
        if b >= n:
            v = b / n
            return ("%.1f%s" % (v, unit)) if v < 10 else ("%d%s" % (v, unit))
    return "%dK" % (b >> 10)


class Sources:
    def __init__(self, settings=None, load=None, extra=None):
        self.settings = settings
        self.load = load or Load()
        self.extra = extra or PageSources(settings)

    def _one(self, n, cpu, ram):
        if n == "cpu":
            return [("cpu", cpu, "" if cpu is None else "%d%%" % cpu)]
        if n == "ram":
            try:
                used, _total = ram_used_gib()
                return [("ram", ram, "%.1fG" % used)]
            except (OSError, ValueError, KeyError):
                return [("ram", ram, "")]
        if n == "temp":
            t = temp_c()
            return [] if t is None else [("temp", max(0, min(100, round(t))), "%dC" % round(t))]
        if n == "disk":
            try:
                du = shutil.disk_usage("/")
                return [("disk", round(100 * du.used / du.total), size_str(du.free) + " fr")]
            except OSError:
                return []
        if n == "limits":
            return read_limits(limits_path(self.settings))
        return self.extra.gauges(n)

    def gauges(self, names):
        """The gauges in the order of names (each name once); "cmd" gets the slots the others leave free."""
        cpu, ram = self.load.sample()
        parts = []
        for n in dict.fromkeys(names):
            if n == "cmd":
                parts.append(None)
                continue
            try:
                parts.append(self._one(n, cpu, ram))
            except Exception:
                parts.append([(n, None, "err")])
        free = MAX_GAUGES - sum(len(p) for p in parts if p is not None)
        out = []
        for p in parts:
            out.extend(self.extra.gauges("cmd", free) if p is None else p)
        return out[:MAX_GAUGES]


class HostPage:
    def __init__(self, bus, devices, settings, allowed=lambda: True, sources=None, every_s=SEND_EVERY_S):
        self.bus, self.devices, self.settings, self.allowed = bus, devices, settings, allowed
        self.sources = sources or Sources(settings)
        self.every_s = every_s
        self.status = {"state": "idle", "text": "not sent yet", "time": None}
        self._note = ""                        # the note the device should show
        self._note_sent = None                 # the note the device shows now (None = unknown: send it)
        self._quiet_uid = None                 # refused (off, not paired, older firmware): quiet until re-plug / unlock,
        self._quiet_until = 0.0                # or until then (off, not paired), or a pairing
        self._paired = None
        self._uid = None
        self._unlocked = False
        self._mu = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        bus.hooks.append(self._on_event)

    def start(self):
        self.sources.load.sample()
        threading.Thread(target=self._run, name="host-page", daemon=True).start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def set_note(self, text):
        text = " ".join(str(text or "").split())[:96]
        with self._mu:
            self._note = text
        self._wake.set()
        return True, ("note set: %s" % text) if text else "note cleared"

    def _on_event(self, ev):
        if ev["type"] != "device":
            return
        d = ev["data"]
        uid = d.get("uid") if d.get("connected") else None
        unlocked = bool(uid and d.get("unlocked"))
        paired = bool(d.get("paired"))
        if paired != self._paired:
            if paired and self._quiet_until:
                self._quiet_uid, self._quiet_until = None, 0.0   # paired now: try at once
                self._wake.set()
            self._paired = paired
        if uid != self._uid or unlocked != self._unlocked:
            if uid != self._uid or (unlocked and not self._unlocked):
                self._quiet_uid, self._quiet_until = None, 0.0   # a re-plug or a new unlock: ask again
            if not unlocked:
                self._note_sent = None          # the device dropped the page on lock
            self._uid, self._unlocked = uid, unlocked
            if unlocked:
                self._wake.set()

    def _set(self, state, text):
        self.status = {"state": state, "text": text, "time": time.time()}
        self.bus.publish("host_page", dict(self.status))

    def _run(self):
        while not self._stop.is_set():
            self._wake.wait(self.every_s)
            self._wake.clear()
            if not self._stop.is_set():
                self.tick()

    def tick(self):
        """One page if everything allows it; True if it went to the device."""
        if self.settings.get("host_page") is False:
            return False
        d = self.devices.state()
        if not d.get("connected") or not d.get("unlocked") or not self.allowed():
            return False
        if (d.get("protocol") or 0) < 9 or self._quiet_uid == d.get("uid"):
            if not (self._quiet_until and time.time() >= self._quiet_until):
                return False
            self._quiet_uid, self._quiet_until = None, 0.0
        names = [n for n in str(self.settings.get("page_gauges") or DEFAULT_GAUGES).split(",") if n in GAUGES]
        gauges = self.sources.gauges(names)
        with self._mu:
            note = self._note
        send_note = note if note != self._note_sent and note else None
        clear = bool(self._note_sent) and not note

        def run(dev):
            if not hasattr(dev, "host_page"):
                return "unsupported"
            dev.host_page(gauges, note=send_note, clear_note=clear)
            return "sent"
        try:
            r = self.devices.use("status page", run, wait=False)
        except NotConnected:
            return False
        except Exception as e:
            st = getattr(e, "status", None)
            if st in (UNKNOWN_COMMAND, DENIED, NOT_PAIRED):
                self._quiet_uid = d.get("uid")
                self._quiet_until = 0.0 if st == UNKNOWN_COMMAND else time.time() + RETRY_S
                self._set("off_on_device", {
                    UNKNOWN_COMMAND: "this firmware has no status page",
                    DENIED: "turned off on the device (settings \"host info\" / \"pc text\")",
                    NOT_PAIRED: "pair this computer first (the page goes over the encrypted link only)"}[st])
            elif st not in (BUSY, LOCKED):
                self._set("error", "the device did not take the page: %s" % e)
            return False
        if r == "unsupported":
            self._quiet_uid = d.get("uid")
            return False
        if send_note is not None or clear:
            self._note_sent = note
        self._set("sent", ", ".join("%s %s" % (l, t) for l, _p, t in gauges) or "no gauges")
        return True
