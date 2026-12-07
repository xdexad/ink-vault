"""Numbers and fixed notification codes for the device's idle screen (HOST_STATUS).

While this app's InkVault is connected and unlocked, every SEND_EVERY_S the daemon sends
`dev.host_status(cpu_pct, ram_pct, codes=[(code, arg), ...])`: the computer's CPU and RAM load and
up to four notification codes from the fixed table below. Never text: the device draws its own
words for each code, so nothing from a web page or a file name can reach its screen. Each kind can
be switched off in Settings. A firmware without the command is left alone until it is re-plugged.
"""
import threading
import time

from .devicemgr import NotConnected

SEND_EVERY_S = 45
MAX_CODES = 4
EXPIRY_SOON_DAYS = 7
BACKUP_REMIND_DAYS = 30
NO_ARG = 0xFFFF

# code -> (setting that switches it, words for the log). Fixed: the same table as in the firmware.
FILL_DONE, FILL_BLOCKED, CLOCK_SYNCED, ENTRY_EXPIRES, BACKUP_REMINDER = 1, 2, 3, 4, 5
CODES = {FILL_DONE: ("notify_fill", "fill done"), FILL_BLOCKED: ("notify_fill", "fill blocked"),
         CLOCK_SYNCED: ("notify_clock", "clock synced"), ENTRY_EXPIRES: ("notify_expiry", "entry expires soon"),
         BACKUP_REMINDER: ("notify_backup", "backup reminder")}
SETTINGS = ("host_stats", "notify_fill", "notify_clock", "notify_expiry", "notify_backup")
UNKNOWN_COMMAND, DENIED, VALUE, BUSY, LOCKED = 1, 4, 5, 6, 8   # link status (HOST_STATUS 0x29 rules)


def cpu_times():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    idle = v[3] + (v[4] if len(v) > 4 else 0)
    return sum(v), idle


def ram_pct():
    m = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, _, rest = line.partition(":")
            m[k] = int(rest.split()[0])
    total, avail = m.get("MemTotal"), m.get("MemAvailable")
    return None if not total or avail is None else max(0, min(100, round(100 * (total - avail) / total)))


class Load:
    """CPU % since the previous sample and RAM % in use; None = unknown (the link sends 255)."""

    def __init__(self):
        self._last = None

    def sample(self):
        try:
            now = cpu_times()
        except (OSError, ValueError, IndexError):
            return None, None
        cpu = None
        if self._last and now[0] > self._last[0]:
            busy = (now[0] - self._last[0]) - (now[1] - self._last[1])
            cpu = max(0, min(100, round(100 * busy / (now[0] - self._last[0]))))
        self._last = now
        try:
            ram = ram_pct()
        except (OSError, ValueError):
            ram = None
        return cpu, ram


class HostStatus:
    def __init__(self, bus, devices, settings, ops, allowed=lambda: True, load=None, every_s=SEND_EVERY_S):
        self.bus, self.devices, self.settings, self.ops, self.allowed = bus, devices, settings, ops, allowed
        self.load = load or Load()
        self.every_s = every_s
        self.status = {"state": "idle", "text": "not sent yet", "time": None}
        self._codes = []                       # [(code, arg)] waiting for the next send
        self._said = {}                        # (code, arg) -> day it was queued (expiry / backup: once a day)
        self._mu = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._unsupported_uid = None
        self._uid = None
        self._unlocked = False
        self._denied = False
        self._locked_refused = None
        bus.hooks.append(self._on_event)

    def start(self):
        self.load.sample()                     # first CPU sample: the next one gives a percentage
        threading.Thread(target=self._run, name="host-status", daemon=True).start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    # -- what to say ------------------------------------------------------------------

    def _on(self, name):
        return self.settings.get(name) is not False

    def queue(self, code, arg=0, once_a_day=False):
        if code not in CODES or not self._on(CODES[code][0]):
            return
        if not self._unlocked:                 # a code produced while locked is dropped, never queued
            return
        arg = max(0, min(NO_ARG, int(arg)))
        day = time.strftime("%Y-%m-%d")
        with self._mu:
            if once_a_day:
                if self._said.get((code, arg)) == day:
                    return
                self._said[(code, arg)] = day
            if (code, arg) not in self._codes:
                self._codes.append((code, arg))
                del self._codes[:-8]           # never a growing backlog

    def _on_event(self, ev):
        t, d = ev["type"], ev["data"]
        if t == "device":
            uid = d.get("uid") if d.get("connected") else None
            unlocked = bool(uid and d.get("unlocked"))
            if uid != self._uid or unlocked != self._unlocked:
                if uid != self._uid:
                    if uid != self._unsupported_uid:
                        self._unsupported_uid = None      # a re-plug may bring a newer firmware
                    self._locked_refused = None
                    self._denied = False
                if self._unlocked and not unlocked:
                    with self._mu:
                        self._codes.clear()               # nothing from before the lock after it
                self._uid, self._unlocked = uid, unlocked
                if unlocked:
                    self._denied = False                  # a new unlock: ask the device again
                if uid:
                    self._wake.set()                      # plugged in, unlocked or locked: show it soon
        elif t == "fill_result":
            if d.get("status") == "done":
                self.queue(FILL_DONE)
            elif d.get("status") == "blocked":
                self.queue(FILL_BLOCKED)
        elif t == "clock" and d.get("state") == "synced":
            off = d.get("offset_s")
            if d.get("applied"):                             # only when the clock was actually changed
                self.queue(CLOCK_SYNCED, abs(off) if isinstance(off, (int, float)) else 0)

    def _periodic_codes(self):
        now = time.time()
        for e in list(getattr(self.ops, "entries", None) or []):
            exp = e.get("expires")
            if exp and now < exp <= now + EXPIRY_SOON_DAYS * 86400:
                self.queue(ENTRY_EXPIRES, e.get("id", 0), once_a_day=True)
        try:
            backups = self.ops.state().get("backups") or []
        except Exception:
            backups = []
        last = max((b.get("created") or 0 for b in backups if not b.get("error")), default=0)
        if not last or now - last > BACKUP_REMIND_DAYS * 86400:
            self.queue(BACKUP_REMINDER, NO_ARG if not last else (now - last) // 86400, once_a_day=True)

    # -- sending ----------------------------------------------------------------------

    def _set(self, state, text):
        self.status = {"state": state, "text": text, "time": time.time()}
        self.bus.publish("host_status", dict(self.status))

    def _run(self):
        while not self._stop.is_set():
            self._wake.wait(self.every_s)
            self._wake.clear()
            if not self._stop.is_set():
                self.tick()

    def tick(self):
        """One send if everything allows it; returns True if something went to the device."""
        d = self.devices.state()
        if not d.get("connected") or not self.allowed():      # allowed(): this app's device (unlocked or locked)
            return False
        unlocked = bool(d.get("unlocked"))
        if not unlocked and self._locked_refused == d.get("uid"):
            return False                       # this firmware takes the status only while unlocked (until re-plug)
        if self._unsupported_uid and self._unsupported_uid == d.get("uid"):
            return False
        caps = d.get("caps") or {}
        if caps and "host_status" in caps and not caps["host_status"]:     # GET_INFO bit 15 says: no command
            self._unsupported_uid = d.get("uid")
            self._set("unsupported", "this firmware has no idle-screen status")
            return False
        if self._denied:
            return False
        stats = self._on("host_stats")
        if unlocked:
            self._periodic_codes()
            with self._mu:
                codes = self._codes[:MAX_CODES]
        else:
            codes = []                         # locked -> numbers only, codes dropped (not kept)
            with self._mu:
                self._codes.clear()
        if not stats and not codes:
            return False
        cpu, ram = self.load.sample() if stats else (None, None)

        def run(dev):
            if not hasattr(dev, "host_status"):
                return "unsupported"
            dev.host_status(cpu, ram, codes=codes)
            return "sent"
        try:
            r = self.devices.use("host status", run, wait=False)
        except NotConnected:
            return False                       # busy (a fill) or gone: the codes wait for the next tick
        except Exception as e:
            st = getattr(e, "status", None)
            if st == UNKNOWN_COMMAND:
                r = "unsupported"
            elif st == DENIED:                  # "host info" is off on the device: quiet until re-plug / next unlock
                self._denied = True
                self._set("off_on_device", "turned off on the device (setting \"host info\")")
                return False
            elif st == LOCKED:
                if not unlocked:                # older firmware: numbers only while unlocked; stop asking while locked
                    self._locked_refused = d.get("uid")
                return False                    # (locked meanwhile: codes wait for the next tick)
            elif st == BUSY:                    # sooner than 5 s
                return False
            else:
                self._set("error", "the device did not take the status: %s" % e)
                return False
        if r == "unsupported":
            self._unsupported_uid = d.get("uid")
            self._set("unsupported", "this firmware has no idle-screen status")
            return False
        with self._mu:
            self._codes = [c for c in self._codes if c not in codes]
        words = ", ".join(CODES[c][1] for c, _ in codes)
        fmt = lambda v: "?" if v is None else "%d %%" % v
        self._set("sent", ("CPU %s, RAM %s" % (fmt(cpu), fmt(ram)) if stats else "no load numbers")
                  + (" · " + words if words else ""))
        return True
