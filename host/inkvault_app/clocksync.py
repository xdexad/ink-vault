"""Keep the device clock (TOTP, audit times) in step with this computer's NTP time.

On every (re)connect of the owner's InkVault and then hourly, and only when this computer's clock is
NTP-synchronised, the daemon calls `Device.sync_time(on_pending=...)` (link: GET_TIME, and SET_TIME when
the offset is over 2 s; the device may ask its owner to confirm). Firmware or link libraries without
`sync_time` are reported as "not supported" and left alone. Nothing secret is involved.
"""
import shutil
import subprocess
import threading
import time

from .devicemgr import NotConnected

EVERY_S = 3600
DENIED = 4                 # link status: refused on the device or no answer in time
BUSY_RETRY_S = 30
NOT_ALLOWED_RETRY_S = 300
DECLINED_QUIET_S = 24 * 3600    # after a "no" on the device: no unasked question before the next day


def host_tz_min():
    """This computer's offset from UTC now, in minutes (CET +60, CEST +120)."""
    return time.localtime().tm_gmtoff // 60


def ntp_synced():
    """True only if systemd says the system clock is NTP-synchronised."""
    if not shutil.which("timedatectl"):
        return False
    try:
        r = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], capture_output=True,
                           text=True, timeout=3)
        return r.stdout.strip() == "yes"
    except Exception:
        return False


class ClockSync:
    def __init__(self, bus, devices, allowed=lambda: True, host_synced=ntp_synced, every_s=EVERY_S,
                 tz_follow=lambda: False, tz_allowed=lambda: False, host_tz=host_tz_min, on_settings=None):
        """allowed(): the app gate says this is the owner's device (another InkVault is never touched).
        tz_follow(): the owner wants the device's time zone to follow this computer's; tz_allowed(): gate ok
        (unlocked); on_settings(dict): the device settings after a time zone change (for the app's view)."""
        self.bus, self.devices, self.allowed, self.host_synced = bus, devices, allowed, host_synced
        self.tz_follow, self.tz_allowed, self.host_tz, self.on_settings = tz_follow, tz_allowed, host_tz, on_settings
        self._tz_quiet_until = 0.0
        self._gate_state = None
        self.every_s = every_s
        self.status = {"state": "unknown", "text": "not checked yet", "offset_s": None, "time": None}
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._uid = None
        self._next = 0.0
        self._quiet_until = 0.0              # monotonic: no unasked sync (and so no device question) before this
        bus.hooks.append(self._on_event)

    def start(self):
        threading.Thread(target=self._run, name="clock-sync", daemon=True).start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def kick(self):
        if time.monotonic() < self._quiet_until:     # declined recently: wait for the owner
            return
        self._next = 0.0
        self._wake.set()

    def tz_check(self):
        """Ask the device once to take this computer's time zone when they differ (summer time, travel).
        Returns "same" | "asked" | "declined" | "skipped" | "error"."""
        if not (self.tz_follow() and self.tz_allowed()) or time.monotonic() < self._tz_quiet_until:
            return "skipped"
        want = self.host_tz()
        if want % 15 or not -720 <= want <= 840:
            return "skipped"
        before = dict(self.status)

        def restore():                           # the "confirm on the device" line was only for the question
            if self.status.get("state") == "pending":
                self.status = before
                self.bus.publish("clock", dict(before))

        def run(dev):
            if not hasattr(dev, "settings") or not hasattr(dev, "set_setting"):
                return "skipped", None
            cur = dev.settings()
            if not isinstance(cur, dict) or cur.get("tz_min") is None:
                return "skipped", None
            if cur["tz_min"] == want:
                return "same", None
            new = dev.set_setting("tz_min", want, on_pending=lambda *a: self._set(
                "pending", "confirm the time zone on the device…"))
            return "asked", new if isinstance(new, dict) else dev.settings()
        try:
            r, new = self.devices.use("time zone", run, wait=False)
        except NotConnected:
            return "skipped"
        except Exception as e:
            if getattr(e, "status", None) == DENIED:
                self._tz_quiet_until = time.monotonic() + DECLINED_QUIET_S
                self.bus.publish("log", {"msg": "time zone change declined on the device: not asked again today"})
                restore()
                return "declined"
            self.bus.publish("log", {"msg": "could not set the device time zone: %s" % e})
            restore()
            return "error"
        if r == "asked":
            self.bus.publish("log", {"msg": "device time zone set to this computer's (UTC%+03d:%02d)" % (
                int(want / 60), abs(want) % 60)})
            if self.on_settings and new:
                self.on_settings(new)
        restore()
        return r

    def sync_now(self):
        """The owner asked (app button): sync now even after an earlier "no"."""
        if not self._uid:
            return False, "no device connected"
        if not self.allowed():
            return False, "not this app's InkVault (or not set up)"
        self._quiet_until = 0.0
        self._tz_quiet_until = 0.0
        self.kick()
        return True, "checking the device clock"

    def _on_event(self, ev):
        if ev["type"] == "gate":
            # the owner's device became usable (set up / "Use this device instead" / unlocked): check now, not an hour
            # after the plug (seen in a test: the laptop remembered another device at connect time)
            st = ev["data"].get("state")
            was, self._gate_state = self._gate_state, st
            if st != was and (st == "ok" or (st == "locked" and was not in ("ok", "locked"))):
                self.kick()
            return
        if ev["type"] != "device":
            return
        d = ev["data"]
        uid = d.get("uid") if d.get("connected") else None
        if uid != self._uid:
            self._uid = uid
            if uid:
                self.kick()                      # a (re)connected device: check its clock now

    def _set(self, state, text, offset=None, applied=False):
        self.status = {"state": state, "text": text, "offset_s": offset, "applied": applied, "time": time.time()}
        self.bus.publish("clock", dict(self.status))

    def _run(self):
        while not self._stop.is_set():
            wait = max(0.5, self._next - time.monotonic())
            self._wake.wait(wait)
            self._wake.clear()
            if self._stop.is_set():
                return
            if time.monotonic() < self._next or not self._uid or time.monotonic() < self._quiet_until:
                continue
            self._next = time.monotonic() + self.check()
            self.tz_check()

    def check(self):
        """One attempt; returns seconds until the next one."""
        if not self.allowed():
            self._set("waiting", "waits for this app's InkVault")
            return NOT_ALLOWED_RETRY_S             # a gate event kicks sooner; this is only the fallback
        if not self.host_synced():
            self._set("host_unsynced", "this computer's clock is not NTP-synced: device clock left alone")
            return self.every_s

        def run(dev):
            if not hasattr(dev, "sync_time"):
                return None
            return dev.sync_time(on_pending=lambda *a: self._set("pending", "confirm the time on the device…"))
        try:
            r = self.devices.use("clock", run, wait=False)
        except NotConnected as e:
            if "busy" in str(e):
                return BUSY_RETRY_S
            return self.every_s
        except Exception as e:                   # LinkError status 4 (denied): the owner declined or let it time out
            declined = e.__class__.__name__ == "Refused" or getattr(e, "status", None) == DENIED
            if declined:
                self._quiet_until = time.monotonic() + DECLINED_QUIET_S
                self._set("declined", "declined on the device · not asked again until tomorrow or \"Sync now\"")
                return DECLINED_QUIET_S
            self._set("error", "could not set the device clock: %s" % e)
            return self.every_s
        if r is None:
            self._set("unsupported", "this firmware cannot sync its clock over the link")
            return self.every_s
        off = r.get("offset_s")
        if r.get("applied"):
            text = "set from this computer" + (" (confirmed on the device)" if r.get("confirmed") else "")
        else:
            text = "in step with this computer"
        if isinstance(off, (int, float)):
            text += " · was %+.1f s" % off if r.get("applied") else " · %+.1f s" % off
        elif r.get("applied"):
            text += " · the device clock was not set before"
        self._set("synced", text, off, applied=bool(r.get("applied")))
        return self.every_s
