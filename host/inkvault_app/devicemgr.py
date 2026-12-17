"""The one owner of the device connection.

A background thread opens the device, polls GET_INFO while idle and reconnects after a USB
re-plug. Every device operation goes through `use()`, which serialises access to the port.
The daemon never sends LIST on its own (that would ask the owner on the device).
"""
import threading
import time

from inkvault_agent.link import Device, LinkError, MockDevice, wire

POLL_S = 2.0
RETRY_S = 2.0
MOCK_BUTTON_TIMEOUT_S = 60.0


class NotConnected(Exception):
    pass


class MockBoard:
    """MockDevice that the daemon can 'unplug' and whose B4/B1 buttons come from the control socket
    (`ctl press b4|b1`), so the UI, the hotkey and re-plug can be tested without the board."""

    def __init__(self, bus, vault=None, approve="buttons"):
        self.bus = bus
        self.present = True
        self._button = None
        self._cond = threading.Condition()
        self.approve_mode = approve
        self.vault = vault
        from inkvault_agent.link.mock import DEFAULT_VAULT, load_vault
        from .vault import MockVault
        # vault commands, lock and pairing of the mock (MockDevice has only fills)
        self.store = MockVault(load_vault(vault or DEFAULT_VAULT), self._wait_button, self._screen)

    def unlock(self):
        """Emulates entering the PIN on the device."""
        self.store.unlocked = True
        self._screen(["UNLOCKED"])

    def _screen(self, lines):
        self._screen_out("+------------------------------+")
        for ln in lines:
            self._screen_out("| %-28s |" % ln[:28])
        self._screen_out("+------------------------------+")

    # -- emulated hardware ---------------------------------------------------

    def press(self, button):
        if button not in ("b4", "b1"):
            raise ValueError("button must be b4 or b1")
        with self._cond:
            self._button = button
            self._cond.notify_all()

    def _wait_button(self, lines):
        if self.approve_mode == "allow":
            return True
        if self.approve_mode == "deny":
            return False
        with self._cond:
            self._button = None
            self.bus.publish("mock_waiting", {"lines": lines})
            self._cond.wait_for(lambda: self._button is not None, MOCK_BUTTON_TIMEOUT_S)
            b, self._button = self._button, None
        self.bus.publish("mock_waiting", {"lines": []})
        return b == "b4"

    def _screen_out(self, line):
        self.bus.publish("mock_screen", {"line": line})

    def open(self):
        if not self.present:
            raise LinkError("mock device unplugged")
        return _MockConn(self, MockDevice(vault=self.vault, approve=self._wait_button,
                                          pick=lambda titles: 0, out=self._screen_out))

    def titles(self):
        dev = MockDevice(vault=self.vault, approve=False, out=lambda s: None)
        return [title for _id, etype, _flags, title in dev.entries()
                if etype == wire.ENTRY_PASSWORD and title]


class _MockConn:
    """Wraps a MockDevice: every call fails once the mock board is 'unplugged'; vault commands,
    lock and pairing go to the board's MockVault."""

    STORE_CALLS = ("session", "entries", "get", "put", "delete", "lock", "pair", "resume", "backup", "restore",
                   "import_begin", "append", "long_notes")

    def __init__(self, board, dev):
        self._board, self._dev = board, dev

    def info(self):
        self._check()
        i = self._dev.info()
        st = self._board.store
        i.update(unlocked=st.unlocked, session=st.session_open, paired=st.paired,
                 secure_required=st.paired or st.pair_known)
        return i

    def host_page(self, *a, **kw):
        """The board's pairing and lock state decide, like the device's encrypted link."""
        self._check()
        st = self._board.store
        self._dev._paired, self._dev._locked = bool(st.paired), not st.unlocked
        return self._dev.host_page(*a, **kw)

    def fill_begin(self, plan, on_pending=None, flow=None):
        """flow (the flow grant) is passed through: the no-hardware demo gets one hold per sign-in, like the device."""
        self._check()
        if not self._board.store.unlocked:
            raise LinkError(wire.STATUS[8], 8)
        if flow is None:
            return self._dev.fill_begin(plan, on_pending=on_pending)
        return self._dev.fill_begin(plan, on_pending=on_pending, flow=flow)

    def _check(self):
        if not self._board.present:
            raise OSError("mock device unplugged")

    def __getattr__(self, name):
        attr = getattr(self._board.store if name in self.STORE_CALLS else self._dev, name)
        if not callable(attr):
            return attr

        def call(*a, **kw):
            self._check()
            return attr(*a, **kw)
        return call

    def close(self):
        self._dev.close()


class DeviceManager:
    def __init__(self, bus, mock=None, port=None, poll_s=POLL_S, retry_s=RETRY_S):
        """mock: a MockBoard, or None for the real device (found by VID:PID, or `port`)."""
        self.bus = bus
        self.mock = mock
        self.port = port
        self.poll_s, self.retry_s = poll_s, retry_s
        self.dev = None
        self.info = {}
        self._pending_release = None
        self.error = None
        self.proof, self.proof_why = None, None   # device check at connect (check_device)
        self.fp_code = None                       # the code the owner's device shows (stored at pairing, v10)
        self.busy = None              # short text while an operation holds the device
        self.released = False         # "Disconnect": port closed and left to other tools
        self.known_titles = mock.titles() if mock else []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = threading.Thread(target=self._run, name="device", daemon=True)

    # -- lifecycle -------------------------------------------------------------

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        self._thread.join(timeout=5)
        got = self._lock.acquire(timeout=5)      # shutdown never waits for a long fill / confirmation
        try:
            self._close()
        finally:
            if got:
                self._lock.release()

    def release(self, released=True):
        """Disconnect (close the port so a CLI tool can use it) or connect again. -> True if done now, False if
        an operation holds the device: then it happens as soon as that operation ends (no hanging request)."""
        if not self._lock.acquire(timeout=0.5):
            self._pending_release = released
            self.bus.publish("log", {"msg": "device busy: %s when the current operation ends" % (
                "disconnecting" if released else "connecting")})
            self.kick()
            return False
        try:
            self._pending_release = None
            self._apply_release(released)
        finally:
            self._lock.release()
        self.kick()
        return True

    def _apply_release(self, released):           # with self._lock held
        self.released = released
        if released and self.dev is not None:
            self._close()
            self.info = {}
            self.error = "disconnected in the app (Connect to use the device again)"
            self.bus.publish("log", {"msg": "device port released"})
        elif not released:
            self.error = None
        self._publish_state()

    def kick(self):
        """Re-check now (after a mock re-plug or a failed operation)."""
        self._wake.set()

    def state(self):
        i = self.info
        return {
            "connected": self.dev is not None,
            "released": self.released,
            "mock": self.mock is not None,
            "error": self.error,
            "busy": self.busy,
            "firmware": i.get("firmware"),
            "protocol": i.get("protocol"),
            "name": i.get("name"),
            "vault": i.get("vault"),
            "unlocked": i.get("unlocked"),
            "session": i.get("session"),
            "fill_active": i.get("fill_active"),
            "paired": i.get("paired"),
            "secure": bool(i.get("paired")),      # becomes the encrypted-link flag
            "secure_required": i.get("secure_required"),
            "uid": i.get("uid"),
            "pin_off": i.get("pin_off"),          # debug build without a PIN (when the firmware tells)
            "caps": i.get("caps"),
            "rtc_set": i.get("rtc_set"),
            "known_titles": len(self.known_titles),
            "proof": self.proof,                  # verified / different / unknown / unsupported / None
            "proof_why": self.proof_why,
            "fp_code": self.fp_code,              # the fingerprint code this computer learned at pairing
        }

    # -- access ------------------------------------------------------------------

    def use(self, what, fn, wait=True):
        """Run fn(device) with exclusive access. Raises NotConnected; transport errors drop the
        connection so the thread reconnects."""
        if not self._lock.acquire(timeout=-1 if wait else 0):
            raise NotConnected("device busy: %s" % (self.busy or "?"))
        try:
            if self.dev is None:
                raise NotConnected(self.error or "device not connected")
            self.busy = what
            self._publish_state()
            try:
                return fn(self.dev)
            except OSError as e:          # serial.SerialException is an OSError
                self._drop("connection lost: %s" % e)
                raise NotConnected(self.error)
        finally:
            self.busy = None
            self._lock.release()
            self._wake.set()              # refresh the state right after the operation

    # -- thread ----------------------------------------------------------------

    def _run(self):
        misses = 0
        while not self._stop.is_set():
            if self._lock.acquire(timeout=0.2):
                try:
                    if self._pending_release is not None:      # a Disconnect / Connect asked during an op
                        want, self._pending_release = self._pending_release, None
                        self._apply_release(want)
                    if self.released:
                        pass
                    elif self.dev is None:
                        self._try_open()
                    else:
                        try:
                            self._set_info(self._resume(self.dev.info()))
                            misses = 0
                        except Exception as e:              # a bad answer must not end this thread
                            misses += 1
                            if isinstance(e, OSError) or misses >= 2:
                                self._drop("connection lost: %s" % (str(e) or e.__class__.__name__))
                                misses = 0
                finally:
                    self._lock.release()
            self._wake.wait(self.retry_s if self.dev is None else self.poll_s)
            self._wake.clear()

    def _try_open(self):
        dev = None
        try:
            dev = self.mock.open() if self.mock else Device.open(port=self.port)
            info = dev.info()
            if not isinstance(info, dict):
                raise LinkError("bad GET_INFO answer")
        except Exception as e:                   # also struct.error etc. from a short / odd answer
            if dev is not None:
                try:
                    dev.close()                  # never leak the opened port
                except Exception:
                    pass
            msg = str(e) or e.__class__.__name__
            if not isinstance(e, (OSError, LinkError, ImportError)):
                msg = "the device gave an answer this app cannot read (%s)" % msg
            if msg != self.error:
                self.error = msg
                self._publish_state()
            return
        self.dev, self.error = dev, None
        self.bus.publish("log", {"msg": "device connected (%s, firmware %s)" % (info.get("name"), info.get("firmware"))})
        self._check_proof()
        self._set_info(self._resume(info), force=True)

    def _check_proof(self):
        """Is it the chip this computer paired with? Checked at every connect, before the PIN (link v7)."""
        try:
            r = self.dev.check_device() if hasattr(self.dev, "check_device") else {"state": "unsupported"}
        except Exception as e:                   # never stops the connection; shown as not checked
            r = {"state": None, "why": str(e) or e.__class__.__name__}
        self.proof, self.proof_why = r.get("state"), r.get("why")
        self.fp_code = r.get("code") if self.proof == "verified" else None   # learned at pairing, not from now
        if self.proof == "different":
            self.bus.publish("log", {"msg": "WARNING: this is not the device this computer paired with (%s). "
                                            "Do not type the PIN on it." % self.proof_why})
        elif self.proof == "verified":
            self.bus.publish("log", {"msg": "device check: the same device this computer paired with"})

    def _resume(self, info):
        """Unlocked, a computer is paired, no encrypted session yet: reopen it with this computer's
        stored pair key (no code, nothing on the device screen). Without a key the app shows
        "pair this computer"; a refusal (another computer's session) is retried on the next poll."""
        if not (info.get("unlocked") and info.get("secure_required") and not info.get("paired")):
            return info
        try:
            if not self.dev.resume():
                return info
        except LinkError:
            return info
        self.bus.publish("log", {"msg": "encrypted link resumed (paired computer)"})
        if self.proof == "unknown":              # a pairing from before firmware 1.5 learned the key just now
            self._check_proof()
        return self.dev.info()

    def gone(self, why):
        """Called from inside use(): the device left on purpose (restart into its bootloader); reconnect later."""
        self._drop(why)

    def _drop(self, why):
        self._close()
        self.error = why
        self.info = {}
        self.proof, self.proof_why = None, None
        self.fp_code = None
        self.bus.publish("log", {"msg": "device disconnected: %s" % why})
        self._publish_state()

    def _close(self):
        if self.dev is not None:
            try:
                self.dev.close()
            except Exception:
                pass
        self.dev = None

    def _set_info(self, info, force=False):
        if force or info != self.info:
            self.info = info
            self._publish_state()

    def _publish_state(self):
        self.bus.publish("device", self.state())


def wait_connected(mgr, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if mgr.dev is not None:
            return True
        time.sleep(0.05)
    return False
